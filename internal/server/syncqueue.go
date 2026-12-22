package server

import (
	"context"
	"database/sql"
	"log"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/brittytino/envx/internal/github"
)

// The queue for GitHub is in the database. A change marks the targets it affects in its own transaction
// (sync_targets.dirty), a few workers send what is marked, and a mark only goes away when GitHub has the values.
// So nothing is forgotten when envx restarts or GitHub is down.

const (
	syncClean   = 0
	syncWaiting = 1
	syncRunning = 2 // a change that arrives now sets it back to syncWaiting, which leads to another run
	syncResend  = 3 // waiting, and everything is sent again

	syncWorkers = 3
	maxBackoff  = time.Hour
)

type syncState struct {
	delay   time.Duration // wait this long for more edits before sending
	backoff time.Duration // pause after the first failure; it doubles up to an hour
	pause   time.Duration // before a single request is repeated
	// GitHub allows about 180 writes per minute for one token. A burst is fine, after that envx keeps this pace.
	burst, perSecond float64

	mu     sync.Mutex
	busy   map[string]*syncHold // project id -> who works on its targets; GitHub wants requests one after the other
	gates  map[string]*syncGate // hash of a token -> its rate limit
	key    []byte               // for the fingerprints of sent values
	wakeup chan struct{}
}

type syncHold struct {
	cancel context.CancelFunc
	done   chan struct{}
}

type syncGate struct {
	until time.Time // GitHub asked for silence until then
	hits  int       // how often in a row
	left  float64   // writes that may go out right now
	at    time.Time
}

func (s *syncState) init() {
	s.delay, s.backoff, s.pause = 3*time.Second, 15*time.Second, time.Second
	s.burst, s.perSecond = 60, 2
	s.busy, s.gates = map[string]*syncHold{}, map[string]*syncGate{}
	s.wakeup = make(chan struct{}, syncWorkers)
}

// wake makes the workers look at the queue again.
func (s *syncState) wake() {
	for range syncWorkers {
		select {
		case s.wakeup <- struct{}{}:
		default:
			return
		}
	}
}

func (s *syncState) take(projID string, cancel context.CancelFunc) (release func()) {
	h := &syncHold{cancel, make(chan struct{})}
	s.busy[projID] = h
	return func() {
		cancel()
		s.mu.Lock()
		delete(s.busy, projID)
		s.mu.Unlock()
		close(h.done)
		s.wake() // another target of the project may be waiting
	}
}

// hold gives a request handler sole use of a project's targets. A run that is under way stops after the current
// secret and is continued later.
func (s *syncState) hold(ctx context.Context, projID string) (release func(), err error) {
	for {
		s.mu.Lock()
		h := s.busy[projID]
		if h == nil {
			release = s.take(projID, func() {})
			s.mu.Unlock()
			return release, nil
		}
		s.mu.Unlock()
		h.cancel()
		select {
		case <-h.done:
		case <-ctx.Done():
			return nil, errf(503, "envx is still busy sending this project's variables, try again in a moment")
		}
	}
}

func (s *syncState) gate(token string) *syncGate {
	id := hashToken(token)
	g := s.gates[id]
	if g == nil {
		if len(s.gates) > 1000 {
			for k, x := range s.gates {
				if time.Since(x.at) > maxBackoff && time.Now().After(x.until) {
					delete(s.gates, k)
				}
			}
		}
		g = &syncGate{left: s.burst, at: time.Now()}
		s.gates[id] = g
	}
	return g
}

// pace runs before every request to GitHub.
func (s *syncState) pace(token string) func(context.Context, bool) error {
	return func(ctx context.Context, write bool) error {
		s.mu.Lock()
		g, t, wait := s.gate(token), time.Now(), time.Duration(0)
		if t.Before(g.until) {
			s.mu.Unlock()
			return &github.Error{Status: 429, Message: "rate limit", Hint: "GitHub asked envx to slow down", Wait: g.until.Sub(t)}
		}
		if write {
			g.left = min(s.burst, g.left+t.Sub(g.at).Seconds()*s.perSecond) - 1
			g.at = t
			if g.left < 0 {
				wait = time.Duration(-g.left / s.perSecond * float64(time.Second))
			}
		}
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
			return nil
		}
	}
}

// limited remembers that GitHub asked for a pause, and returns how long it lasts.
func (s *syncState) limited(token string, wait time.Duration) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, t := s.gate(token), time.Now()
	if t.Before(g.until) { // known already
		return g.until.Sub(t)
	}
	if g.hits++; g.hits > 1 { // GitHub's advice when it happens again: wait longer each time
		wait = min(max(wait, time.Minute<<min(g.hits-1, 6)), 2*maxBackoff)
	}
	g.until = t.Add(wait)
	return wait
}

func (s *syncState) unlimited(token string) {
	s.mu.Lock()
	s.gate(token).hits = 0
	s.mu.Unlock()
}

func (s *syncState) nextTry(fails int) time.Duration {
	d := min(s.backoff<<min(fails-1, 12), maxBackoff)
	return min(d*4/5+time.Duration(rand.Int64N(int64(d)*2/5+1)), maxBackoff) // jitter, so that many targets don't return together
}

func untilUnix(d time.Duration) int64 {
	return time.Now().Add(d + 999*time.Millisecond).Unix()
}

// markSync queues every automatic target that a change in this environment and service affects. It runs inside the
// transaction of the change. The first change starts the wait for more edits; it is not extended, so that somebody
// who never stops typing can't hold back the sync.
func (a *App) markSync(tx *sql.Tx, sc *scopeCtx) error {
	q := `UPDATE sync_targets SET
	    retry_at=CASE WHEN dirty IN (1,3) AND fails=0 THEN retry_at ELSE ? END,
	    dirty=CASE dirty WHEN 3 THEN 3 ELSE 1 END
	  WHERE project_id=? AND env_id=? AND auto=1 AND removing=0`
	args := []any{now() + int64(a.sync.delay/time.Second), sc.acc.Proj.ID, sc.env.ID}
	if sc.svcID != "" { // a service's own variables only go to that service's targets
		q += ` AND service_id=?`
		args = append(args, sc.svcID)
	}
	_, err := tx.Exec(q, args...)
	return err
}

// syncLoop sends what is waiting until the server stops.
func (a *App) syncLoop() {
	for {
		key, err := a.serverKey("sync_hash")
		if err == nil {
			a.sync.mu.Lock()
			a.sync.key = key
			a.sync.mu.Unlock()
			break
		}
		log.Printf("github sync: %v", err)
		if !a.sleep(10 * time.Second) {
			return
		}
	}
	var wg sync.WaitGroup
	for range syncWorkers {
		wg.Go(a.syncWorker)
	}
	wg.Wait()
}

func (a *App) sleep(d time.Duration) bool {
	select {
	case <-a.ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

func (a *App) syncWorker() {
	for a.ctx.Err() == nil {
		job, wait := a.claimSync()
		if job != nil {
			a.sync.wake() // there may be more to do for the others
			a.runTarget(job.ctx, job.id)
			job.release()
			continue
		}
		select {
		case <-a.ctx.Done():
		case <-a.sync.wakeup:
		case <-time.After(wait):
		}
	}
}

type syncJob struct {
	ctx     context.Context
	id      string
	release func()
}

// claimSync picks the target that has waited longest, or says when to look again. What is in the trash waits there.
func (a *App) claimSync() (*syncJob, time.Duration) {
	const idle = 30 * time.Second
	a.sync.mu.Lock()
	defer a.sync.mu.Unlock()
	rows, err := a.db.Query(`SELECT t.id,t.project_id,t.retry_at,t.removing FROM sync_targets t JOIN projects p ON p.id=t.project_id JOIN environments e ON e.id=t.env_id LEFT JOIN services s ON s.id=t.service_id
	  WHERE t.removing=1 OR (t.dirty>0 AND p.deleted_at=0 AND e.deleted_at=0 AND (t.service_id='' OR s.deleted_at=0)) ORDER BY t.retry_at,t.created_at`)
	if err != nil {
		if a.ctx.Err() == nil {
			log.Printf("github sync: %v", err)
		}
		return nil, idle
	}
	var id, proj string
	var removing bool
	wait := idle
	for rows.Next() {
		var i, p string
		var at int64
		if rows.Scan(&i, &p, &at, &removing) != nil {
			break
		}
		if at > now() { // sorted by time: nothing further down is due either
			wait = min(wait, max(time.Until(time.Unix(at, 0)), 10*time.Millisecond))
			break
		}
		if a.sync.busy[p] == nil {
			id, proj = i, p
			break
		}
	}
	rows.Close()
	if id == "" {
		return nil, wait
	}
	if !removing {
		if _, err := a.db.Exec(`UPDATE sync_targets SET dirty=2,sent=CASE dirty WHEN 3 THEN '{}' ELSE sent END WHERE id=?`, id); err != nil {
			return nil, time.Second
		}
	}
	ctx, cancel := context.WithCancel(a.ctx)
	return &syncJob{ctx, id, a.sync.take(proj, cancel)}, 0
}
