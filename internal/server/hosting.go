package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/brittytino/envx/internal/hosting"
	"github.com/brittytino/envx/internal/vault"
)

// Copies of variables at hosting providers. The queue works like the one for GitHub (syncqueue.go): a change marks its
// targets in its own transaction, workers send what is marked, and the mark goes away when the provider has it.
// envx never touches a variable at the provider that it didn't create itself, unless a person says "replace".

func hostingAAD(id string) []byte     { return []byte("hosting|" + id) }
func hostingHookAAD(id string) []byte { return []byte("hosting-hook|" + id) }

type hostTarget struct {
	ID, HostingID, ProjectID, EnvID, ServiceID, Prefix, CreatedBy, Status, Provider, Label, TokenBy string
	Account, Place                                                                                  map[string]string
	Token, Hook                                                                                     string
	Auto, Deploy, DeployDue, Removing                                                               bool
	Fails                                                                                           int
	Synced                                                                                          map[string]bool
	Sent                                                                                            map[string]string
}

func exactSet(js string) map[string]bool {
	out := map[string]bool{}
	for _, n := range fromJSON[[]string](js) {
		out[n] = true
	}
	return out
}

func (a *App) loadHostTarget(id string) (*hostTarget, error) {
	t := &hostTarget{ID: id}
	var acc, place, synced, sent string
	var tok, hook, wrapped []byte
	err := a.db.QueryRow(`SELECT t.hosting_id,t.project_id,t.env_id,t.service_id,t.prefix,t.created_by,t.last_status,h.provider,h.label,h.created_by,h.config,t.place,h.token_enc,t.hook_enc,p.wrapped_dek,
	    t.auto,t.deploy,t.deploy_due,t.removing,t.fails,t.synced_keys,t.sent FROM hosting_targets t JOIN hosting h ON h.id=t.hosting_id JOIN projects p ON p.id=t.project_id WHERE t.id=?`, id).
		Scan(&t.HostingID, &t.ProjectID, &t.EnvID, &t.ServiceID, &t.Prefix, &t.CreatedBy, &t.Status, &t.Provider, &t.Label, &t.TokenBy, &acc, &place, &tok, &hook, &wrapped,
			&t.Auto, &t.Deploy, &t.DeployDue, &t.Removing, &t.Fails, &synced, &sent)
	if err == sql.ErrNoRows {
		return nil, errNotFound
	} else if err != nil {
		return nil, unavailable(err)
	}
	t.Account, t.Place, t.Synced, t.Sent = fromJSON[map[string]string](acc), fromJSON[map[string]string](place), exactSet(synced), fromJSON[map[string]string](sent)
	if t.Sent == nil {
		t.Sent = map[string]string{}
	}
	dek, err := a.v.UnwrapDEK(wrapped)
	if err != nil {
		return nil, internal(err)
	}
	pt, err := vault.Open(dek, tok, hostingAAD(t.HostingID))
	if err != nil {
		return nil, internal(err)
	}
	t.Token = string(pt)
	if len(hook) > 0 {
		if pt, err = vault.Open(dek, hook, hostingHookAAD(id)); err != nil {
			return nil, internal(err)
		}
		t.Hook = string(pt)
	}
	return t, nil
}

func (a *App) openPlace(provider, token string, account, place map[string]string, deploy bool) (*hosting.Provider, hosting.Place, error) {
	pv := hosting.Find(provider)
	if pv == nil {
		return nil, nil, errf(400, "envx doesn't know this provider")
	}
	client := &http.Client{Timeout: 25 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }} // a redirect would carry the token along
	return pv, pv.Open(client, a.cfg.HostingAPI[provider], token, account, place, deploy), nil
}

// markHosting is markSync for hosting providers. It runs inside the transaction of the change.
func (a *App) markHosting(tx *sql.Tx, sc *scopeCtx) error {
	q := `UPDATE hosting_targets SET retry_at=CASE WHEN dirty IN (1,3) AND fails=0 THEN retry_at ELSE ? END,dirty=CASE dirty WHEN 3 THEN 3 ELSE 1 END WHERE project_id=? AND env_id=? AND auto=1 AND removing=0`
	args := []any{now() + int64(a.hosting.delay/time.Second), sc.acc.Proj.ID, sc.env.ID}
	if sc.svcID != "" {
		q += ` AND service_id=?`
		args = append(args, sc.svcID)
	}
	_, err := tx.Exec(q, args...)
	return err
}

func (a *App) hostingLoop() {
	for {
		a.sync.mu.Lock()
		ready := a.sync.key != nil // for the fingerprints
		a.sync.mu.Unlock()
		if ready {
			break
		}
		if !a.sleep(50 * time.Millisecond) {
			return
		}
	}
	var wg sync.WaitGroup
	for range syncWorkers {
		wg.Go(func() {
			for a.ctx.Err() == nil {
				job, wait := a.claimHosting()
				if job != nil {
					a.hosting.wake()
					a.runHostTarget(job.ctx, job.id)
					job.release()
					continue
				}
				select {
				case <-a.ctx.Done():
				case <-a.hosting.wakeup:
				case <-time.After(wait):
				}
			}
		})
	}
	wg.Wait()
}

func (a *App) claimHosting() (*syncJob, time.Duration) {
	const idle = 30 * time.Second
	a.hosting.mu.Lock()
	defer a.hosting.mu.Unlock()
	rows, err := a.db.Query(`SELECT t.id,t.project_id,t.retry_at,t.removing FROM hosting_targets t JOIN projects p ON p.id=t.project_id JOIN environments e ON e.id=t.env_id LEFT JOIN services s ON s.id=t.service_id
	  WHERE t.removing=1 OR (t.dirty>0 AND p.deleted_at=0 AND e.deleted_at=0 AND (t.service_id='' OR s.deleted_at=0)) ORDER BY t.retry_at,t.created_at`)
	if err != nil {
		if a.ctx.Err() == nil {
			log.Printf("hosting: %v", err)
		}
		return nil, idle
	}
	var id, proj string
	var removing bool
	wait := idle
	for rows.Next() {
		var i, p string
		var at int64
		var rm bool
		if rows.Scan(&i, &p, &at, &rm) != nil {
			break
		}
		if at > now() {
			wait = min(wait, max(time.Until(time.Unix(at, 0)), 10*time.Millisecond))
			break
		}
		if a.hosting.busy[p] == nil {
			id, proj, removing = i, p, rm
			break
		}
	}
	rows.Close()
	if id == "" {
		return nil, wait
	}
	if !removing {
		if _, err := a.db.Exec(`UPDATE hosting_targets SET dirty=2,sent=CASE dirty WHEN 3 THEN '{}' ELSE sent END WHERE id=?`, id); err != nil {
			return nil, time.Second
		}
	}
	ctx, cancel := context.WithCancel(a.ctx)
	return &syncJob{ctx, id, a.hosting.take(proj, cancel)}, 0
}

func (a *App) runHostTarget(ctx context.Context, id string) {
	t, err := a.loadHostTarget(id)
	if err != nil {
		var ae *apiErr
		if !errors.As(err, &ae) { // the token can't be decrypted: say so once, and don't try all the time
			a.db.Exec(`UPDATE hosting_targets SET last_status=?,fails=fails+1,retry_at=? WHERE id=?`, "error: "+err.Error(), now()+3600, id)
		}
		return
	}
	sc, live, ok, err := a.scopeOf("hosting_targets", id)
	if err != nil || !ok {
		return
	}
	if t.Removing {
		a.removeHostTarget(ctx, t, sc)
		return
	}
	out := &outcome{skipped: map[string]string{}}
	err = errPaused
	if live {
		err = a.syncHostTarget(ctx, t, out)
	}
	a.finishHosting(ctx, t, sc, out, err)
}

// syncHostTarget sends what changed, removes what envx created and nobody has any more, and starts a deployment if the
// person asked for that.
func (a *App) syncHostTarget(ctx context.Context, t *hostTarget, out *outcome) error {
	items, err := a.wantedItems("hosting_targets", t.ID)
	if err != nil {
		return err
	}
	pv, place, err := a.openPlace(t.Provider, t.Token, t.Account, t.Place, t.Deploy)
	if err != nil {
		return err
	}
	vals, want, from, hold := expandRefs(itemMap(items)), map[string]string{}, map[string]string{}, map[string]bool{}
	for _, it := range items {
		v := vals[it.Key]
		switch {
		case pv.MaxValue > 0 && len(v) > pv.MaxValue:
			out.skipped[it.Key], hold[t.Prefix+it.Key] = "size", true
		case pv.NoEmpty && v == "":
			out.skipped[it.Key], hold[t.Prefix+it.Key] = "empty", true
		default:
			want[t.Prefix+it.Key], from[t.Prefix+it.Key] = v, it.Key
		}
	}
	var send, fresh, drop []string
	for _, n := range sorted(want) {
		if !t.Synced[n] {
			fresh = append(fresh, n)
			send = append(send, n)
		} else if t.Sent[n] != a.fingerprint(t.ID, n, want[n]) {
			send = append(send, n)
		}
	}
	for _, n := range sorted(t.Synced) {
		if _, ok := want[n]; !ok && !hold[n] { // one that can't be sent keeps its old value: better than none
			drop = append(drop, n)
		}
	}
	if len(fresh) > 0 {
		there, err := place.Names(ctx)
		if err != nil {
			return err
		}
		for _, n := range fresh { // made by somebody else: leave it alone
			if there[n] {
				out.skipped[from[n]] = "exists"
				send = slices.DeleteFunc(send, func(s string) bool { return s == n })
			} else {
				t.Synced[n] = true
			}
		}
		// Remembered before they exist: if envx stops half way, it still knows that they are its own.
		if _, err := a.db.Exec(`UPDATE hosting_targets SET synced_keys=? WHERE id=?`, toJSON(sorted(t.Synced)), t.ID); err != nil {
			return internal(err)
		}
	}
	refused, err := a.sendVars(ctx, t, place, max(pv.Batch, 1), send, fresh, want, out)
	if err != nil {
		return err
	}
	if len(drop) > 0 {
		if err := place.Delete(ctx, drop); err != nil {
			return err
		}
		for _, n := range drop {
			delete(t.Synced, n)
			delete(t.Sent, n)
			out.removed = append(out.removed, n)
		}
	}
	if out.changed() && t.Deploy && pv.Deploy != "self" {
		t.DeployDue = true
	}
	if t.DeployDue && t.Deploy && refused == nil {
		if err := a.readyToDeploy(t); err != nil {
			return err
		}
		if err := a.startDeploy(ctx, t, place); err != nil {
			return fmt.Errorf("the variables are there, but the new deployment could not be started: %w", err)
		}
		t.DeployDue = false
		a.db.Exec(`UPDATE hosting_targets SET deployed_at=? WHERE id=?`, now(), t.ID)
	}
	return refused
}

// sendVars writes variables in batches. refused is about single ones that the provider dislikes; the others got through.
// Of the new names, those that didn't get there stop being envx's own: somebody may make them by hand.
func (a *App) sendVars(ctx context.Context, t *hostTarget, place hosting.Place, size int, send, fresh []string, want map[string]string, out *outcome) (refused, err error) {
	open, look := map[string]bool{}, map[string]bool{} // may have got there; and whether that can be looked up
	put := func(names []string) error {
		m, vals := map[string]string{}, []string{}
		for _, n := range names {
			m[n], open[n] = want[n], true
			vals = append(vals, want[n])
		}
		err := place.Set(ctx, m)
		var e *hosting.Error
		if errors.As(err, &e) {
			e.Hide(vals)
			if e.Status >= 400 && e.Status < 500 && e.Status != 408 { // it said no. A batch may be there in part
				for _, n := range names {
					open[n], look[n] = len(names) > 1, len(names) > 1
				}
			}
		}
		if err == nil {
			for _, n := range names {
				t.Sent[n] = a.fingerprint(t.ID, n, want[n])
				out.sent = append(out.sent, n)
			}
		}
		return err
	}
	defer func() {
		var there map[string]bool
		for _, n := range fresh {
			if !t.Synced[n] || slices.Contains(out.sent, n) {
				continue
			}
			if look[n] && there == nil {
				if there, _ = place.Names(ctx); there == nil {
					there = map[string]bool{}
					clear(look) // can't tell, so it stays envx's own
				}
			}
			if !open[n] || (look[n] && !there[n]) {
				delete(t.Synced, n)
			}
		}
	}()
	for batch := range slices.Chunk(send, size) {
		if ctx.Err() != nil {
			return refused, ctx.Err()
		}
		err := put(batch)
		if onlyThis(err) && len(batch) > 1 { // find the one that is refused, so that the others get through
			for _, n := range batch {
				if e := put([]string{n}); onlyThis(e) {
					refused = orErr(refused, fmt.Errorf("%s: %w", n, e))
				} else if e != nil {
					return refused, e
				}
			}
		} else if onlyThis(err) {
			refused = orErr(refused, fmt.Errorf("%s: %w", batch[0], err))
		} else if err != nil {
			return refused, err
		}
	}
	return refused, nil
}

func orErr(a, b error) error {
	if a != nil {
		return a
	}
	return b
}

// onlyThis: the provider dislikes a name or value, not the whole request.
func onlyThis(err error) bool {
	var e *hosting.Error
	return errors.As(err, &e) && e.Wait == 0 && (e.Status == 400 || e.Status == 409 || e.Status == 413 || e.Status == 422)
}

func (a *App) startDeploy(ctx context.Context, t *hostTarget, place hosting.Place) error {
	if t.Hook == "" {
		if d, ok := place.(hosting.Deployer); ok {
			return d.Deploy(ctx)
		}
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, "POST", t.Hook, http.NoBody)
	if err != nil {
		return errors.New("the deploy hook's address is not valid")
	}
	resp, err := a.hookClient().Do(req) // refuses private addresses
	if err != nil {
		return errors.New("the deploy hook can't be reached") // the address is a secret, so it stays out of the message
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("the deploy hook answered %d", resp.StatusCode)
	}
	return nil
}

// judgeHosting decides how a run ends for the queue, the log and the people who should know.
func (a *App) judgeHosting(ctx context.Context, t *hostTarget, ok string, err error) verdict {
	v := verdict{status: ok, fails: t.Fails}
	var e *hosting.Error
	var held *errHeld
	switch {
	case err == nil:
		if v.fails = 0; t.Fails > 0 {
			v.news = "recovered"
		}
	case errors.Is(err, errPaused), ctx.Err() != nil:
		v.status, v.pending = t.Status, true
	case errors.As(err, &held): // nothing failed. A new value or a changed rule starts it again
		v.fails, v.status = 0, "held: "+clip(held.msg, 500)
		if t.Status != v.status {
			v.news = "held"
		}
	case errors.As(err, &e) && e.Wait > 0:
		v.pending, v.retryAt = true, untilUnix(e.Wait)
		v.status = "waiting: " + e.Provider + " asked for a pause until " + time.Unix(v.retryAt, 0).UTC().Format("15:04") + " UTC"
	default:
		v.status, v.failed, v.pending, v.fails = "error: "+clip(err.Error(), 500), true, true, t.Fails+1
		v.retryAt = untilUnix(a.hosting.nextTry(v.fails))
		if v.stillFail = t.Fails > 0; !v.stillFail {
			v.news = "failed"
		}
	}
	return v
}

func (a *App) hostingEvent(t *hostTarget, sc *scopeCtx, out *outcome, v verdict, err error) *event {
	if !out.changed() && v.news == "" {
		return nil
	}
	name := hosting.Find(t.Provider).Name
	action, detail := "hosting.sync", name+": "+out.String()
	switch {
	case v.news == "held":
		action, detail = "hosting.sync.held", name+": "+clip(err.Error(), 400)
	case v.news == "failed":
		action, detail = "hosting.sync.failed", name+": "+clip(err.Error(), 400)
	case v.news == "recovered":
		action = "hosting.sync.recovered"
	}
	ev := newEvent(&Principal{}, sc.acc.Org.ID, sc.acc.Proj.ID, action, scopeLabel(sc), detail)
	ev.Actor = "envx"
	return ev
}

func (a *App) finishHosting(ctx context.Context, t *hostTarget, sc *scopeCtx, out *outcome, err error) {
	ok := "ok: up to date"
	if out.changed() {
		ok = fmt.Sprintf("ok: %d set, %d removed", len(out.sent), len(out.removed))
	}
	if n := len(out.skipped); n > 0 {
		ok += fmt.Sprintf(", %d skipped", n)
	}
	v := a.judgeHosting(ctx, t, ok, err)
	next, at, skipped := syncClean, now(), toJSON(out.skipped)
	if v.pending {
		next = syncWaiting
	}
	if errors.Is(err, errPaused) || ctx.Err() != nil {
		at, skipped = 0, ""
	}
	a.save(a.hostingEvent(t, sc, out, v, err), func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE hosting_targets SET synced_keys=?,sent=CASE dirty WHEN 3 THEN '{}' ELSE ? END,skipped=CASE ? WHEN '' THEN skipped ELSE ? END,last_sync_at=max(last_sync_at,?),last_status=?,fails=?,deploy_due=?,
		    retry_at=CASE WHEN ?>0 THEN ? ELSE retry_at END,dirty=CASE dirty WHEN 2 THEN ? ELSE dirty END WHERE id=?`,
			toJSON(sorted(t.Synced)), toJSON(t.Sent), skipped, skipped, at, v.status, v.fails, t.DeployDue, v.retryAt, v.retryAt, next, t.ID)
		return err
	})
	a.tellHosting(t, sc, v)
}

func (a *App) tellHosting(t *hostTarget, sc *scopeCtx, v verdict) {
	if v.news == "" || a.ctx.Err() != nil {
		return
	}
	var n int // one cause, like an expired token, is one message
	if v.news == "held" {
		n = 0
	} else if v.news == "failed" {
		a.db.QueryRow(`SELECT COUNT(*) FROM hosting_targets WHERE hosting_id=? AND id<>? AND fails>0 AND last_status=?`, t.HostingID, t.ID, v.status).Scan(&n)
	} else {
		a.db.QueryRow(`SELECT COUNT(*) FROM hosting_targets WHERE hosting_id=? AND id<>? AND fails>0`, t.HostingID, t.ID).Scan(&n)
	}
	if n > 0 {
		return
	}
	name, where := hosting.Find(t.Provider).Name, sc.acc.Proj.Slug+" "+scopeLabel(sc)
	ev := newEvent(&Principal{}, sc.acc.Org.ID, sc.acc.Proj.ID, "hosting.sync."+v.news, scopeLabel(sc), name)
	ev.Actor, ev.Project = "envx", sc.acc.Proj.Slug
	subject, body := where+" reaches "+name+" again", fmt.Sprintf("envx sends %s to %s again. Nothing is left to do.\n", where, name)
	if v.news == "held" {
		reason := strings.TrimPrefix(v.status, "held: ")
		ev.Detail = name + ": " + reason
		subject = where + " waits for a variable"
		body = fmt.Sprintf("%s has the variables of %s, but %s.\n\nAdd the variable, and envx starts the deployment by itself. If the code doesn't need it, change the rule on the Compare page.\n", name, where, reason)
	} else if v.news == "failed" {
		reason := strings.TrimPrefix(v.status, "error: ")
		ev.Detail = name + ": " + reason
		subject = where + " could not be sent to " + name
		body = fmt.Sprintf("envx could not send %s to %s:\n\n%s\n\n%s keeps the old values until this works. envx tries again by itself, at least once an hour, and tells you when it works.\n", where, name, reason, name)
	}
	a.alert(ev)
	a.mailUsers(a.stillHere(sc.acc.Org.ID, t.CreatedBy, t.TokenBy), subject, body)
}

// removeHostTarget deletes what a target created at the provider, and then the target.
func (a *App) removeHostTarget(ctx context.Context, t *hostTarget, sc *scopeCtx) error {
	out := &outcome{}
	err := func() error {
		if len(t.Synced) == 0 {
			return nil
		}
		_, place, err := a.openPlace(t.Provider, t.Token, t.Account, t.Place, t.Deploy)
		if err != nil {
			return err
		}
		names := sorted(t.Synced)
		if err := place.Delete(ctx, names); err != nil {
			return err
		}
		out.removed = names
		return nil
	}()
	v := a.judgeHosting(ctx, t, "ok", err)
	ev := a.hostingEvent(t, sc, out, v, err)
	a.save(ev, func(tx *sql.Tx) error {
		if err != nil {
			_, err := tx.Exec(`UPDATE hosting_targets SET last_status=?,fails=?,retry_at=?,last_sync_at=? WHERE id=?`, v.status, v.fails, v.retryAt, now(), t.ID)
			return err
		}
		if _, err := tx.Exec(`DELETE FROM sent_vars WHERE target_id=?`, t.ID); err != nil { // it is gone there
			return err
		}
		return forgetHosting(tx, t.ID, t.HostingID)
	})
	if v.news == "failed" {
		a.tellHosting(t, sc, v)
	}
	return err
}

// forgetHosting deletes a target, and the connection with its token when nothing uses it any more.
func forgetHosting(tx *sql.Tx, id, conn string) error {
	if _, err := tx.Exec(`DELETE FROM hosting_targets WHERE id=?`, id); err != nil {
		return err
	}
	_, err := tx.Exec(`DELETE FROM hosting WHERE id=? AND NOT EXISTS(SELECT 1 FROM hosting_targets WHERE hosting_id=?)`, conn, conn)
	return err
}

// ---------- endpoints ----------

func (a *App) routesHosting(mux *http.ServeMux) {
	h := "/api/orgs/{org}/projects/{proj}/hosting"
	mux.HandleFunc("GET /api/hosting/providers", a.api(true, func(w http.ResponseWriter, r *http.Request, p *Principal) error {
		writeJSON(w, 200, map[string]any{"providers": hosting.Providers})
		return nil
	}))
	mux.HandleFunc("GET "+h, a.api(true, a.handleHostingGet))
	mux.HandleFunc("POST "+h, a.api(true, a.handleHostingAdd))
	mux.HandleFunc("PATCH "+h+"/{id}", a.api(true, a.handleHostingToken))
	mux.HandleFunc("PATCH "+h+"/targets/{id}", a.api(true, a.handleHostTargetUpdate))
	mux.HandleFunc("DELETE "+h+"/targets/{id}", a.api(true, a.handleHostTargetDelete))
	mux.HandleFunc("POST "+h+"/targets/{id}/sync", a.api(true, a.handleHostTargetSync))
	mux.HandleFunc("POST "+h+"/targets/{id}/replace", a.api(true, a.handleHostTargetReplace))
}

type hostTargetRow struct {
	ID         string            `json:"id"`
	Env        string            `json:"env"`
	Service    string            `json:"service"`
	Place      map[string]string `json:"place"`
	Prefix     string            `json:"prefix"`
	Auto       bool              `json:"auto"`
	Deploy     bool              `json:"deploy"`
	HookHost   string            `json:"hook_host"`
	Synced     int               `json:"synced"`
	Skipped    []skippedVar      `json:"skipped"`
	State      string            `json:"state"`
	Status     string            `json:"last_status"`
	LastSyncAt int64             `json:"last_sync_at"`
	DeployedAt int64             `json:"deployed_at"`
	RetryAt    int64             `json:"retry_at,omitempty"`
	Removing   bool              `json:"removing"`
	CreatedBy  string            `json:"created_by"`
}

type hostingRow struct {
	ID          string            `json:"id"`
	Project     string            `json:"project,omitempty"`
	Provider    string            `json:"provider"`
	Name        string            `json:"name"`
	Account     map[string]string `json:"account"`
	TokenBy     string            `json:"token_by"`
	TokenAt     int64             `json:"token_at"`
	TokenByLeft bool              `json:"token_by_left"`
	Targets     []*hostTargetRow  `json:"targets"`
}

// hostingRows lists connections with their targets. where is about h (hosting) and p (projects).
func (a *App) hostingRows(where string, args ...any) ([]*hostingRow, error) {
	rows, err := a.db.Query(`SELECT h.id,p.slug,h.provider,h.config,h.created_by,h.token_at,NOT EXISTS(SELECT 1 FROM users u JOIN members m ON m.user_id=u.id WHERE m.org_id=p.org_id AND u.email=h.created_by AND u.disabled=0)
	  FROM hosting h JOIN projects p ON p.id=h.project_id WHERE `+where+` ORDER BY p.slug,h.created_at`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out, by := []*hostingRow{}, map[string]*hostingRow{}
	for rows.Next() {
		h := &hostingRow{Targets: []*hostTargetRow{}}
		var cfg string
		if err := rows.Scan(&h.ID, &h.Project, &h.Provider, &cfg, &h.TokenBy, &h.TokenAt, &h.TokenByLeft); err != nil {
			return nil, err
		}
		h.Account = fromJSON[map[string]string](cfg)
		if pv := hosting.Find(h.Provider); pv != nil {
			h.Name = pv.Name
		}
		out, by[h.ID] = append(out, h), h
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(out) == 0 {
		return out, err
	}
	rows, err = a.db.Query(`SELECT t.hosting_id,t.id,e.slug,COALESCE(s.name,''),t.place,t.prefix,t.auto,t.deploy,t.hook_host,t.synced_keys,t.skipped,t.last_status,t.last_sync_at,t.deployed_at,t.dirty,t.fails,t.retry_at,t.removing,t.created_by
	  FROM hosting_targets t JOIN hosting h ON h.id=t.hosting_id JOIN projects p ON p.id=h.project_id JOIN environments e ON e.id=t.env_id LEFT JOIN services s ON s.id=t.service_id
	  WHERE `+where+` AND (t.removing=1 OR `+liveTarget+`) ORDER BY e.position,t.created_at`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		t := &hostTargetRow{}
		var conn, place, synced, skipped string
		var dirty, fails int
		if err := rows.Scan(&conn, &t.ID, &t.Env, &t.Service, &place, &t.Prefix, &t.Auto, &t.Deploy, &t.HookHost, &synced, &skipped, &t.Status, &t.LastSyncAt, &t.DeployedAt, &dirty, &fails, &t.RetryAt, &t.Removing, &t.CreatedBy); err != nil {
			return nil, err
		}
		h := by[conn]
		if h == nil {
			continue
		}
		t.Place, t.Synced = fromJSON[map[string]string](place), len(exactSet(synced))
		t.Skipped, t.State = hostingSkipped(skipped, h.Name), syncStateName(dirty, fails, t.Removing, t.Status)
		if dirty == syncClean && !t.Removing {
			t.RetryAt = 0
		}
		h.Targets = append(h.Targets, t)
	}
	return out, rows.Err()
}

func hostingSkipped(js, name string) []skippedVar {
	m, out := fromJSON[map[string]string](js), []skippedVar{}
	for _, k := range sorted(m) {
		why := map[string]string{"size": "the value is too long for " + name + ", so it isn't sent", "empty": name + " doesn't store empty values, so it isn't sent", "exists": "it was already there, and envx didn't put it there"}[m[k]]
		out = append(out, skippedVar{Key: k, Why: m[k], Text: why})
	}
	return out
}

func (a *App) handleHostingGet(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	rows, err := a.hostingRows(`h.project_id=?`, acc.Proj.ID)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"connections": rows})
	return nil
}

// cleanHook checks the address of a deploy hook. Reaching private addresses is refused when it is called.
func cleanHook(s string) (addr, host string, err error) {
	if s = strings.TrimSpace(s); s == "" {
		return "", "", nil
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || len(s) > 1000 {
		return "", "", errf(400, "the deploy hook must be an https:// address")
	}
	return s, u.Hostname(), nil
}

func hostingRefusal(err error) error {
	var e *hosting.Error
	if errors.As(err, &e) && e.Wait > 0 {
		return errf(429, "%v. Try again in %s", err, e.Wait.Round(time.Second))
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errf(504, "the provider didn't answer in time, try again")
	}
	return errf(400, "%v", err)
}

// POST /hosting connects a place. With "connection" it uses an account that is connected already, otherwise it needs
// provider, account and token.
func (a *App) handleHostingAdd(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	var in struct {
		Connection, Provider, Token, Env, Service, Prefix, Hook string
		Account, Place                                          map[string]string
		Auto                                                    *bool
		Deploy                                                  bool
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	e, err := a.envFor(acc.Proj.ID, in.Env)
	if err != nil {
		return err
	}
	sid, err := a.serviceFor(acc.Proj.ID, in.Service)
	if err != nil {
		return err
	}
	if !acc.standing(e) {
		return errf(403, "you can't open %s, so you can't send it anywhere", e.Slug)
	}
	if in.Prefix != "" && !prefixRe.MatchString(in.Prefix) {
		return errf(400, "the prefix can have letters, digits and underscores")
	}
	hook, hookHost, err := cleanHook(in.Hook)
	if err != nil {
		return err
	}
	account, token := in.Account, strings.TrimSpace(in.Token)
	dek, err := a.dek(acc.Proj)
	if err != nil {
		return err
	}
	if in.Connection != "" {
		var cfg string
		var enc []byte
		if a.db.QueryRow(`SELECT provider,config,token_enc FROM hosting WHERE id=? AND project_id=?`, in.Connection, acc.Proj.ID).Scan(&in.Provider, &cfg, &enc) != nil {
			return errf(404, "this connection is gone, enter the token again")
		}
		pt, err := vault.Open(dek, enc, hostingAAD(in.Connection))
		if err != nil {
			return internal(err)
		}
		account, token = fromJSON[map[string]string](cfg), string(pt)
	}
	pv := hosting.Find(in.Provider)
	if pv == nil {
		return errf(400, "choose a provider")
	}
	if token == "" || len(token) > 8000 {
		return errf(400, "enter the %s from %s", strings.ToLower(pv.Token[:1])+pv.Token[1:], pv.Name)
	}
	if account, err = hosting.Clean(pv.Account, account); err != nil {
		return errf(400, "%v", err)
	}
	place, err := hosting.Clean(pv.Place, in.Place)
	if err != nil {
		return errf(400, "%v", err)
	}
	if in.Deploy && pv.Deploy == "hook" && hook == "" {
		return errf(400, "%s needs a deploy hook to start a new deployment. Create one in the project's settings there, or turn this off", pv.Name)
	}
	if pv.Deploy == "" {
		in.Deploy = false
	}
	var twice int
	a.db.QueryRow(`SELECT COUNT(*) FROM hosting_targets t JOIN hosting h ON h.id=t.hosting_id WHERE t.project_id=? AND h.provider=? AND h.config=? AND t.place=? AND t.prefix=? AND t.env_id=? AND t.service_id=?`,
		acc.Proj.ID, pv.ID, toJSON(account), toJSON(place), in.Prefix, e.ID, sid).Scan(&twice)
	if twice > 0 {
		return errf(409, "these variables go there already")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	_, pl, err := a.openPlace(pv.ID, token, account, place, in.Deploy)
	if err != nil {
		return err
	}
	label, err := pl.Check(ctx)
	if err != nil {
		return hostingRefusal(err)
	}
	conn, id := orDefault(in.Connection, newID()), newID()
	tokEnc, err := vault.Seal(dek, []byte(token), hostingAAD(conn))
	if err != nil {
		return err
	}
	hookEnc := []byte{}
	if hook != "" {
		if hookEnc, err = vault.Seal(dek, []byte(hook), hostingHookAAD(id)); err != nil {
			return err
		}
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := lockScope(tx, &scopeCtx{acc: acc, env: e, svcID: sid, svcRaw: in.Service}); err != nil {
		return err
	}
	if in.Connection == "" {
		if _, err := tx.Exec(`INSERT INTO hosting(id,project_id,provider,label,config,token_enc,created_by,created_at,token_at) VALUES(?,?,?,?,?,?,?,?,?)`,
			conn, acc.Proj.ID, pv.ID, clip(label, 200), toJSON(account), tokEnc, p.User.Email, now(), now()); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`INSERT INTO hosting_targets(id,hosting_id,project_id,env_id,service_id,place,prefix,auto,deploy,hook_enc,hook_host,dirty,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,1,?,?)`,
		id, conn, acc.Proj.ID, e.ID, sid, toJSON(place), in.Prefix, in.Auto == nil || *in.Auto, in.Deploy, hookEnc, hookHost, p.User.Email, now()); err != nil {
		return err
	}
	if err := a.writeEvent(tx, newEvent(p, acc.Org.ID, acc.Proj.ID, "hosting.connect", e.Slug+"/"+orDefault(in.Service, "shared"), pv.Name+": "+clip(label, 200)), nil); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	a.hosting.wake()
	writeJSON(w, 201, map[string]string{"id": id, "connection": conn, "label": label})
	return nil
}

// hostTargetFor loads a target of this project. open: the caller must be able to open its environment.
func (a *App) hostTargetFor(w http.ResponseWriter, r *http.Request, p *Principal, open bool) (*Access, *hostTarget, error) {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return nil, nil, err
	}
	t, err := a.loadHostTarget(r.PathValue("id"))
	if err != nil {
		return nil, nil, err
	}
	if t.ProjectID != acc.Proj.ID {
		return nil, nil, errNotFound
	}
	if open {
		if err := a.mayMove(acc, `t.id=?`, t.ID); err != nil {
			return nil, nil, err
		}
	}
	return acc, t, nil
}

// mayMove refuses when a target's environment is closed to the caller: they must not decide where its values go.
func (a *App) mayMove(acc *Access, where string, arg string) error {
	rows, err := a.db.Query(`SELECT e.slug,e.read_role FROM hosting_targets t JOIN environments e ON e.id=t.env_id WHERE t.project_id=? AND `+where, acc.Proj.ID, arg)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var e Env
		if err := rows.Scan(&e.Slug, &e.ReadRole); err != nil {
			return err
		}
		if !acc.standing(&e) {
			return errf(403, "you can't open %s, so you can't change where it is sent", e.Slug)
		}
	}
	return rows.Err()
}

// PATCH /hosting/{id} {token} replaces the token of a connection. The account and the places stay as they are.
func (a *App) handleHostingToken(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	var in struct{ Token string }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	id, token := r.PathValue("id"), strings.TrimSpace(in.Token)
	if token == "" || len(token) > 8000 {
		return errf(400, "enter the new token")
	}
	var provider, cfg string
	if a.db.QueryRow(`SELECT provider,config FROM hosting WHERE id=? AND project_id=?`, id, acc.Proj.ID).Scan(&provider, &cfg) != nil {
		return errNotFound
	}
	if err := a.mayMove(acc, `t.hosting_id=?`, id); err != nil {
		return err
	}
	var place string
	a.db.QueryRow(`SELECT place FROM hosting_targets WHERE hosting_id=? ORDER BY removing,created_at LIMIT 1`, id).Scan(&place)
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	pv, pl, err := a.openPlace(provider, token, fromJSON[map[string]string](cfg), fromJSON[map[string]string](place), false)
	if err != nil {
		return err
	}
	if _, err := pl.Check(ctx); err != nil {
		return hostingRefusal(err)
	}
	release, err := a.hosting.hold(ctx, acc.Proj.ID) // a run that uses the old token stops first
	if err != nil {
		return err
	}
	defer release()
	dek, err := a.dek(acc.Proj)
	if err != nil {
		return err
	}
	enc, err := vault.Seal(dek, []byte(token), hostingAAD(id))
	if err != nil {
		return err
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []struct {
		q string
		v []any
	}{
		{`UPDATE hosting SET token_enc=?,created_by=?,token_at=? WHERE id=? AND EXISTS(SELECT 1 FROM projects p WHERE p.id=project_id AND p.wrapped_dek=?)`, []any{enc, p.User.Email, now(), id, acc.Proj.Wrapped}},
		{`UPDATE hosting_targets SET retry_at=0,dirty=CASE WHEN dirty=0 THEN 1 ELSE dirty END WHERE hosting_id=?`, []any{id}},
	} {
		res, err := tx.Exec(q.q, q.v...)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 && strings.HasPrefix(q.q, "UPDATE hosting SET") {
			return errf(409, "the project's key was replaced a moment ago, try again")
		}
	}
	if err := a.writeEvent(tx, newEvent(p, acc.Org.ID, acc.Proj.ID, "hosting.token", pv.Name, "replaced"), nil); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

func (a *App) handleHostTargetUpdate(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, t, err := a.hostTargetFor(w, r, p, true)
	if err != nil {
		return err
	}
	var in struct {
		Auto, Deploy *bool
		Hook         *string
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	pv, what := hosting.Find(t.Provider), []string{}
	hook, host := t.Hook, ""
	if in.Hook != nil {
		if hook, host, err = cleanHook(*in.Hook); err != nil {
			return err
		}
		what = append(what, "deploy hook: "+orDefault(host, "none"))
	}
	if in.Auto != nil && *in.Auto != t.Auto {
		t.Auto = *in.Auto
		what = append(what, fmt.Sprintf("automatic: %v", t.Auto))
	}
	if in.Deploy != nil && *in.Deploy != t.Deploy {
		t.Deploy = *in.Deploy && pv.Deploy != ""
		what = append(what, fmt.Sprintf("deploys after a change: %v", t.Deploy))
	}
	if t.Deploy && pv.Deploy == "hook" && hook == "" {
		return errf(400, "%s needs a deploy hook to start a new deployment", pv.Name)
	}
	hookEnc := []byte{}
	if hook != "" {
		u, _ := url.Parse(hook)
		host = u.Hostname()
		dek, err := a.dek(acc.Proj)
		if err != nil {
			return err
		}
		if hookEnc, err = vault.Seal(dek, []byte(hook), hostingHookAAD(t.ID)); err != nil {
			return err
		}
	}
	if len(what) > 0 {
		if _, err := a.db.Exec(`UPDATE hosting_targets SET auto=?,deploy=?,hook_enc=?,hook_host=?,dirty=CASE WHEN ?=1 AND dirty=0 THEN 1 ELSE dirty END WHERE id=?`, t.Auto, t.Deploy, hookEnc, host, t.Auto, t.ID); err != nil {
			return err
		}
		a.audit(p, acc.Org.ID, acc.Proj.ID, "hosting.update", pv.Name+": "+t.Label, strings.Join(what, "; "))
		a.hosting.wake()
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

// DELETE /hosting/targets/{id}?purge=1 also deletes the variables at the provider. Without it they stay there.
func (a *App) handleHostTargetDelete(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, t, err := a.hostTargetFor(w, r, p, true)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	release, err := a.hosting.hold(ctx, acc.Proj.ID)
	if err != nil {
		return err
	}
	defer release()
	if t, err = a.loadHostTarget(t.ID); err != nil { // a run may have added something meanwhile
		return err
	}
	purge := r.URL.Query().Get("purge") == "1"
	name := hosting.Find(t.Provider).Name
	ev := newEvent(p, acc.Org.ID, acc.Proj.ID, "hosting.disconnect", name+": "+t.Label, map[bool]string{true: plural(len(t.Synced), "variable", "variables") + " deleted there", false: plural(len(t.Synced), "variable", "variables") + " left there"}[purge])
	if !purge {
		a.save(ev, func(tx *sql.Tx) error { return forgetHosting(tx, t.ID, t.HostingID) })
		writeJSON(w, 200, map[string]any{"left": len(t.Synced)})
		return nil
	}
	a.save(ev, func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE hosting_targets SET removing=1,auto=0,fails=0,retry_at=0 WHERE id=?`, t.ID)
		return err
	})
	t.Removing, t.Fails = true, 0
	sc, _, ok, err := a.scopeOf("hosting_targets", t.ID)
	if err != nil || !ok {
		return orErr(err, errNotFound)
	}
	if err := a.removeHostTarget(ctx, t, sc); err != nil {
		writeJSON(w, 202, map[string]any{"left": len(t.Synced), "error": err.Error()}) // it goes on in the background
		return nil
	}
	writeJSON(w, 200, map[string]any{"left": 0})
	return nil
}

// POST /hosting/targets/{id}/sync sends everything again, also what envx thinks is there already.
func (a *App) handleHostTargetSync(w http.ResponseWriter, r *http.Request, p *Principal) error {
	_, t, err := a.hostTargetFor(w, r, p, false)
	if err != nil {
		return err
	}
	if _, err := a.db.Exec(`UPDATE hosting_targets SET dirty=3,retry_at=0 WHERE id=? AND removing=0`, t.ID); err != nil {
		return err
	}
	a.hosting.wake()
	writeJSON(w, 202, map[string]bool{"ok": true})
	return nil
}

// POST /hosting/targets/{id}/replace {names} lets envx take over variables that were at the provider before.
func (a *App) handleHostTargetReplace(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, t, err := a.hostTargetFor(w, r, p, true)
	if err != nil {
		return err
	}
	var in struct{ Names []string }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	release, err := a.hosting.hold(ctx, acc.Proj.ID)
	if err != nil {
		return err
	}
	defer release()
	if t, err = a.loadHostTarget(t.ID); err != nil {
		return err
	}
	var js string
	if err := a.db.QueryRow(`SELECT skipped FROM hosting_targets WHERE id=?`, t.ID).Scan(&js); err != nil {
		return err
	}
	skipped, took := fromJSON[map[string]string](js), []string{}
	others, err := a.sharedPlace(t)
	if err != nil {
		return err
	}
	for _, n := range in.Names {
		if skipped[n] != "exists" {
			continue
		}
		if by := others[t.Prefix+n]; by != "" {
			return errf(409, "%s there comes from %s in envx. Take it out of one of the two first", n, by)
		}
		t.Synced[t.Prefix+n] = true
		took = append(took, n)
	}
	if len(took) == 0 {
		return errf(400, "nothing to replace")
	}
	slices.Sort(took)
	a.save(newEvent(p, acc.Org.ID, acc.Proj.ID, "hosting.replace", hosting.Find(t.Provider).Name+": "+t.Label, strings.Join(took, ", ")), func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE hosting_targets SET synced_keys=?,dirty=CASE WHEN dirty=3 THEN 3 ELSE 1 END,retry_at=0 WHERE id=?`, toJSON(sorted(t.Synced)), t.ID)
		return err
	})
	writeJSON(w, 202, map[string]any{"replacing": took})
	return nil
}

// sharedPlace lists what other targets of envx keep at the same place, and which ones they are.
func (a *App) sharedPlace(t *hostTarget) (map[string]string, error) {
	rows, err := a.db.Query(`SELECT t.project_id,e.slug||'/'||COALESCE(s.name,'shared'),t.synced_keys FROM hosting_targets t JOIN hosting h ON h.id=t.hosting_id JOIN environments e ON e.id=t.env_id LEFT JOIN services s ON s.id=t.service_id
	  WHERE t.id<>? AND h.provider=? AND h.config=? AND t.place=?`, t.ID, t.Provider, toJSON(t.Account), toJSON(t.Place))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var proj, label, synced string
		if err := rows.Scan(&proj, &label, &synced); err != nil {
			return nil, err
		}
		if proj != t.ProjectID {
			label = "another project"
		}
		for n := range exactSet(synced) {
			out[n] = label
		}
	}
	return out, rows.Err()
}
