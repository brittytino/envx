package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/brittytino/envx/internal/github"
	"github.com/brittytino/envx/internal/vault"
)

// ---------- model ----------

// target says which variables go where: (environment, service) -> repository secrets or a GitHub environment.
type target struct {
	ID, ProjectID, EnvID, ServiceID, GHEnv, Prefix, CreatedBy, Status string
	Auto, Removing                                                    bool
	CreatedAt                                                         int64
	Fails                                                             int
	Synced                                                            map[string]bool   // secrets envx created, in capitals like GitHub stores them
	Sent                                                              map[string]string // secret -> fingerprint of the value GitHub has
}

// connection is a project's repository and the token envx uses for it.
type connection struct {
	Repo, Token, By string
	RepoID, TokenAt int64
	Removing        bool
}

func tokenAAD(projID string) []byte { return []byte(projID + "|github-token") }

func (a *App) loadTarget(id string) (*target, error) {
	var t target
	var synced, sent string
	err := a.db.QueryRow(`SELECT id,project_id,env_id,service_id,gh_environment,prefix,created_by,last_status,auto,removing,created_at,fails,synced_keys,sent FROM sync_targets WHERE id=?`, id).
		Scan(&t.ID, &t.ProjectID, &t.EnvID, &t.ServiceID, &t.GHEnv, &t.Prefix, &t.CreatedBy, &t.Status, &t.Auto, &t.Removing, &t.CreatedAt, &t.Fails, &synced, &sent)
	if err == sql.ErrNoRows {
		return nil, errNotFound
	} else if err != nil {
		return nil, unavailable(err)
	}
	t.Synced, t.Sent = nameSet(synced), map[string]string{}
	json.Unmarshal([]byte(sent), &t.Sent)
	return &t, nil
}

func nameSet(js string) map[string]bool {
	var l []string
	json.Unmarshal([]byte(js), &l)
	out := make(map[string]bool, len(l))
	for _, n := range l {
		out[strings.ToUpper(n)] = true
	}
	return out
}

func sorted[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func fromJSON[T any](s string) (v T) {
	json.Unmarshal([]byte(s), &v)
	return v
}

func toJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// connectionOf loads the repository and token. Key and token are read in one step, so replacing the project's key
// meanwhile can't mix them up.
func (a *App) connectionOf(projID string) (*connection, error) {
	var c connection
	var enc, wrapped []byte
	err := a.db.QueryRow(`SELECT i.repo,i.token_enc,i.created_by,i.token_at,i.repo_id,i.removing,p.wrapped_dek FROM integrations i JOIN projects p ON p.id=i.project_id WHERE i.project_id=?`, projID).
		Scan(&c.Repo, &enc, &c.By, &c.TokenAt, &c.RepoID, &c.Removing, &wrapped)
	if err == sql.ErrNoRows {
		return nil, errf(404, "GitHub is not connected for this project")
	} else if err != nil {
		return nil, unavailable(err)
	}
	dek, err := a.v.UnwrapDEK(wrapped)
	if err != nil {
		return nil, internal(err)
	}
	pt, err := vault.Open(dek, enc, tokenAAD(projID))
	if err != nil {
		return nil, internal(err)
	}
	c.Token = string(pt)
	return &c, nil
}

func (a *App) githubClient(token string) *github.Client {
	c := github.NewClient(a.cfg.GitHubAPI, token)
	c.Retries, c.Pause, c.Before = 2, a.sync.pause, a.sync.pace(token)
	return c
}

// targetScope loads what a target reads from. live is false while the project, environment or service is in the
// trash; ok is false when the target is gone.
func (a *App) targetScope(id string) (sc *scopeCtx, live, ok bool, err error) {
	return a.scopeOf("sync_targets", id)
}

// scopeOf is targetScope for either table of targets.
func (a *App) scopeOf(table, id string) (sc *scopeCtx, live, ok bool, err error) {
	o, pr, e := &Org{}, &Project{}, &Env{}
	sc = &scopeCtx{acc: &Access{Org: o, Proj: pr, Role: "system"}, env: e}
	err = a.db.QueryRow(`SELECT o.id,o.name,o.slug,p.id,p.org_id,p.name,CASE WHEN p.old_slug<>'' THEN p.old_slug ELSE p.slug END,p.wrapped_dek,
	    e.id,CASE WHEN e.old_slug<>'' THEN e.old_slug ELSE e.slug END,e.name,e.read_role,e.write_role,e.approval,
	    t.service_id,COALESCE(CASE WHEN s.old_name<>'' THEN s.old_name ELSE s.name END,''),
	    p.deleted_at=0 AND e.deleted_at=0 AND (t.service_id='' OR COALESCE(s.deleted_at,1)=0)
	  FROM `+table+` t JOIN projects p ON p.id=t.project_id JOIN orgs o ON o.id=p.org_id JOIN environments e ON e.id=t.env_id LEFT JOIN services s ON s.id=t.service_id WHERE t.id=?`, id).
		Scan(&o.ID, &o.Name, &o.Slug, &pr.ID, &pr.OrgID, &pr.Name, &pr.Slug, &pr.Wrapped, &e.ID, &e.Slug, &e.Name, &e.ReadRole, &e.WriteRole, &e.Approval, &sc.svcID, &sc.svcRaw, &live)
	if err == sql.ErrNoRows {
		return nil, false, false, nil
	}
	return sc, live, err == nil, err
}

// fingerprint tells whether GitHub already has a value without keeping the value. It is keyed, and different for
// every target and name, so the column gives nothing away.
func (a *App) fingerprint(targetID, name, value string) string {
	a.sync.mu.Lock()
	key := a.sync.key
	a.sync.mu.Unlock()
	m := hmac.New(sha256.New, key)
	m.Write([]byte(toJSON([]string{targetID, name})))
	m.Write([]byte(value))
	return base64.RawStdEncoding.EncodeToString(m.Sum(nil))
}

// ---------- one run ----------

// outcome is what a run did, also when it failed half way.
type outcome struct {
	sent, removed []string
	skipped       map[string]string // variable -> why it isn't in GitHub
}

var errPaused = errors.New("in the trash")

// liveTarget is true for targets whose environment and service aren't in the trash.
const liveTarget = `EXISTS(SELECT 1 FROM environments e WHERE e.id=t.env_id AND e.deleted_at=0) AND (t.service_id='' OR EXISTS(SELECT 1 FROM services s WHERE s.id=t.service_id AND s.deleted_at=0))`

// internal keeps the details of a problem on envx's side in the server's log.
func internal(err error) error {
	log.Printf("github sync: %v", err)
	return errors.New("envx had a problem of its own, the server's log says more")
}

func (a *App) runTarget(ctx context.Context, id string) {
	t, err := a.loadTarget(id)
	if err != nil {
		return // gone, or the database is unavailable and the mark stays
	}
	sc, live, ok, err := a.targetScope(id)
	if err != nil || !ok {
		return
	}
	if t.Removing {
		a.removeTarget(ctx, t, sc)
		return
	}
	out := &outcome{skipped: map[string]string{}}
	err = errPaused
	if live {
		err = a.syncTarget(ctx, t, out)
	}
	a.finishRun(ctx, t, sc, out, err)
}

const maxSecretLen = 48 * 1024 // GitHub's limit

// wantedItems loads what a target reads, and makes sure that it is complete.
func (a *App) wantedItems(table, id string) (items []item, err error) {
	for try := 0; ; try++ {
		sc, _, ok, err := a.scopeOf(table, id)
		if err != nil {
			return nil, internal(err)
		} else if !ok {
			return nil, errPaused
		}
		if items, err = a.load(sc, true); err == nil {
			break
		} else if try > 0 { // once is fine: the project's key may just have been replaced
			return nil, internal(err)
		}
	}
	// Emptying the trash deletes variables and target together. Looking again afterwards makes sure that the list
	// isn't short because of that: an empty list would delete everything on the other side.
	if _, live, ok, err := a.scopeOf(table, id); err != nil {
		return nil, internal(err)
	} else if !ok || !live {
		return nil, errPaused
	}
	return items, nil
}

// wanted works out what GitHub should have: secret -> value, and which variable each one comes from.
func (a *App) wanted(t *target, out *outcome) (map[string]string, map[string]string, error) {
	items, err := a.wantedItems("sync_targets", t.ID)
	if err != nil {
		return nil, nil, err
	}
	vals := expandRefs(itemMap(items))
	want, from := map[string]string{}, map[string]string{}
	for _, it := range items { // sorted, so DB comes before db and wins
		name := strings.ToUpper(t.Prefix + it.Key)
		switch {
		case !github.ValidSecretName(name):
			out.skipped[it.Key] = "name"
		case len(vals[it.Key]) > maxSecretLen:
			out.skipped[it.Key] = "size"
		case from[name] != "":
			out.skipped[it.Key] = "case:" + from[name]
		default:
			want[name], from[name] = vals[it.Key], it.Key
		}
	}
	return want, from, nil
}

// neighbour is another target that writes to the same place, in this project or another one.
type neighbour struct {
	id, projID, proj, orgID, label string
	envID, svcID, prefix           string
	createdAt                      int64
	removing                       bool
	synced                         map[string]bool
}

func (a *App) neighbours(id string, conn *connection, ghEnv string) ([]*neighbour, error) {
	rows, err := a.db.Query(`SELECT t.id,t.project_id,p.slug,p.org_id,e.slug||'/'||COALESCE(s.name,'shared'),t.env_id,t.service_id,t.prefix,t.created_at,t.removing,t.synced_keys,t.gh_environment
	  FROM sync_targets t JOIN integrations i ON i.project_id=t.project_id JOIN projects p ON p.id=t.project_id JOIN environments e ON e.id=t.env_id LEFT JOIN services s ON s.id=t.service_id
	  WHERE t.id<>? AND ((i.repo_id=? AND i.repo_id<>0) OR lower(i.repo)=lower(?)) ORDER BY t.created_at,t.id`, id, conn.RepoID, conn.Repo)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*neighbour
	for rows.Next() {
		n := &neighbour{}
		var synced, env string
		if err := rows.Scan(&n.id, &n.projID, &n.proj, &n.orgID, &n.label, &n.envID, &n.svcID, &n.prefix, &n.createdAt, &n.removing, &synced, &env); err != nil {
			return nil, err
		}
		if strings.EqualFold(env, ghEnv) { // GitHub ignores case in environment names
			n.synced = nameSet(synced)
			out = append(out, n)
		}
	}
	return out, rows.Err()
}

// taken lists the secrets that belong to another target: it wrote them, and it was there first.
func (a *App) taken(t *target, conn *connection) (map[string]string, error) {
	ns, err := a.neighbours(t.ID, conn, t.GHEnv)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, n := range ns {
		first := n.createdAt < t.CreatedAt || (n.createdAt == t.CreatedAt && n.id < t.ID)
		for name := range n.synced {
			if first || !t.Synced[name] {
				label := n.label
				if n.projID != t.ProjectID {
					label = "another project"
				}
				out[name] = label
			}
		}
	}
	return out, nil
}

// openRepo makes sure the name still means the repository that was connected.
func (a *App) openRepo(ctx context.Context, gh *github.Client, t *target, conn *connection) (github.SecretsTarget, error) {
	r, err := gh.Repo(ctx, conn.Repo)
	if conn.RepoID != 0 && (github.IsStatus(err, 404) || (err == nil && r.ID != conn.RepoID)) {
		if byID, err2 := gh.RepoByID(ctx, conn.RepoID, conn.Repo); err2 == nil && byID.ID == conn.RepoID {
			r, err = byID, nil
		} else if err == nil {
			return github.SecretsTarget{}, fmt.Errorf("%s is no longer the repository that was connected, it was deleted or replaced by another one. Connect it again if that is right", conn.Repo)
		}
	}
	if err != nil {
		return github.SecretsTarget{}, err
	}
	if !strings.EqualFold(r.FullName, conn.Repo) {
		was, _, _ := strings.Cut(conn.Repo, "/")
		if is, _, _ := strings.Cut(r.FullName, "/"); !strings.EqualFold(was, is) {
			return github.SecretsTarget{}, fmt.Errorf("%s now belongs to somebody else and is called %s. Connect it again if secrets should go there", conn.Repo, r.FullName)
		}
	}
	if r.FullName != conn.Repo || r.ID != conn.RepoID {
		var ev *event
		if !strings.EqualFold(r.FullName, conn.Repo) {
			if sc, _, ok, err := a.targetScope(t.ID); ok && err == nil {
				ev = newEvent(&Principal{}, sc.acc.Org.ID, sc.acc.Proj.ID, "github.renamed", r.FullName, "was "+conn.Repo)
				ev.Actor = "envx"
			}
		}
		a.save(ev, func(tx *sql.Tx) error {
			_, err := tx.Exec(`UPDATE integrations SET repo=?,repo_id=? WHERE project_id=?`, r.FullName, r.ID, t.ProjectID)
			return err
		})
		conn.Repo, conn.RepoID = r.FullName, r.ID
	}
	return github.SecretsTarget{Repo: r.FullName, RepoID: r.ID, Env: t.GHEnv}, nil
}

// syncTarget brings GitHub up to date: it sends what changed and removes what envx created and nobody has any more.
func (a *App) syncTarget(ctx context.Context, t *target, out *outcome) error {
	want, from, err := a.wanted(t, out)
	if err != nil {
		return err
	}
	conn, err := a.connectionOf(t.ProjectID)
	if err != nil {
		return err
	}
	if len(want) == 0 && len(t.Synced) == 0 {
		return nil
	}
	taken, err := a.taken(t, conn)
	if err != nil {
		return internal(err)
	}
	tooLong := map[string]bool{}
	for k, why := range out.skipped {
		if why == "size" {
			tooLong[strings.ToUpper(t.Prefix+k)] = true
		}
	}
	var send, fresh, drop []string
	for _, name := range sorted(want) {
		if by := taken[name]; by != "" {
			out.skipped[from[name]] = "target:" + by
			delete(t.Synced, name)
			delete(t.Sent, name)
			continue
		}
		if t.Sent[name] != a.fingerprint(t.ID, name, want[name]) || !t.Synced[name] {
			send = append(send, name)
			if !t.Synced[name] {
				fresh = append(fresh, name)
			}
		}
	}
	for _, name := range sorted(t.Synced) {
		if _, ok := want[name]; ok {
			continue
		}
		if taken[name] != "" { // another target looks after it now
			delete(t.Synced, name)
			delete(t.Sent, name)
			continue
		}
		if tooLong[name] { // it can't be sent, so it keeps its old value: better than none
			continue
		}
		drop = append(drop, name)
	}
	if len(send)+len(drop) == 0 {
		return nil
	}

	gh := a.githubClient(conn.Token)
	st, err := a.openRepo(ctx, gh, t, conn)
	if err != nil {
		return a.note(conn, err)
	}
	var pk *github.PublicKey
	if len(send) > 0 {
		pk, err = gh.PublicKey(ctx, st)
		if t.GHEnv != "" && github.IsStatus(err, 404) {
			denied := err
			if err = gh.EnsureEnvironment(ctx, st.Repo, t.GHEnv); err == nil {
				if pk, err = gh.PublicKey(ctx, st); err != nil {
					err = denied
				}
			}
		}
		if err != nil {
			return a.note(conn, err)
		}
	}
	if len(fresh) > 0 {
		there, err := gh.SecretNames(ctx, st)
		if err != nil {
			return a.note(conn, err)
		}
		for _, name := range fresh { // somebody made it by hand; its value can't be read back, so it isn't replaced
			if there[name] {
				out.skipped[from[name]] = "exists"
				send = slices.DeleteFunc(send, func(s string) bool { return s == name })
			} else {
				t.Synced[name] = true
			}
		}
		// Remembered before they exist: if envx stops half way, it still knows that they are its own.
		if _, err := a.db.Exec(`UPDATE sync_targets SET synced_keys=? WHERE id=?`, toJSON(sorted(t.Synced)), t.ID); err != nil {
			return internal(err)
		}
	}
	var refused error
	open := map[string]bool{} // may have got there, although the answer was no success
	defer func() {
		for _, name := range fresh { // not there: it stops being envx's own, somebody may make it by hand
			if t.Sent[name] == "" && !open[name] {
				delete(t.Synced, name)
			}
		}
	}()
	for _, name := range send {
		if err := gh.PutSecret(ctx, st, name, pk, want[name]); err != nil {
			var e *github.Error
			open[name] = !errors.As(err, &e) || e.Status >= 500 || e.Status == 408
			if errors.As(err, &e) && e.Wait == 0 && (e.Status == 400 || e.Status == 409 || e.Status == 422) { // only this one
				if refused == nil {
					refused = fmt.Errorf("%s: %w", name, err)
				}
				continue
			}
			return a.note(conn, err)
		}
		t.Sent[name] = a.fingerprint(t.ID, name, want[name])
		out.sent = append(out.sent, name)
	}
	if err := a.dropSecrets(ctx, gh, st, t, drop, out); err != nil {
		return a.note(conn, err)
	}
	a.sync.unlimited(conn.Token)
	if refused != nil && len(want) > 100 {
		refused = fmt.Errorf("%w. GitHub keeps at most 100 secrets per repository or environment, and this target has %d", refused, len(want))
	}
	return refused
}

func (a *App) dropSecrets(ctx context.Context, gh *github.Client, st github.SecretsTarget, t *target, names []string, out *outcome) error {
	for _, name := range names {
		if err := gh.DeleteSecret(ctx, st, name); err != nil {
			return err
		}
		delete(t.Synced, name)
		delete(t.Sent, name)
		out.removed = append(out.removed, name)
	}
	return nil
}

// note remembers a rate limit for everything that uses the same token.
func (a *App) note(conn *connection, err error) error {
	var e *github.Error
	if errors.As(err, &e) && e.Wait > 0 {
		e.Wait = a.sync.limited(conn.Token, e.Wait)
	}
	return err
}

func (o *outcome) changed() bool { return len(o.sent)+len(o.removed) > 0 }

// String: numbers first, because a long list of names is cut off in the log.
func (o *outcome) String() string {
	s := fmt.Sprintf("%d sent, %d removed", len(o.sent), len(o.removed))
	if len(o.sent) > 0 {
		s += "; sent " + strings.Join(o.sent, ", ")
	}
	if len(o.removed) > 0 {
		s += "; removed " + strings.Join(o.removed, ", ")
	}
	return s
}

// ---------- after a run ----------

// verdict is how a run ends for the queue, the audit log and the people who should know.
type verdict struct {
	status    string
	failed    bool
	fails     int
	retryAt   int64 // 0 = leave as it is
	pending   bool  // still something to do
	news      string
	stillFail bool
}

func (a *App) judge(ctx context.Context, t *target, ok string, err error) verdict {
	v := verdict{status: ok, fails: t.Fails}
	var e *github.Error
	switch {
	case err == nil:
		if v.fails = 0; t.Fails > 0 {
			v.news = "recovered"
		}
	case errors.Is(err, errPaused), ctx.Err() != nil: // interrupted, by a restart or by somebody changing the setup
		v.status, v.pending = t.Status, true
	case errors.As(err, &e) && e.Wait > 0: // not a failure: GitHub is only busy
		v.pending, v.retryAt = true, untilUnix(e.Wait)
		v.status = "waiting: GitHub asked for a pause until " + time.Unix(v.retryAt, 0).UTC().Format("15:04") + " UTC"
	default:
		v.status, v.failed, v.pending, v.fails = "error: "+clip(err.Error(), 500), true, true, t.Fails+1
		v.retryAt = untilUnix(a.sync.nextTry(v.fails))
		if v.stillFail = t.Fails > 0; !v.stillFail {
			v.news = "failed"
		}
	}
	return v
}

func (a *App) finishRun(ctx context.Context, t *target, sc *scopeCtx, out *outcome, err error) {
	ok := "ok: up to date"
	if out.changed() {
		ok = fmt.Sprintf("ok: %d set, %d removed", len(out.sent), len(out.removed))
	}
	if n := len(out.skipped); n > 0 {
		ok += fmt.Sprintf(", %d skipped", n)
	}
	v := a.judge(ctx, t, ok, err)
	ev := a.syncEvent(sc, out, v, err)
	next, at := syncClean, now()
	if v.pending {
		next = syncWaiting
	}
	skipped := toJSON(out.skipped)
	if errors.Is(err, errPaused) || ctx.Err() != nil {
		at, skipped = 0, ""
	}
	a.save(ev, func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE sync_targets SET synced_keys=?,sent=CASE dirty WHEN 3 THEN '{}' ELSE ? END,skipped=CASE ? WHEN '' THEN skipped ELSE ? END,last_sync_at=max(last_sync_at,?),last_status=?,fails=?,
		    retry_at=CASE WHEN ?>0 THEN ? ELSE retry_at END,dirty=CASE dirty WHEN 2 THEN ? ELSE dirty END WHERE id=?`,
			toJSON(sorted(t.Synced)), toJSON(t.Sent), skipped, skipped, at, v.status, v.fails, v.retryAt, v.retryAt, next, t.ID)
		if err == nil && v.retryAt > 0 && !v.failed { // the pause is for the token, so for all of its targets
			_, err = tx.Exec(`UPDATE sync_targets SET retry_at=max(retry_at,?) WHERE project_id=? AND (dirty>0 OR removing=1)`, v.retryAt, t.ProjectID)
		}
		return err
	})
	a.tellAbout(t, sc, v)
}

// save writes the result and its audit event together.
func (a *App) save(ev *event, write func(*sql.Tx) error) {
	err := func() error {
		a.auditMu.Lock()
		defer a.auditMu.Unlock()
		tx, err := a.db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if err := write(tx); err != nil {
			return err
		}
		if ev != nil {
			if err := a.writeEvent(tx, ev, nil); err != nil {
				return err
			}
		}
		return tx.Commit()
	}()
	if err != nil && a.ctx.Err() == nil {
		log.Printf("github sync: %v", err)
		a.sleep(time.Second) // the target is tried again; don't let a full disk turn that into a busy loop
	}
}

// syncEvent: one event for a run that changed something, failed for the first time or works again. Never for a retry.
func (a *App) syncEvent(sc *scopeCtx, out *outcome, v verdict, err error) *event {
	if !out.changed() && v.news == "" {
		return nil
	}
	action, detail := "github.sync", out.String()
	switch {
	case v.news == "failed":
		action = "github.sync.failed"
		if detail = clip(err.Error(), 400); out.changed() {
			detail += " (" + out.String() + ")"
		}
	case v.news == "recovered":
		action = "github.sync.recovered"
	case v.stillFail:
		detail += "; the rest still fails"
	}
	ev := newEvent(&Principal{}, sc.acc.Org.ID, sc.acc.Proj.ID, action, scopeLabel(sc), detail)
	ev.Actor = "envx"
	return ev
}

// tellAbout sends the news of a target: once when it stops working and once when it works again. When one cause, like
// an expired token, stops all targets of a project, that is one message and not twenty.
func (a *App) tellAbout(t *target, sc *scopeCtx, v verdict) {
	var n int
	others := `SELECT COUNT(*) FROM sync_targets t WHERE t.project_id=? AND t.id<>? AND t.fails>0 AND ` + liveTarget
	switch v.news {
	case "failed":
		a.db.QueryRow(others+` AND t.last_status=?`, t.ProjectID, t.ID, v.status).Scan(&n)
	case "recovered":
		a.db.QueryRow(others, t.ProjectID, t.ID).Scan(&n)
	default:
		return
	}
	if n > 0 || a.ctx.Err() != nil {
		return
	}
	var repo, by string
	a.db.QueryRow(`SELECT repo,created_by FROM integrations WHERE project_id=?`, t.ProjectID).Scan(&repo, &by)
	where := sc.acc.Proj.Slug + " " + scopeLabel(sc)
	ev := newEvent(&Principal{}, sc.acc.Org.ID, sc.acc.Proj.ID, "github.sync."+v.news, scopeLabel(sc), repo)
	ev.Actor, ev.Project = "envx", sc.acc.Proj.Slug
	subject, body := where+" reaches GitHub again", fmt.Sprintf("envx sends %s to %s again. Nothing is left to do.\n", where, repo)
	if v.news == "failed" {
		reason := strings.TrimPrefix(v.status, "error: ")
		ev.Detail = repo + ": " + reason
		subject = where + " could not be sent to GitHub"
		body = fmt.Sprintf("envx could not send %s to %s:\n\n%s\n\nGitHub keeps the old values until this works. envx tries again by itself, at least once an hour, and tells you when it works.\n", where, repo, reason)
	}
	a.alert(ev)
	a.mailUsers(a.stillHere(sc.acc.Org.ID, t.CreatedBy, by), subject, body)
}

// stillHere returns the ids of these people as far as they belong to the organization, or else of its owners.
func (a *App) stillHere(orgID string, emails ...string) []string {
	var ids []string
	add := func(id, _ string, _ int) {
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	for _, e := range emails {
		a.each(`SELECT u.id,'' FROM users u JOIN members m ON m.user_id=u.id AND m.org_id=? WHERE u.email=? AND u.disabled=0`, []any{orgID, e}, add)
	}
	if len(ids) == 0 {
		a.each(`SELECT u.id,'' FROM users u JOIN members m ON m.user_id=u.id AND m.org_id=? WHERE m.role='owner' AND u.disabled=0`, []any{orgID}, add)
	}
	return ids
}

// ---------- cleaning up in GitHub ----------

// removeTarget deletes what a target created in GitHub, and then the target. What can't be deleted stays on the list
// and is tried again. The error is only for the person who is waiting for the answer.
func (a *App) removeTarget(ctx context.Context, t *target, sc *scopeCtx) (*outcome, error) {
	out := &outcome{}
	err := func() error {
		if len(t.Synced) == 0 {
			return nil
		}
		conn, err := a.connectionOf(t.ProjectID)
		if err != nil {
			return err
		}
		ns, err := a.neighbours(t.ID, conn, t.GHEnv)
		if err != nil {
			return internal(err)
		}
		for _, n := range ns { // written by another target as well: that one keeps it
			for name := range n.synced {
				delete(t.Synced, name)
			}
		}
		gh := a.githubClient(conn.Token)
		st, err := a.openRepo(ctx, gh, t, conn)
		if err == nil {
			err = a.dropSecrets(ctx, gh, st, t, sorted(t.Synced), out)
		}
		return a.note(conn, err)
	}()
	v := a.judge(ctx, t, "ok", err)
	ev := a.syncEvent(sc, out, v, err)
	if ev != nil && v.news != "failed" {
		ev.Action = "github.cleanup"
	}
	a.save(ev, func(tx *sql.Tx) error {
		if err != nil {
			_, err := tx.Exec(`UPDATE sync_targets SET synced_keys=?,last_sync_at=?,last_status=?,fails=?,retry_at=? WHERE id=?`, toJSON(sorted(t.Synced)), now(), v.status, v.fails, v.retryAt, t.ID)
			return err
		}
		if _, err := tx.Exec(`DELETE FROM sent_vars WHERE target_id=?`, t.ID); err != nil { // it is gone there
			return err
		}
		return a.forgetTarget(tx, t)
	})
	if v.news == "failed" {
		a.tellAbout(t, sc, v)
	}
	return out, err
}

// forgetTarget deletes a target, the connection if it was only kept for the cleanup, and lets targets that had to
// leave a name to this one try again.
func (a *App) forgetTarget(tx *sql.Tx, t *target) error {
	if _, err := tx.Exec(`DELETE FROM sync_targets WHERE id=?`, t.ID); err != nil {
		return err
	}
	for _, q := range []string{
		`DELETE FROM integrations WHERE project_id=? AND removing=1 AND NOT EXISTS(SELECT 1 FROM sync_targets t WHERE t.project_id=integrations.project_id)`,
		`UPDATE sync_targets SET dirty=1,retry_at=0 WHERE project_id=? AND auto=1 AND removing=0 AND dirty=0 AND skipped LIKE '%"target:%'`,
	} {
		if _, err := tx.Exec(q, t.ProjectID); err != nil {
			return err
		}
	}
	return nil
}
