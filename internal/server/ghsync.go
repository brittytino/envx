package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/brittytino/envx/internal/github"
	"github.com/brittytino/envx/internal/vault"
)

// Keeping GitHub Actions secrets up to date: the HTTP side. The queue is in syncqueue.go, the work in syncrun.go.

var prefixRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func changed(r *changeResult) bool { return len(r.Created)+len(r.Updated)+len(r.Deleted) > 0 }

// skipReasons explains why a variable isn't in GitHub.
var skipReasons = map[string]string{
	"name":   "GitHub doesn't allow this name",
	"size":   "GitHub's limit for a secret is 48 KB",
	"exists": "GitHub already has a secret with this name that envx didn't create, so envx leaves it alone",
	"target": "%s already sends a secret with this name to the same place",
	"case":   "GitHub ignores upper and lower case, so this is the same secret as %s",
}

type skippedVar struct {
	Key  string `json:"key"`
	Why  string `json:"why"`
	Text string `json:"text"`
}

func skippedList(js string) []skippedVar {
	m := map[string]string{}
	json.Unmarshal([]byte(js), &m)
	out := []skippedVar{}
	for _, k := range sorted(m) {
		why, arg, _ := strings.Cut(m[k], ":")
		out = append(out, skippedVar{k, why, strings.Replace(skipReasons[why], "%s", arg, 1)})
	}
	return out
}

type targetRow struct {
	ID         string       `json:"id"`
	Env        string       `json:"env"`
	Service    string       `json:"service"`
	GHEnv      string       `json:"github_environment"`
	Prefix     string       `json:"prefix"`
	Auto       bool         `json:"auto"`
	State      string       `json:"state"` // ok | error | queued | running
	Removing   bool         `json:"removing"`
	Synced     int          `json:"synced"`
	Skipped    []skippedVar `json:"skipped"`
	LastSyncAt int64        `json:"last_sync_at"`
	LastStatus string       `json:"last_status"`
	RetryAt    int64        `json:"retry_at"` // when envx tries again; 0 if nothing is planned
	CreatedBy  string       `json:"created_by"`
}

func syncStateName(dirty, fails int, removing bool, status string) string {
	switch {
	case dirty == syncRunning:
		return "running"
	case dirty == syncResend, fails == 0 && (dirty == syncWaiting || removing):
		return "queued"
	case fails > 0, strings.HasPrefix(status, "error"):
		return "error"
	case strings.HasPrefix(status, "held"):
		return "held"
	}
	return "ok"
}

func (a *App) targetRows(projID string) ([]*targetRow, error) {
	rows, err := a.db.Query(`SELECT t.id,e.slug,COALESCE(s.name,''),t.gh_environment,t.prefix,t.auto,t.synced_keys,t.skipped,t.last_sync_at,t.last_status,t.dirty,t.fails,t.retry_at,t.removing,t.created_by
	  FROM sync_targets t JOIN environments e ON e.id=t.env_id LEFT JOIN services s ON s.id=t.service_id
	  WHERE t.project_id=? AND e.deleted_at=0 AND (t.service_id='' OR s.deleted_at=0) ORDER BY e.position,s.name,t.created_at`, projID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*targetRow{}
	for rows.Next() {
		t := &targetRow{}
		var synced, skipped string
		var dirty, fails int
		if err := rows.Scan(&t.ID, &t.Env, &t.Service, &t.GHEnv, &t.Prefix, &t.Auto, &synced, &skipped, &t.LastSyncAt, &t.LastStatus, &dirty, &fails, &t.RetryAt, &t.Removing, &t.CreatedBy); err != nil {
			return nil, err
		}
		t.Synced, t.Skipped, t.State = len(nameSet(synced)), skippedList(skipped), syncStateName(dirty, fails, t.Removing, t.LastStatus)
		if dirty == syncClean && !t.Removing {
			t.RetryAt = 0
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (a *App) handleGitHubGet(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	out := map[string]any{"login_enabled": a.githubEnabled(), "connected": false, "targets": []any{}, "token_by": "", "token_at": 0}
	var repo, by string
	var at int64
	var removing, here bool
	err = a.db.QueryRow(`SELECT repo,created_by,token_at,removing,EXISTS(SELECT 1 FROM users u JOIN members m ON m.user_id=u.id WHERE m.org_id=? AND u.email=i.created_by AND u.disabled=0) FROM integrations i WHERE project_id=?`, acc.Org.ID, acc.Proj.ID).
		Scan(&repo, &by, &at, &removing, &here)
	if err == sql.ErrNoRows {
		writeJSON(w, 200, out)
		return nil
	} else if err != nil {
		return unavailable(err)
	}
	if removing { // disconnected, but not everything is gone from GitHub yet
		left, problem, err := a.leftovers(acc.Proj.ID)
		if err != nil {
			return err
		}
		out["cleanup"] = map[string]any{"repo": repo, "left": left, "error": problem}
		writeJSON(w, 200, out)
		return nil
	}
	targets, err := a.targetRows(acc.Proj.ID)
	if err != nil {
		return err
	}
	out["connected"], out["repo"], out["targets"] = true, repo, targets
	out["token_by"], out["token_at"], out["token_by_left"] = by, at, !here
	writeJSON(w, 200, out)
	return nil
}

// leftovers counts the secrets that still have to be deleted from GitHub, with the last problem on the way.
func (a *App) leftovers(projID string) (int, string, error) {
	n, problem := 0, ""
	err := a.each(`SELECT synced_keys,last_status,fails FROM sync_targets WHERE project_id=? AND removing=1`, []any{projID}, func(synced, status string, fails int) {
		n += len(nameSet(synced))
		if fails > 0 {
			problem = strings.TrimPrefix(status, "error: ")
		}
	})
	return n, problem, err
}

// standing is canRead without temporary access: a copy in GitHub stays when that ends.
func (acc *Access) standing(e *Env) bool { return rank[acc.Role] >= rank[e.ReadRole] }

// closedEnv returns an environment that this project sends to GitHub and that the caller may not open. They must not
// decide where its values go. What is in the trash counts too.
func (a *App) closedEnv(acc *Access, targetID string) (string, error) {
	rows, err := a.db.Query(`SELECT DISTINCT CASE WHEN e.old_slug<>'' THEN e.old_slug ELSE e.slug END,e.read_role FROM sync_targets t JOIN environments e ON e.id=t.env_id WHERE t.project_id=? AND (?='' OR t.id=?)`, acc.Proj.ID, targetID, targetID)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	for rows.Next() {
		var e Env
		if err := rows.Scan(&e.Slug, &e.ReadRole); err != nil {
			return "", err
		}
		if !acc.standing(&e) {
			return e.Slug, nil
		}
	}
	return "", rows.Err()
}

func (a *App) cleanRepo(s string) string {
	s = strings.TrimSpace(s)
	for _, pre := range []string{orDefault(a.cfg.GitHubURL, github.DefaultURL), github.DefaultURL, "github.com", "git@github.com:"} {
		if len(s) > len(pre) && strings.EqualFold(s[:len(pre)], pre) {
			s = strings.TrimPrefix(s[len(pre):], "/")
		}
	}
	return strings.TrimSuffix(strings.TrimSuffix(s, "/"), ".git")
}

// githubRefusal turns a problem with GitHub into an answer for the person at the keyboard.
func githubRefusal(err error) error {
	var e *github.Error
	msg := err.Error()
	if errors.As(err, &e) && e.SSOURL != "" {
		msg += ". Open " + e.SSOURL
	}
	if errors.As(err, &e) && e.Wait > 0 {
		return errf(429, "%s. Try again in %s", msg, e.Wait.Round(time.Second))
	}
	return errf(400, "%s", msg)
}

func (a *App) handleGitHubConnect(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	var in struct{ Repo, Token string }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	repo, token := a.cleanRepo(in.Repo), strings.TrimSpace(in.Token)
	if !github.ValidRepo(repo) {
		return errf(400, "repository must look like owner/name")
	}
	old, err := a.connectionOf(acc.Proj.ID)
	var ae *apiErr
	if err != nil && !(errors.As(err, &ae) && ae.code == 404) && token == "" {
		return err // with a new token, an unreadable old one doesn't matter
	}
	switch {
	case old != nil && old.Removing:
		return errf(409, "envx is still deleting its secrets from %s. Try again in a moment, or disconnect without deleting to leave the rest there", old.Repo)
	case token == "" && old == nil:
		return errf(400, "a GitHub token is required")
	case token == "" && !strings.EqualFold(repo, old.Repo):
		return errf(400, "the stored token was given by %s for %s, and envx uses it for nothing else. Enter a token for %s", old.By, old.Repo, repo)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	fresh := token != ""
	if !fresh {
		token = old.Token
	}
	gh := a.githubClient(token)
	info, err := gh.Repo(ctx, repo)
	if err != nil {
		return githubRefusal(err)
	}
	if info.Archived {
		return errf(400, "%s is archived, so its secrets can't be changed", info.FullName)
	}
	moved := old != nil && !sameRepo(old, info)
	if moved && !fresh { // the name was taken over by another repository
		return errf(400, "%s is no longer the repository that was connected. Enter a new token to connect it", old.Repo)
	}
	if moved { // whoever chooses the repository can read what is sent there
		if env, err := a.closedEnv(acc, ""); err != nil {
			return err
		} else if env != "" {
			return errf(403, "this project sends %s to GitHub, and you can't open %s, so you can't send it to another repository", env, env)
		}
	}
	out := map[string]any{"repo": info.FullName, "private": info.Private, "left_behind": 0, "warning": ""}
	if _, err := gh.PublicKey(ctx, github.SecretsTarget{Repo: info.FullName}); err != nil {
		out["warning"] = err.Error() // enough for a token that is only meant for GitHub environments
	}
	left, err := a.storeConnection(ctx, p, acc, old, info, token, fresh, moved)
	if err != nil {
		return err
	}
	out["left_behind"] = left
	writeJSON(w, 200, out)
	return nil
}

func sameRepo(c *connection, r *github.Repo) bool {
	if c.RepoID != 0 {
		return c.RepoID == r.ID
	}
	return strings.EqualFold(c.Repo, r.FullName)
}

// storeConnection saves repository and token. In a new repository nothing belongs to envx yet, so everything is sent
// again and nothing is deleted there; what envx created in the old one stays, and the answer says how much.
func (a *App) storeConnection(ctx context.Context, p *Principal, acc *Access, old *connection, info *github.Repo, token string, fresh, moved bool) (left int, err error) {
	release, err := a.sync.hold(ctx, acc.Proj.ID)
	if err != nil {
		return 0, err
	}
	defer release()
	tx, err := a.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	pr := *acc.Proj // read again: the project's key may have been replaced while GitHub answered
	if err := tx.QueryRow(`SELECT wrapped_dek FROM projects WHERE id=?`, pr.ID).Scan(&pr.Wrapped); err != nil {
		return 0, err
	}
	dek, err := a.dek(&pr)
	if err != nil {
		return 0, err
	}
	enc, err := vault.Seal(dek, []byte(token), tokenAAD(pr.ID))
	if err != nil {
		return 0, err
	}
	if fresh {
		_, err = tx.Exec(`INSERT INTO integrations(id,project_id,kind,repo,repo_id,token_enc,created_by,created_at,token_at) VALUES(?,?,?,?,?,?,?,?,?)
		  ON CONFLICT(project_id) DO UPDATE SET repo=excluded.repo,repo_id=excluded.repo_id,token_enc=excluded.token_enc,created_by=excluded.created_by,token_at=excluded.token_at`,
			newID(), acc.Proj.ID, "github", info.FullName, info.ID, enc, p.User.Email, now(), now())
	} else {
		_, err = tx.Exec(`UPDATE integrations SET repo=?,repo_id=? WHERE project_id=?`, info.FullName, info.ID, acc.Proj.ID)
	}
	if err != nil {
		return 0, err
	}
	if moved {
		rows, err := tx.Query(`SELECT synced_keys FROM sync_targets WHERE project_id=?`, acc.Proj.ID)
		if err != nil {
			return 0, err
		}
		for rows.Next() {
			var js string
			rows.Scan(&js)
			left += len(nameSet(js))
		}
		rows.Close()
		// what stays in the old repository keeps its entry
		if _, err := tx.Exec(`UPDATE sent_vars SET target_id=target_id||'~'||? WHERE target_id IN (SELECT id FROM sync_targets WHERE project_id=?)`, newID(), acc.Proj.ID); err != nil {
			return 0, err
		}
		_, err = tx.Exec(`UPDATE sync_targets SET synced_keys='[]',sent='{}',skipped='{}',last_status='',last_sync_at=0,fails=0,retry_at=0,dirty=CASE WHEN auto=1 OR dirty>0 THEN 1 ELSE 0 END WHERE project_id=?`, acc.Proj.ID)
		if err != nil {
			return 0, err
		}
	} else if _, err := tx.Exec(`UPDATE sync_targets SET dirty=max(dirty,1),retry_at=0 WHERE project_id=? AND (dirty>0 OR fails>0)`, acc.Proj.ID); err != nil { // the new token may be what they waited for
		return 0, err
	}
	detail := ""
	switch {
	case moved:
		detail = fmt.Sprintf("new token, was %s with the token of %s; %d secrets stay there", old.Repo, old.By, left)
	case fresh && old != nil:
		detail = "new token, replaces the one of " + old.By
	case fresh:
		detail = "new token"
	}
	if err := a.writeEvent(tx, newEvent(p, acc.Org.ID, acc.Proj.ID, "github.connect", info.FullName, detail), nil); err != nil {
		return 0, err
	}
	return left, tx.Commit()
}

// removeFew is how many secrets are deleted while the person waits. More than that happens in the background.
const removeFew = 25

func (a *App) handleGitHubDisconnect(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	var repo string
	if err := a.db.QueryRow(`SELECT repo FROM integrations WHERE project_id=?`, acc.Proj.ID).Scan(&repo); err == sql.ErrNoRows {
		return errf(404, "GitHub is not connected for this project")
	} else if err != nil {
		return unavailable(err)
	}
	return a.takeOut(w, r, p, acc, "", "github.disconnect", repo)
}

func (a *App) handleTargetDelete(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	t, err := a.loadTarget(r.PathValue("id"))
	if err != nil {
		return err
	}
	if t.ProjectID != acc.Proj.ID {
		return errNotFound
	}
	sc, _, ok, err := a.targetScope(t.ID)
	if err != nil || !ok {
		return errNotFound
	}
	return a.takeOut(w, r, p, acc, t.ID, "github.target.delete", scopeLabel(sc))
}

// takeOut removes one target, or the whole connection when id is empty. With ?purge=1 the secrets that envx created
// are deleted from GitHub first. The answer says what is really gone: {purged, left, error}, with 202 while envx is
// still at it. Without purge=1 it also ends a cleanup that can't be finished.
func (a *App) takeOut(w http.ResponseWriter, r *http.Request, p *Principal, acc *Access, id, action, what string) error {
	purge := r.URL.Query().Get("purge") == "1"
	if purge {
		if env, err := a.closedEnv(acc, id); err != nil {
			return err
		} else if env != "" {
			return errf(403, "you can't open %s, so you can't delete its secrets from GitHub. You can disconnect without deleting them", env)
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	release, err := a.sync.hold(ctx, acc.Proj.ID)
	if err != nil {
		return err
	}
	defer release()
	ids, total := []string{}, 0
	if err := a.each(`SELECT id,synced_keys FROM sync_targets WHERE project_id=? AND (?='' OR id=?)`, []any{acc.Proj.ID, id, id}, func(tid, synced string, _ int) {
		ids = append(ids, tid)
		total += len(nameSet(synced))
	}); err != nil {
		return err
	}
	purge = purge && total > 0

	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	detail := fmt.Sprintf("%d secrets stay in GitHub", total)
	if purge {
		detail = fmt.Sprintf("deletes %d secrets from GitHub", total)
		if _, err := tx.Exec(`UPDATE sync_targets SET removing=1,dirty=0,fails=0,retry_at=0,last_status='' WHERE project_id=? AND (?='' OR id=?)`, acc.Proj.ID, id, id); err != nil {
			return err
		}
		if id == "" {
			if _, err := tx.Exec(`UPDATE integrations SET removing=1 WHERE project_id=?`, acc.Proj.ID); err != nil {
				return err
			}
		}
	} else {
		for _, tid := range ids {
			if err := a.forgetTarget(tx, &target{ID: tid, ProjectID: acc.Proj.ID}); err != nil {
				return err
			}
		}
		if id == "" {
			if _, err := tx.Exec(`DELETE FROM integrations WHERE project_id=?`, acc.Proj.ID); err != nil {
				return err
			}
		}
	}
	if err := a.writeEvent(tx, newEvent(p, acc.Org.ID, acc.Proj.ID, action, what, detail), nil); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if !purge {
		writeJSON(w, 200, map[string]any{"ok": true, "purged": 0, "left": total})
		return nil
	}
	if total > removeFew {
		writeJSON(w, 202, map[string]any{"ok": true, "purged": 0, "left": total, "removing": true})
		return nil
	}
	purged := 0
	for _, tid := range ids {
		t, err := a.loadTarget(tid)
		if err != nil {
			return err
		}
		sc, _, ok, err := a.targetScope(tid)
		if err != nil || !ok {
			return errNotFound
		}
		out, err := a.removeTarget(ctx, t, sc)
		purged += len(out.removed)
		if err != nil { // the rest goes on in the background
			writeJSON(w, 202, map[string]any{"ok": true, "purged": purged, "left": total - purged, "removing": true, "error": err.Error()})
			return nil
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "purged": purged, "left": total - purged})
	return nil
}

func (a *App) handleTargetCreate(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	var in struct {
		Env               string `json:"env"`
		Service           string `json:"service"`
		GitHubEnvironment string `json:"github_environment"`
		Prefix            string `json:"prefix"`
		Auto              *bool  `json:"auto"`
		Replace           bool   `json:"replace"` // take over secrets that somebody made by hand
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	conn, err := a.connectionOf(acc.Proj.ID)
	var ae *apiErr
	if (errors.As(err, &ae) && ae.code == 404) || (err == nil && conn.Removing) {
		return errf(400, "connect a GitHub repository first")
	} else if err != nil {
		return err
	}
	env, err := a.envFor(acc.Proj.ID, in.Env)
	if err != nil {
		return err
	}
	sid, err := a.serviceFor(acc.Proj.ID, in.Service)
	if err != nil {
		return err
	}
	if !acc.canRead(env, sid) {
		return errf(403, "you can't open %s, so you can't send it to GitHub", env.Slug)
	}
	if !acc.standing(env) {
		return errf(403, "your access to %s is temporary, and the copy in GitHub would outlast it", env.Slug)
	}
	in.GitHubEnvironment = strings.TrimSpace(in.GitHubEnvironment)
	if in.GitHubEnvironment != "" && !github.ValidEnvName(in.GitHubEnvironment) {
		return errf(400, "GitHub doesn't allow this environment name: at most 255 characters, without quotes, commas, semicolons or backslashes")
	}
	if in.Prefix != "" && !prefixRe.MatchString(in.Prefix) {
		return errf(400, "prefix may contain only letters, digits and underscores")
	}
	t := &target{ID: newID(), ProjectID: acc.Proj.ID, EnvID: env.ID, ServiceID: sid, GHEnv: in.GitHubEnvironment, Prefix: in.Prefix, Auto: in.Auto == nil || *in.Auto}
	names, err := a.secretNames(env.ID, sid, in.Prefix)
	if err != nil {
		return err
	}
	if err := a.checkConflict(acc, t, conn, names); err != nil {
		return err
	}
	synced := map[string]bool{}
	if in.Replace {
		synced = names
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO sync_targets(id,project_id,env_id,service_id,gh_environment,prefix,auto,synced_keys,dirty,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		t.ID, acc.Proj.ID, env.ID, sid, in.GitHubEnvironment, in.Prefix, t.Auto, toJSON(sorted(synced)), t.Auto, p.User.Email, now()); err != nil {
		return err
	}
	detail := "to the " + place(conn.Repo, in.GitHubEnvironment)
	if in.Prefix != "" {
		detail += ", names start with " + in.Prefix
	}
	if in.Replace {
		detail += ", replaces secrets that exist there"
	}
	if acc.Org.needsApproval(env) {
		detail += "; changes here need approval, the copy in GitHub follows what is approved"
	}
	if err := a.writeEvent(tx, newEvent(p, acc.Org.ID, acc.Proj.ID, "github.target", env.Slug+"/"+orDefault(in.Service, "shared"), detail), nil); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	a.sync.wake()
	writeJSON(w, 201, map[string]string{"id": t.ID})
	return nil
}

func place(repo, ghEnv string) string {
	if ghEnv != "" {
		return fmt.Sprintf("GitHub environment %q of %s", ghEnv, repo)
	}
	return "repository secrets of " + repo
}

// secretNames lists what a target would create in GitHub right now.
func (a *App) secretNames(envID, svcID, prefix string) (map[string]bool, error) {
	out := map[string]bool{}
	err := a.each(`SELECT DISTINCT key,'' FROM secrets WHERE env_id=? AND service_id IN (?,'')`, []any{envID, svcID}, func(k, _ string, _ int) {
		if n := strings.ToUpper(prefix + k); github.ValidSecretName(n) {
			out[n] = true
		}
	})
	return out, err
}

// checkConflict refuses a target that would write the same secrets to the same place as another one: they would keep
// overwriting each other.
func (a *App) checkConflict(acc *Access, t *target, conn *connection, names map[string]bool) error {
	ns, err := a.neighbours(t.ID, conn, t.GHEnv)
	if err != nil {
		return err
	}
	for _, n := range ns {
		theirs, err := a.secretNames(n.envID, n.svcID, n.prefix)
		if err != nil {
			return err
		}
		both := []string{}
		for name := range names {
			if theirs[name] || n.synced[name] {
				both = append(both, name)
			}
		}
		sort.Strings(both)
		// the same names by nature: the same service, or shared variables, which every service has too
		alike := strings.EqualFold(n.prefix, t.Prefix) && n.projID == t.ProjectID && (n.svcID == t.ServiceID || n.svcID == "" || t.ServiceID == "")
		if len(both) == 0 && !alike {
			continue
		}
		who := n.label
		if n.projID != t.ProjectID {
			who = "another project"
			if n.orgID == acc.Org.ID && rank[acc.OrgRole] >= rank["admin"] {
				who = "the project " + n.proj
			}
		}
		if n.removing {
			return errf(409, "envx is still deleting the secrets of %s from the same place. Try again in a moment", who)
		}
		what := "the same names"
		if len(both) > 0 {
			what = strings.Join(both[:min(len(both), 3)], ", ")
			if len(both) > 3 {
				what += fmt.Sprintf(" and %d more", len(both)-3)
			}
		}
		return errf(409, "%s already sends %s to the %s, so the two would overwrite each other. Give this one a prefix, for example %s, or its own GitHub environment", who, what, place(conn.Repo, t.GHEnv), examplePrefix(a, t))
	}
	return nil
}

func examplePrefix(a *App, t *target) string {
	name := "SHARED"
	if t.ServiceID != "" {
		name = a.serviceNames(t.ProjectID)[t.ServiceID]
	}
	p := strings.ToUpper(strings.ReplaceAll(slugify(name), "-", "_")) + "_"
	if strings.EqualFold(p, t.Prefix) || !prefixRe.MatchString(p) {
		return "APP_"
	}
	return p
}

// PATCH /github/targets/{id} {auto?, replace?}
func (a *App) handleTargetUpdate(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	var in struct {
		Auto    *bool
		Replace bool
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	release, err := a.sync.hold(ctx, acc.Proj.ID)
	if err != nil {
		return err
	}
	defer release()
	t, err := a.loadTarget(r.PathValue("id"))
	if err != nil {
		return err
	}
	sc, live, ok, err := a.targetScope(t.ID)
	if err != nil {
		return err
	}
	if !ok || !live || t.ProjectID != acc.Proj.ID || t.Removing {
		return errNotFound
	}
	if !acc.standing(sc.env) && (in.Replace || (in.Auto != nil && *in.Auto)) {
		return errf(403, "you can't open %s, so you can't send it to GitHub. You can only switch this off", sc.env.Slug)
	}
	var what []string
	auto := t.Auto
	if in.Auto != nil && *in.Auto != t.Auto {
		auto = *in.Auto
		what = append(what, map[bool]string{true: "sent automatically", false: "only sent by hand"}[auto])
	}
	if in.Replace {
		names, err := a.secretNames(t.EnvID, t.ServiceID, t.Prefix)
		if err != nil {
			return err
		}
		conn, err := a.connectionOf(t.ProjectID)
		if err != nil {
			return err
		}
		taken, err := a.taken(t, conn)
		if err != nil {
			return err
		}
		for n := range names {
			if taken[n] == "" {
				t.Synced[n] = true
			}
		}
		what = append(what, "replaces secrets that exist in GitHub")
	}
	if len(what) > 0 {
		tx, err := a.db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		// switched on again: what changed in the meantime is sent now. Switched off: nothing is waiting any more.
		if _, err := tx.Exec(`UPDATE sync_targets SET auto=?,synced_keys=?,dirty=?,retry_at=0,fails=CASE WHEN ? THEN fails ELSE 0 END WHERE id=?`, auto, toJSON(sorted(t.Synced)), auto || in.Replace, auto, t.ID); err != nil {
			return err
		}
		if err := a.writeEvent(tx, newEvent(p, acc.Org.ID, acc.Proj.ID, "github.target.update", scopeLabel(sc), strings.Join(what, ", ")), nil); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	writeJSON(w, 200, map[string]any{"id": t.ID, "auto": auto})
	return nil
}

// POST /github/sync {target?} sends everything again, also what GitHub should have already. It only puts the work in
// the queue; GET /github shows how it goes.
func (a *App) handleSyncNow(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	var in struct {
		Target string `json:"target"`
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	rows, err := a.targetRows(acc.Proj.ID)
	if err != nil {
		return err
	}
	envs, err := a.projectEnvs(acc.Proj.ID)
	if err != nil {
		return err
	}
	open := map[string]bool{}
	for _, e := range envs {
		open[e.Slug] = acc.standing(e)
	}
	ids, labels, closed := []string{}, []string{}, ""
	for _, t := range rows {
		if t.Removing || (in.Target != "" && t.ID != in.Target) {
			continue
		}
		if !open[t.Env] {
			closed = t.Env
			continue
		}
		ids, labels = append(ids, t.ID), append(labels, t.Env+"/"+orDefault(t.Service, "shared"))
	}
	if len(ids) == 0 && closed != "" {
		return errf(403, "you can't open %s, so you can't send it to GitHub", closed)
	}
	if len(ids) == 0 {
		return errf(404, "nothing is set up to be sent to GitHub yet")
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, id := range ids {
		if _, err := tx.Exec(`UPDATE sync_targets SET dirty=?,retry_at=0 WHERE id=? AND removing=0`, syncResend, id); err != nil {
			return err
		}
	}
	if err := a.writeEvent(tx, newEvent(p, acc.Org.ID, acc.Proj.ID, "github.sync.start", strings.Join(labels, ", "), "everything is sent again"), nil); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	a.sync.wake()
	writeJSON(w, 202, map[string]any{"queued": len(ids)})
	return nil
}
