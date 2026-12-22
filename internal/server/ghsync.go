package server

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/brittytino/envx/internal/github"
	"github.com/brittytino/envx/internal/vault"
)

// ---------- sync coordination ----------

type syncState struct {
	mu     sync.Mutex
	locks  map[string]*sync.Mutex
	timers map[string]*time.Timer
	delay  time.Duration
}

func (s *syncState) init() {
	s.locks = map[string]*sync.Mutex{}
	s.timers = map[string]*time.Timer{}
	s.delay = 3 * time.Second
}

func (s *syncState) lock(id string) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.locks[id] == nil {
		s.locks[id] = &sync.Mutex{}
	}
	return s.locks[id]
}

// schedule debounces: a burst of edits results in one sync.
func (s *syncState) schedule(id string, fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t := s.timers[id]; t != nil {
		t.Stop()
	}
	s.timers[id] = time.AfterFunc(s.delay, func() {
		s.mu.Lock()
		delete(s.timers, id)
		s.mu.Unlock()
		fn()
	})
}

// ---------- model ----------

type target struct {
	ID, ProjectID, EnvID, ServiceID, GHEnv, Prefix string
	Auto                                           bool
	Synced                                         []string
}

type syncResult struct {
	Target  string   `json:"target"`
	Set     int      `json:"set"`
	Deleted int      `json:"deleted"`
	Skipped []string `json:"skipped"`
	Error   string   `json:"error,omitempty"`
}

var prefixRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func tokenAAD(projID string) []byte { return []byte(projID + "|github-token") }

func (a *App) loadTarget(id string) (*target, error) {
	var t target
	var synced string
	var auto int
	err := a.db.QueryRow(`SELECT id,project_id,env_id,service_id,gh_environment,prefix,auto,synced_keys FROM sync_targets WHERE id=? AND `+live("sync_targets"), id).
		Scan(&t.ID, &t.ProjectID, &t.EnvID, &t.ServiceID, &t.GHEnv, &t.Prefix, &auto, &synced)
	if err != nil {
		return nil, errNotFound
	}
	t.Auto = auto == 1
	json.Unmarshal([]byte(synced), &t.Synced)
	return &t, nil
}

func (a *App) integration(projID string) (repo string, token string, err error) {
	var enc []byte
	if a.db.QueryRow(`SELECT repo,token_enc FROM integrations WHERE project_id=?`, projID).Scan(&repo, &enc) != nil {
		return "", "", errf(404, "GitHub is not connected for this project")
	}
	var pr Project
	if a.db.QueryRow(`SELECT id,wrapped_dek FROM projects WHERE id=? AND deleted_at=0`, projID).Scan(&pr.ID, &pr.Wrapped) != nil {
		return "", "", errNotFound
	}
	dek, err := a.dek(&pr)
	if err != nil {
		return "", "", err
	}
	pt, err := vault.Open(dek, enc, tokenAAD(projID))
	if err != nil {
		return "", "", err
	}
	return repo, string(pt), nil
}

// ---------- the sync itself ----------

func (a *App) runSync(t *target) (res *syncResult) {
	res = &syncResult{Target: t.ID, Skipped: []string{}}
	mu := a.sync.lock(t.ID)
	mu.Lock()
	defer mu.Unlock()

	// re-read under the lock so a queued run sees the latest synced_keys
	if fresh, err := a.loadTarget(t.ID); err == nil {
		t = fresh
	} else {
		res.Error = "target no longer exists"
		return
	}
	var pr Project
	if err := a.db.QueryRow(`SELECT id,org_id,name,slug,repo_url,wrapped_dek FROM projects WHERE id=?`, t.ProjectID).
		Scan(&pr.ID, &pr.OrgID, &pr.Name, &pr.Slug, &pr.RepoURL, &pr.Wrapped); err != nil {
		res.Error = "project not found"
		return
	}
	var env Env
	if err := a.db.QueryRow(`SELECT id,slug,name,read_role,write_role,position FROM environments WHERE id=?`, t.EnvID).
		Scan(&env.ID, &env.Slug, &env.Name, &env.ReadRole, &env.WriteRole, &env.Position); err != nil {
		res.Error = "environment not found"
		return
	}
	done := map[string]bool{}
	status := ""
	defer func() {
		if res.Error != "" {
			status = "error: " + res.Error
		} else {
			status = fmt.Sprintf("ok: %d set, %d removed", res.Set, res.Deleted)
			if len(res.Skipped) > 0 {
				status += fmt.Sprintf(", %d skipped", len(res.Skipped))
			}
		}
		keep := map[string]bool{}
		if res.Error == "" {
			for n := range done {
				keep[n] = true
			}
		} else { // failed midway: remember everything we may have written so it can still be cleaned up
			for n := range done {
				keep[n] = true
			}
			for _, n := range t.Synced {
				keep[n] = true
			}
		}
		names := make([]string, 0, len(keep))
		for n := range keep {
			names = append(names, n)
		}
		sort.Strings(names)
		b, _ := json.Marshal(names)
		a.db.Exec(`UPDATE sync_targets SET synced_keys=?,last_sync_at=?,last_status=? WHERE id=?`, string(b), now(), status, t.ID)
		svcName := "shared"
		if t.ServiceID != "" {
			a.db.QueryRow(`SELECT name FROM services WHERE id=?`, t.ServiceID).Scan(&svcName)
		}
		a.audit(&Principal{Tok: &Token{Name: "github-sync"}}, pr.OrgID, pr.ID, "github.sync", env.Slug+"/"+svcName, status)
	}()

	repo, token, err := a.integration(t.ProjectID)
	if err != nil {
		res.Error = err.Error()
		return
	}
	sc := &scopeCtx{acc: &Access{Org: &Org{ID: pr.OrgID}, Proj: &pr, Role: "system"}, env: &env, svcID: t.ServiceID}
	items, err := a.load(sc, true)
	if err != nil {
		log.Printf("github sync: load: %v", err)
		res.Error = "could not read variables"
		return
	}

	gh := github.NewClient(a.cfg.GitHubAPI, token)
	st := github.SecretsTarget{Repo: repo, Env: t.GHEnv}
	if t.GHEnv != "" {
		r, err := gh.Repo(repo)
		if err != nil {
			res.Error = err.Error()
			return
		}
		st.RepoID = r.ID
		if err := gh.EnsureEnvironment(repo, t.GHEnv); err != nil {
			res.Error = err.Error()
			return
		}
	}
	pk, err := gh.PublicKey(st)
	if err != nil {
		res.Error = err.Error()
		return
	}
	vals := expandRefs(itemMap(items))
	for _, it := range items {
		it.Value = vals[it.Key]
		name := t.Prefix + it.Key
		if !github.ValidSecretName(name) || len(it.Value) > 48*1024 {
			res.Skipped = append(res.Skipped, it.Key)
			continue
		}
		if err := gh.PutSecret(st, name, pk, it.Value); err != nil {
			res.Error = err.Error()
			return
		}
		done[name] = true
		res.Set++
	}
	for _, old := range t.Synced { // only ever delete what envx itself created
		if !done[old] {
			if err := gh.DeleteSecret(st, old); err != nil {
				res.Error = err.Error()
				return
			}
			res.Deleted++
		}
	}
	return
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// afterChange queues auto-sync for targets affected by a change in (env, service).
func (a *App) afterChange(sc *scopeCtx) {
	q := `SELECT id FROM sync_targets WHERE project_id=? AND env_id=? AND auto=1`
	args := []any{sc.acc.Proj.ID, sc.env.ID}
	if sc.svcID != "" { // a service-level change only affects that service's targets
		q += ` AND service_id=?`
		args = append(args, sc.svcID)
	}
	rows, err := a.db.Query(q, args...)
	if err != nil {
		return
	}
	var ids []string
	for rows.Next() {
		var id string
		rows.Scan(&id)
		ids = append(ids, id)
	}
	rows.Close()
	for _, id := range ids {
		id := id
		a.sync.schedule(id, func() {
			if t, err := a.loadTarget(id); err == nil {
				a.runSync(t)
			}
		})
	}
}

func changed(r *changeResult) bool { return len(r.Created)+len(r.Updated)+len(r.Deleted) > 0 }

// ---------- HTTP handlers ----------

func (a *App) handleGitHubGet(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	out := map[string]any{"login_enabled": a.githubEnabled(), "connected": false, "targets": []any{}}
	var repo string
	if a.db.QueryRow(`SELECT repo FROM integrations WHERE project_id=?`, acc.Proj.ID).Scan(&repo) == nil {
		out["connected"], out["repo"] = true, repo
		rows, err := a.db.Query(`SELECT t.id,e.slug,COALESCE(s.name,''),t.gh_environment,t.prefix,t.auto,t.synced_keys,t.last_sync_at,t.last_status
		  FROM sync_targets t JOIN environments e ON e.id=t.env_id LEFT JOIN services s ON s.id=t.service_id
		  WHERE t.project_id=? AND `+live("t")+` ORDER BY e.position, s.name`, acc.Proj.ID)
		if err != nil {
			return err
		}
		defer rows.Close()
		targets := []map[string]any{}
		for rows.Next() {
			var id, env, svc, ghEnv, prefix, synced, status string
			var auto int
			var at int64
			rows.Scan(&id, &env, &svc, &ghEnv, &prefix, &auto, &synced, &at, &status)
			var keys []string
			json.Unmarshal([]byte(synced), &keys)
			targets = append(targets, map[string]any{"id": id, "env": env, "service": svc, "github_environment": ghEnv,
				"prefix": prefix, "auto": auto == 1, "synced": len(keys), "last_sync_at": at, "last_status": status})
		}
		out["targets"] = targets
	}
	writeJSON(w, 200, out)
	return nil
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
	in.Repo = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(in.Repo), "https://github.com/"), ".git"))
	if !github.ValidRepo(in.Repo) {
		return errf(400, "repository must look like owner/name")
	}
	token := strings.TrimSpace(in.Token)
	var oldRepo string
	hasOld := a.db.QueryRow(`SELECT repo FROM integrations WHERE project_id=?`, acc.Proj.ID).Scan(&oldRepo) == nil
	if token == "" {
		if !hasOld {
			return errf(400, "a GitHub token is required")
		}
		_, token, err = a.integration(acc.Proj.ID) // keep existing token
		if err != nil {
			return err
		}
	}
	info, err := github.NewClient(a.cfg.GitHubAPI, token).Repo(in.Repo)
	if err != nil {
		return errf(400, "%v — check the repository name and that the token can access it", err)
	}
	dek, err := a.dek(acc.Proj)
	if err != nil {
		return err
	}
	enc, err := vault.Seal(dek, []byte(token), tokenAAD(acc.Proj.ID))
	if err != nil {
		return err
	}
	_, err = a.db.Exec(`INSERT INTO integrations(id,project_id,kind,repo,token_enc,created_by,created_at) VALUES(?,?,?,?,?,?,?)
	  ON CONFLICT(project_id) DO UPDATE SET repo=excluded.repo, token_enc=excluded.token_enc`,
		newID(), acc.Proj.ID, "github", in.Repo, enc, p.User.Email, now())
	if err != nil {
		return err
	}
	if hasOld && oldRepo != in.Repo { // names we created live in the OLD repo; never delete from the new one
		a.db.Exec(`UPDATE sync_targets SET synced_keys='[]' WHERE project_id=?`, acc.Proj.ID)
	}
	a.audit(p, acc.Org.ID, acc.Proj.ID, "github.connect", in.Repo, "")
	writeJSON(w, 200, map[string]any{"repo": info.FullName, "private": info.Private})
	return nil
}

func (a *App) handleGitHubDisconnect(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	a.db.Exec(`DELETE FROM sync_targets WHERE project_id=?`, acc.Proj.ID)
	a.db.Exec(`DELETE FROM integrations WHERE project_id=?`, acc.Proj.ID)
	a.audit(p, acc.Org.ID, acc.Proj.ID, "github.disconnect", "", "secrets already in GitHub are left in place")
	writeJSON(w, 200, map[string]bool{"ok": true})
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
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	var n int
	a.db.QueryRow(`SELECT COUNT(*) FROM integrations WHERE project_id=?`, acc.Proj.ID).Scan(&n)
	if n == 0 {
		return errf(400, "connect a GitHub repository first")
	}
	env, err := a.envFor(acc.Proj.ID, in.Env)
	if err != nil {
		return err
	}
	sid, err := a.serviceFor(acc.Proj.ID, in.Service)
	if err != nil {
		return err
	}
	if in.GitHubEnvironment != "" && !github.ValidEnvName(in.GitHubEnvironment) {
		return errf(400, "invalid GitHub environment name")
	}
	if in.Prefix != "" && !prefixRe.MatchString(in.Prefix) {
		return errf(400, "prefix may contain only letters, digits and underscores")
	}
	auto := 1
	if in.Auto != nil && !*in.Auto {
		auto = 0
	}
	id := newID()
	if _, err := a.db.Exec(`INSERT INTO sync_targets(id,project_id,env_id,service_id,gh_environment,prefix,auto,created_at) VALUES(?,?,?,?,?,?,?,?)`,
		id, acc.Proj.ID, env.ID, sid, in.GitHubEnvironment, in.Prefix, auto, now()); err != nil {
		return err
	}
	dest := "repository secrets"
	if in.GitHubEnvironment != "" {
		dest = "GitHub environment " + in.GitHubEnvironment
	}
	a.audit(p, acc.Org.ID, acc.Proj.ID, "github.target", env.Slug+"/"+orDefault(in.Service, "shared"), "→ "+dest)
	writeJSON(w, 201, map[string]string{"id": id})
	return nil
}

func (a *App) handleTargetDelete(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	t, err := a.loadTarget(r.PathValue("id"))
	if err != nil || t.ProjectID != acc.Proj.ID {
		return errNotFound
	}
	removed := 0
	if r.URL.Query().Get("purge") == "1" && len(t.Synced) > 0 { // optionally remove what we created in GitHub
		repo, token, err := a.integration(acc.Proj.ID)
		if err != nil {
			return err
		}
		gh := github.NewClient(a.cfg.GitHubAPI, token)
		st := github.SecretsTarget{Repo: repo, Env: t.GHEnv}
		if t.GHEnv != "" {
			info, err := gh.Repo(repo)
			if err != nil {
				return errf(502, "%v", err)
			}
			st.RepoID = info.ID
		}
		for _, n := range t.Synced {
			if err := gh.DeleteSecret(st, n); err != nil {
				return errf(502, "%v", err)
			}
			removed++
		}
	}
	a.db.Exec(`DELETE FROM sync_targets WHERE id=?`, t.ID)
	a.audit(p, acc.Org.ID, acc.Proj.ID, "github.target.delete", t.ID, fmt.Sprintf("%d secrets purged from GitHub", removed))
	writeJSON(w, 200, map[string]int{"purged": removed})
	return nil
}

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
	q, args := `SELECT id FROM sync_targets WHERE project_id=? AND `+live("sync_targets"), []any{acc.Proj.ID}
	if in.Target != "" {
		q += ` AND id=?`
		args = append(args, in.Target)
	}
	rows, err := a.db.Query(q, args...)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		rows.Scan(&id)
		ids = append(ids, id)
	}
	rows.Close()
	if len(ids) == 0 {
		return errf(404, "no sync targets configured")
	}
	results := []*syncResult{}
	for _, id := range ids {
		t, err := a.loadTarget(id)
		if err != nil {
			continue
		}
		results = append(results, a.runSync(t))
	}
	writeJSON(w, 200, map[string]any{"results": results})
	return nil
}

func (a *App) syncLoop() {}
