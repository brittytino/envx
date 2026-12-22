package server

import (
	"database/sql"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/brittytino/envx/internal/dotenv"
	"github.com/brittytino/envx/internal/vault"
)

const (
	maxValueLen   = 64 * 1024
	maxChangeKeys = 1000
)

type item struct {
	Key       string `json:"key"`
	Value     string `json:"value"`
	Version   int    `json:"version"`
	UpdatedBy string `json:"updated_by"`
	UpdatedAt int64  `json:"updated_at"`
	Scope     string `json:"scope"` // "shared" or service name
}

func aad(projID, envID, svcID, key string) []byte {
	return []byte(projID + "|" + envID + "|" + svcID + "|" + key)
}

func (a *App) dek(pr *Project) ([]byte, error) { return a.v.UnwrapDEK(pr.Wrapped) }

// scopeCtx bundles what every secrets endpoint needs.
type scopeCtx struct {
	acc    *Access
	env    *Env
	svcID  string
	svcRaw string
}

func (a *App) scope(p *Principal, r *http.Request, env, svc string) (*scopeCtx, error) {
	acc, err := a.projectFor(p, r.PathValue("org"), r.PathValue("proj"))
	if err != nil {
		return nil, err
	}
	if env == "" {
		return nil, errf(400, "env is required")
	}
	e, err := a.envFor(acc.Proj.ID, env)
	if err != nil {
		return nil, err
	}
	sid, err := a.serviceFor(acc.Proj.ID, svc)
	if err != nil {
		return nil, err
	}
	return &scopeCtx{acc, e, sid, svc}, nil
}

func (a *App) serviceNames(projID string) map[string]string {
	m := map[string]string{"": "shared"}
	rows, err := a.db.Query(`SELECT id,name FROM services WHERE project_id=?`, projID)
	if err != nil {
		return m
	}
	defer rows.Close()
	for rows.Next() {
		var id, n string
		rows.Scan(&id, &n)
		m[id] = n
	}
	return m
}

// load returns decrypted variables for a scope. With resolved=true the shared
// scope is merged underneath the service scope (service wins).
func (a *App) load(sc *scopeCtx, resolved bool) ([]item, error) {
	dek, err := a.dek(sc.acc.Proj)
	if err != nil {
		return nil, err
	}
	names := a.serviceNames(sc.acc.Proj.ID)
	q := `SELECT key,value,version,updated_by,updated_at,service_id FROM secrets WHERE env_id=? AND service_id=?`
	args := []any{sc.env.ID, sc.svcID}
	if resolved && sc.svcID != "" {
		q = `SELECT key,value,version,updated_by,updated_at,service_id FROM secrets WHERE env_id=? AND service_id IN (?, '')`
	}
	rows, err := a.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	merged := map[string]item{}
	for rows.Next() {
		var it item
		var enc []byte
		var sid string
		if err := rows.Scan(&it.Key, &enc, &it.Version, &it.UpdatedBy, &it.UpdatedAt, &sid); err != nil {
			return nil, err
		}
		pt, err := vault.Open(dek, enc, aad(sc.acc.Proj.ID, sc.env.ID, sid, it.Key))
		if err != nil {
			return nil, fmt.Errorf("decrypt %s: %w", it.Key, err)
		}
		it.Value, it.Scope = string(pt), names[sid]
		if cur, ok := merged[it.Key]; ok && cur.Scope != "shared" {
			continue // service value already present; shared never overrides
		}
		merged[it.Key] = it
	}
	out := make([]item, 0, len(merged))
	for _, it := range merged {
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

func (a *App) handleSecretsList(w http.ResponseWriter, r *http.Request, p *Principal) error {
	q := r.URL.Query()
	sc, err := a.scope(p, r, q.Get("env"), q.Get("service"))
	if err != nil {
		return err
	}
	if !sc.acc.canRead(sc.env, sc.svcID) {
		return errf(403, "you don't have access to the %s environment", sc.env.Slug)
	}
	items, err := a.load(sc, q.Get("resolved") == "1")
	if err != nil {
		return err
	}
	a.audit(p, sc.acc.Org.ID, sc.acc.Proj.ID, "secrets.view", scopeLabel(sc), fmt.Sprintf("%d keys", len(items)))
	writeJSON(w, 200, map[string]any{"secrets": items, "can_write": sc.acc.canWrite(sc.env)})
	return nil
}

func scopeLabel(sc *scopeCtx) string {
	s := sc.svcRaw
	if s == "" {
		s = "shared"
	}
	return sc.env.Slug + "/" + s
}

// ---------- writes ----------

type changeSet struct {
	Env     string            `json:"env"`
	Service string            `json:"service"`
	Set     map[string]string `json:"set"`
	Delete  []string          `json:"delete"`
	Replace bool              `json:"replace"` // delete keys in scope that are not in Set
}

type changeResult struct {
	Created   []string `json:"created"`
	Updated   []string `json:"updated"`
	Deleted   []string `json:"deleted"`
	Unchanged int      `json:"unchanged"`
	Skipped   int      `json:"skipped"`
}

func validateChange(set map[string]string, del []string) error {
	if len(set)+len(del) > maxChangeKeys {
		return errf(400, "too many changes in one request (max %d)", maxChangeKeys)
	}
	for k, v := range set {
		if !dotenv.KeyRe.MatchString(k) {
			return errf(400, "invalid variable name %q (use letters, digits and underscores)", k)
		}
		if len(v) > maxValueLen {
			return errf(400, "value for %s is too large", k)
		}
	}
	return nil
}

func (a *App) apply(sc *scopeCtx, set map[string]string, del []string, replace, skipExisting bool, actor string) (*changeResult, error) {
	if err := validateChange(set, del); err != nil {
		return nil, err
	}
	// `pull` writes expanded values. If one comes back unchanged, keep the stored ${REFERENCE}.
	expanded := map[string]string{}
	if items, err := a.load(sc, true); err == nil {
		expanded = expandRefs(itemMap(items))
	}
	dek, err := a.dek(sc.acc.Proj)
	if err != nil {
		return nil, err
	}
	tx, err := a.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	pid, eid, sid := sc.acc.Proj.ID, sc.env.ID, sc.svcID
	res := &changeResult{Created: []string{}, Updated: []string{}, Deleted: []string{}}

	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := set[k]
		var cur []byte
		err := tx.QueryRow(`SELECT value FROM secrets WHERE env_id=? AND service_id=? AND key=?`, eid, sid, k).Scan(&cur)
		exists := err == nil
		if err != nil && err != sql.ErrNoRows {
			return nil, err
		}
		if exists {
			old, err := vault.Open(dek, cur, aad(pid, eid, sid, k))
			if err == nil && (string(old) == v || (hasRef(string(old)) && expanded[k] == v)) {
				res.Unchanged++
				continue
			}
			if skipExisting {
				res.Skipped++
				continue
			}
		}
		enc, err := vault.Seal(dek, []byte(v), aad(pid, eid, sid, k))
		if err != nil {
			return nil, err
		}
		ver, err := nextVersion(tx, eid, sid, k)
		if err != nil {
			return nil, err
		}
		action := "create"
		if exists {
			action = "update"
			_, err = tx.Exec(`UPDATE secrets SET value=?,version=?,updated_by=?,updated_at=? WHERE env_id=? AND service_id=? AND key=?`, enc, ver, actor, now(), eid, sid, k)
			res.Updated = append(res.Updated, k)
		} else {
			_, err = tx.Exec(`INSERT INTO secrets(id,project_id,env_id,service_id,key,value,version,updated_by,updated_at) VALUES(?,?,?,?,?,?,?,?,?)`,
				newID(), pid, eid, sid, k, enc, ver, actor, now())
			res.Created = append(res.Created, k)
		}
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`INSERT INTO secret_versions(project_id,env_id,service_id,key,version,value,action,by_user,at) VALUES(?,?,?,?,?,?,?,?,?)`,
			pid, eid, sid, k, ver, enc, action, actor, now()); err != nil {
			return nil, err
		}
	}

	toDelete := map[string]bool{}
	for _, k := range del {
		toDelete[k] = true
	}
	if replace {
		rows, err := tx.Query(`SELECT key FROM secrets WHERE env_id=? AND service_id=?`, eid, sid)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var k string
			rows.Scan(&k)
			if _, keep := set[k]; !keep {
				toDelete[k] = true
			}
		}
		rows.Close()
	}
	dk := make([]string, 0, len(toDelete))
	for k := range toDelete {
		dk = append(dk, k)
	}
	sort.Strings(dk)
	for _, k := range dk {
		r, err := tx.Exec(`DELETE FROM secrets WHERE env_id=? AND service_id=? AND key=?`, eid, sid, k)
		if err != nil {
			return nil, err
		}
		if n, _ := r.RowsAffected(); n == 0 {
			continue
		}
		ver, err := nextVersion(tx, eid, sid, k)
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`INSERT INTO secret_versions(project_id,env_id,service_id,key,version,value,action,by_user,at) VALUES(?,?,?,?,?,NULL,'delete',?,?)`,
			pid, eid, sid, k, ver, actor, now()); err != nil {
			return nil, err
		}
		res.Deleted = append(res.Deleted, k)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return res, nil
}

func nextVersion(tx *sql.Tx, envID, svcID, key string) (int, error) {
	var v int
	err := tx.QueryRow(`SELECT COALESCE(MAX(version),0) FROM secret_versions WHERE env_id=? AND service_id=? AND key=?`, envID, svcID, key).Scan(&v)
	return v + 1, err
}

func (a *App) writeScope(p *Principal, r *http.Request, env, svc string) (*scopeCtx, error) {
	sc, err := a.scope(p, r, env, svc)
	if err != nil {
		return nil, err
	}
	if p.User == nil || !sc.acc.canWrite(sc.env) {
		return nil, errf(403, "you don't have write access to the %s environment", sc.env.Slug)
	}
	return sc, nil
}

// proposeScope is writeScope plus members who may only suggest changes (commit then files a request).
// Rollback must not use it: that would copy a stored value into a request its author can read.
func (a *App) proposeScope(p *Principal, r *http.Request, env, svc string) (*scopeCtx, error) {
	sc, err := a.scope(p, r, env, svc)
	if err == nil && p.User != nil && sc.acc.canPropose(sc.env) {
		return sc, nil
	}
	return a.writeScope(p, r, env, svc)
}

func (a *App) auditChange(p *Principal, sc *scopeCtx, action string, res *changeResult) {
	var parts []string
	if len(res.Created) > 0 {
		parts = append(parts, "+"+strings.Join(res.Created, ","))
	}
	if len(res.Updated) > 0 {
		parts = append(parts, "~"+strings.Join(res.Updated, ","))
	}
	if len(res.Deleted) > 0 {
		parts = append(parts, "-"+strings.Join(res.Deleted, ","))
	}
	if len(parts) > 0 {
		a.audit(p, sc.acc.Org.ID, sc.acc.Proj.ID, action, scopeLabel(sc), strings.Join(parts, " "))
	}
}

func (a *App) handleSecretsPut(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in changeSet
	if err := readJSON(r, &in); err != nil {
		return err
	}
	sc, err := a.proposeScope(p, r, in.Env, in.Service)
	if err != nil {
		return err
	}
	if in.Replace && !sc.acc.canWrite(sc.env) {
		return errf(403, "you can propose changes to %s, but not replace everything in it", sc.env.Slug)
	}
	return a.commit(w, p, sc, change{Set: in.Set, Delete: in.Delete, Replace: in.Replace}, "secrets.update")
}

func (a *App) handleSecretsImport(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Env       string `json:"env"`
		Service   string `json:"service"`
		Content   string `json:"content"`
		Overwrite bool   `json:"overwrite"`
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	sc, err := a.proposeScope(p, r, in.Env, in.Service)
	if err != nil {
		return err
	}
	pairs, err := dotenv.Parse(in.Content)
	if err != nil {
		return errf(400, "%v", err)
	}
	set := map[string]string{}
	for _, kv := range pairs {
		set[kv.Key] = kv.Value
	}
	return a.commit(w, p, sc, change{Set: set, SkipExisting: !in.Overwrite}, "secrets.import")
}

// ---------- export (used by the CLI and CI) ----------

func (a *App) handleSecretsExport(w http.ResponseWriter, r *http.Request, p *Principal) error {
	q := r.URL.Query()
	sc, err := a.scope(p, r, q.Get("env"), q.Get("service"))
	if err != nil {
		return err
	}
	if !sc.acc.canRead(sc.env, sc.svcID) {
		return errf(403, "you don't have access to the %s environment", sc.env.Slug)
	}
	items, err := a.load(sc, true)
	if err != nil {
		return err
	}
	m := expandRefs(itemMap(items))
	a.audit(p, sc.acc.Org.ID, sc.acc.Proj.ID, "secrets.pull", scopeLabel(sc), fmt.Sprintf("%d keys", len(m)))
	switch q.Get("format") {
	case "json":
		writeJSON(w, 200, m)
	case "shell":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Write([]byte(dotenv.FormatShell(m)))
	default:
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Write([]byte(dotenv.Format(m)))
	}
	return nil
}

// ---------- history & rollback ----------

func (a *App) handleSecretsHistory(w http.ResponseWriter, r *http.Request, p *Principal) error {
	q := r.URL.Query()
	sc, err := a.scope(p, r, q.Get("env"), q.Get("service"))
	if err != nil {
		return err
	}
	if p.User == nil || !sc.acc.canRead(sc.env, sc.svcID) {
		return errForbidden
	}
	key := q.Get("key")
	dek, err := a.dek(sc.acc.Proj)
	if err != nil {
		return err
	}
	rows, err := a.db.Query(`SELECT version,value,action,by_user,at FROM secret_versions WHERE env_id=? AND service_id=? AND key=? ORDER BY version DESC LIMIT 100`,
		sc.env.ID, sc.svcID, key)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var ver int
		var enc []byte
		var action, by string
		var at int64
		rows.Scan(&ver, &enc, &action, &by, &at)
		e := map[string]any{"version": ver, "action": action, "by": by, "at": at, "value": nil}
		if enc != nil {
			if pt, err := vault.Open(dek, enc, aad(sc.acc.Proj.ID, sc.env.ID, sc.svcID, key)); err == nil {
				e["value"] = string(pt)
			}
		}
		out = append(out, e)
	}
	a.audit(p, sc.acc.Org.ID, sc.acc.Proj.ID, "secrets.history", scopeLabel(sc), key)
	writeJSON(w, 200, map[string]any{"versions": out})
	return nil
}

func (a *App) handleSecretsRollback(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Env, Service, Key string
		Version           int
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	sc, err := a.writeScope(p, r, in.Env, in.Service)
	if err != nil {
		return err
	}
	var enc []byte
	var action string
	err = a.db.QueryRow(`SELECT value,action FROM secret_versions WHERE env_id=? AND service_id=? AND key=? AND version=?`,
		sc.env.ID, sc.svcID, in.Key, in.Version).Scan(&enc, &action)
	if err != nil {
		return errf(404, "version not found")
	}
	ch := change{}
	if enc == nil {
		ch.Delete = []string{in.Key}
	} else {
		dek, err := a.dek(sc.acc.Proj)
		if err != nil {
			return err
		}
		pt, err := vault.Open(dek, enc, aad(sc.acc.Proj.ID, sc.env.ID, sc.svcID, in.Key))
		if err != nil {
			return err
		}
		ch.Set = map[string]string{in.Key: string(pt)}
	}
	return a.commit(w, p, sc, ch, "secrets.rollback")
}

// ---------- drift: which keys exist in which environments ----------

func (a *App) handleSecretsDrift(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.projectFor(p, r.PathValue("org"), r.PathValue("proj"))
	if err != nil {
		return err
	}
	if acc.Role == "service" {
		return errForbidden
	}
	sid, err := a.serviceFor(acc.Proj.ID, r.URL.Query().Get("service"))
	if err != nil {
		return err
	}
	var envs []string
	rows, err := a.db.Query(`SELECT slug FROM environments WHERE project_id=? ORDER BY position,slug`, acc.Proj.ID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var s string
		rows.Scan(&s)
		envs = append(envs, s)
	}
	rows.Close()
	presence := map[string]map[string]bool{}
	rows, err = a.db.Query(`SELECT s.key,e.slug FROM secrets s JOIN environments e ON e.id=s.env_id WHERE s.project_id=? AND s.service_id IN (?, '')`, acc.Proj.ID, sid)
	if err != nil {
		return err
	}
	for rows.Next() {
		var k, e string
		rows.Scan(&k, &e)
		if presence[k] == nil {
			presence[k] = map[string]bool{}
		}
		presence[k][e] = true
	}
	rows.Close()
	keys := make([]string, 0, len(presence))
	for k := range presence {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		out = append(out, map[string]any{"key": k, "present": presence[k]})
	}
	writeJSON(w, 200, map[string]any{"envs": envs, "keys": out})
	return nil
}
