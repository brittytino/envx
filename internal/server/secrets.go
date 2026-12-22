package server

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/brittytino/envx/internal/dotenv"
	"github.com/brittytino/envx/internal/vault"
)

const (
	maxValueLen   = 64 * 1024
	maxKeyLen     = 255
	maxChangeKeys = 1000
)

type item struct {
	Key       string `json:"key"`
	Value     string `json:"value"`
	Version   int    `json:"version"`
	UpdatedBy string `json:"updated_by"`
	UpdatedAt int64  `json:"updated_at"`
	Scope     string `json:"scope"` // "shared" or service name

	Note       string `json:"note,omitempty"`
	RotateDays int    `json:"rotate_days,omitempty"`
	DueAt      int64  `json:"due_at,omitempty"`  // replace the value by then
	Flagged    string `json:"flagged,omitempty"` // why it should be replaced now
}

func aad(projID, envID, svcID, key string) []byte {
	return []byte(projID + "|" + envID + "|" + svcID + "|" + key)
}

func (a *App) dek(pr *Project) ([]byte, error) { return a.v.UnwrapDEK(a.keys.current(pr)) }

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
	rows, err := a.db.Query(`SELECT id,name FROM services WHERE project_id=? AND deleted_at=0`, projID)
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

// Both run on the unique index (env_id, service_id, key).
const (
	loadColumns  = `SELECT key,value,version,updated_by,updated_at,service_id,note,rotate_days,due_at,flagged FROM secrets WHERE env_id=? AND `
	loadExact    = loadColumns + `service_id=?`
	loadResolved = loadColumns + `service_id IN (?, '')`
)

// lockScope makes sure, inside a transaction that holds the write lock, that a scope is still what the request found:
// not moved to the trash meanwhile, and still encrypted with the same key.
func lockScope(tx *sql.Tx, sc *scopeCtx) error {
	var wrapped []byte
	err := tx.QueryRow(`SELECT p.wrapped_dek FROM projects p JOIN environments e ON e.project_id=p.id WHERE p.id=? AND e.id=? AND p.deleted_at=0 AND e.deleted_at=0
	  AND (?='' OR EXISTS(SELECT 1 FROM services s WHERE s.id=? AND s.deleted_at=0))`, sc.acc.Proj.ID, sc.env.ID, sc.svcID, sc.svcID).Scan(&wrapped)
	if err == sql.ErrNoRows {
		return errf(404, "%s was deleted a moment ago", scopeLabel(sc))
	} else if err != nil {
		return err
	}
	if !bytes.Equal(wrapped, sc.acc.Proj.Wrapped) {
		return errf(409, "this project's encryption key was replaced a moment ago, please try again")
	}
	return nil
}

// load returns decrypted variables for a scope. With resolved=true the shared
// scope is merged underneath the service scope (service wins).
func (a *App) load(sc *scopeCtx, resolved bool) ([]item, error) {
	dek, err := a.dek(sc.acc.Proj)
	if err != nil {
		return nil, err
	}
	names := a.serviceNames(sc.acc.Proj.ID)
	q := loadExact
	if resolved && sc.svcID != "" {
		q = loadResolved
	}
	rows, err := a.db.Query(q, sc.env.ID, sc.svcID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	merged := map[string]item{}
	for rows.Next() {
		var it item
		var enc []byte
		var sid string
		if err := rows.Scan(&it.Key, &enc, &it.Version, &it.UpdatedBy, &it.UpdatedAt, &sid, &it.Note, &it.RotateDays, &it.DueAt, &it.Flagged); err != nil {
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
	if err := rows.Err(); err != nil { // half a list would look like missing variables
		return nil, err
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
	if q.Get("names") == "1" { // without values there is nothing to put into the log of who saw what
		for i := range items {
			items[i].Value = ""
		}
		writeJSON(w, 200, map[string]any{"secrets": items, "can_write": sc.acc.canWrite(sc.env)})
		return nil
	}
	detail := fmt.Sprintf("%d keys", len(items))
	if o := q.Get("only"); o != "" {
		want := strings.Split(o, ",")
		items = slices.DeleteFunc(items, func(it item) bool { return !slices.Contains(want, it.Key) })
		detail = plural(len(items), "key", "keys") + ": " + strings.Join(sorted(itemMap(items)), ", ")
	}
	if err := a.auditUse(p, sc, "secrets.view", "view", detail); err != nil {
		return err
	}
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
	Note    string            `json:"note"`    // why, shown to the reviewer
	// Personal says what to do with values that are the caller's own (see leaveOwn): "" leaves them alone if they are
	// unchanged, "skip" leaves these variables alone altogether, "write" gives them to the team.
	Personal string `json:"personal"`
}

type changeResult struct {
	Created   []string `json:"created"`
	Updated   []string `json:"updated"`
	Deleted   []string `json:"deleted"`
	Unchanged int      `json:"unchanged"`
	Skipped   int      `json:"skipped"`
	Personal  []string `json:"personal,omitempty"` // left alone because these are the caller's own values
}

func validateChange(set map[string]string, del []string) error {
	if len(set)+len(del) > maxChangeKeys {
		return errf(400, "too many changes in one request (max %d)", maxChangeKeys)
	}
	for _, k := range del {
		if len(k) > maxKeyLen || !dotenv.KeyRe.MatchString(k) {
			return errf(400, "invalid variable name %q", clip(k, 60))
		}
	}
	for k, v := range set {
		if len(k) > maxKeyLen {
			return errf(400, "variable names can have at most %d characters", maxKeyLen)
		}
		if !dotenv.KeyRe.MatchString(k) {
			return errf(400, "invalid variable name %q (use letters, digits and underscores)", k)
		}
		if len(v) > maxValueLen {
			return errf(400, "value for %s is too large", k)
		}
	}
	return nil
}

// apply writes a change and its audit event in one transaction: there is never one without the other.
func (a *App) apply(p *Principal, sc *scopeCtx, action string, ch change, actor string) (*changeResult, error) {
	return a.applyWith(p, sc, action, ch, actor, nil)
}

// applyWith runs first in the same transaction, before anything is changed.
func (a *App) applyWith(p *Principal, sc *scopeCtx, action string, ch change, actor string, first func(*sql.Tx) error) (*changeResult, error) {
	set, del, replace, skipExisting := ch.Set, ch.Delete, ch.Replace, ch.SkipExisting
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
	if err := lockScope(tx, sc); err != nil {
		return nil, err
	}
	if first != nil {
		if err := first(tx); err != nil {
			return nil, err
		}
	}
	pid, eid, sid, at := sc.acc.Proj.ID, sc.env.ID, sc.svcID, now() // one moment for the whole change, so it can be found again
	res, blind := &changeResult{Created: []string{}, Updated: []string{}, Deleted: []string{}}, p.blind(sc.acc.Org)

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
		if exists && !blind {
			old, err := vault.Open(dek, cur, aad(pid, eid, sid, k))
			if err == nil && (string(old) == v || (!ch.Exact && hasRef(string(old)) && expanded[k] == v)) {
				res.Unchanged++
				continue
			}
		}
		if exists && skipExisting {
			res.Skipped++
			continue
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
			_, err = tx.Exec(`UPDATE secrets SET value=?,version=?,updated_by=?,updated_at=?,flagged='',due_at=CASE WHEN rotate_days>0 THEN ?+rotate_days*86400 ELSE 0 END WHERE env_id=? AND service_id=? AND key=?`,
				enc, ver, actor, at, at, eid, sid, k)
			res.Updated = append(res.Updated, k)
		} else {
			_, err = tx.Exec(`INSERT INTO secrets(id,project_id,env_id,service_id,key,value,version,updated_by,updated_at) VALUES(?,?,?,?,?,?,?,?,?)`,
				newID(), pid, eid, sid, k, enc, ver, actor, at)
			res.Created = append(res.Created, k)
		}
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`INSERT INTO secret_versions(project_id,env_id,service_id,key,version,value,action,by_user,at) VALUES(?,?,?,?,?,?,?,?,?)`,
			pid, eid, sid, k, ver, enc, action, actor, at); err != nil {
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
			if _, keep := set[k]; !keep && !slices.Contains(ch.Keep, k) {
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
			pid, eid, sid, k, ver, actor, at); err != nil {
			return nil, err
		}
		res.Deleted = append(res.Deleted, k)
	}
	var ev *event
	what, detail := "changed variables", describeChange(res)
	if ch.Back > 0 {
		action, what, detail = "secrets.restore", "restored variables", "back to "+moment(ch.Back)+": "+detail
	}
	if changed(res) {
		ev = newEvent(p, sc.acc.Org.ID, pid, action, scopeLabel(sc), detail)
		if err := a.writeEvent(tx, ev, countUse(p, sc, "change")); err != nil {
			return nil, err
		}
		if err := errors.Join(a.markSync(tx, sc), a.markHosting(tx, sc)); err != nil { // part of the change, so that a restart can't lose it
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	if ev != nil {
		a.alert(ev)
		a.sync.wake()
		a.hosting.wake()
		a.notify(sc, p.Actor(), action, what, res)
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

func describeChange(res *changeResult) string {
	// Numbers first: a long list of names is cut off, and nobody should be able to hide a change behind it.
	n := []string{}
	for _, x := range []struct {
		k    []string
		word string
	}{{res.Updated, "changed"}, {res.Deleted, "deleted"}, {res.Created, "added"}} {
		if len(x.k) > 0 {
			n = append(n, fmt.Sprintf("%d %s", len(x.k), x.word))
		}
	}
	var parts []string
	if len(res.Updated) > 0 {
		parts = append(parts, "~"+strings.Join(res.Updated, ","))
	}
	if len(res.Deleted) > 0 {
		parts = append(parts, "-"+strings.Join(res.Deleted, ","))
	}
	if len(res.Created) > 0 {
		parts = append(parts, "+"+strings.Join(res.Created, ","))
	}
	return strings.Join(n, ", ") + ": " + strings.Join(parts, " ")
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
	ch := change{Set: in.Set, Delete: in.Delete, Replace: in.Replace, Note: in.Note}
	if err := a.leaveOwn(p, sc, &ch, in.Personal, false); err != nil {
		return err
	}
	return a.commit(w, p, sc, ch, "secrets.update")
}

func (a *App) handleSecretsImport(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Env       string `json:"env"`
		Service   string `json:"service"`
		Content   string `json:"content"`
		Overwrite bool   `json:"overwrite"`
		Personal  string `json:"personal"`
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
	ch := change{Set: set, SkipExisting: !in.Overwrite}
	if err := a.leaveOwn(p, sc, &ch, in.Personal, true); err != nil {
		return err
	}
	return a.commit(w, p, sc, ch, "secrets.import")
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
	m, detail := itemMap(items), ""
	if p.User != nil {
		n := 0
		if q.Get("personal") != "0" {
			own, err := a.ownFor(p, sc)
			if err != nil { // the team's database instead of your own would be a nasty surprise
				return err
			}
			n = len(layOver(m, items, own, sc.svcID))
		}
		w.Header().Set("X-Envx-Personal", fmt.Sprint(n))
		if n > 0 {
			detail = fmt.Sprintf(", %d of them their own", n)
		}
	}
	m = expandRefs(m)
	if err := a.auditUse(p, sc, "secrets.pull", "pull", fmt.Sprintf("%d keys", len(m))+detail); err != nil {
		return err
	}
	if gaps, err := a.gaps(sc, m); err == nil { // so that `envx run` can warn without asking again
		w.Header().Set("X-Envx-Missing", headerNames(gaps.Missing))
		w.Header().Set("X-Envx-Wrong", headerNames(gaps.wrongNames()))
	}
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
	if err := a.auditUse(p, sc, "secrets.history", "view", key); err != nil {
		return err
	}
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
	if !sc.acc.canRead(sc.env, sc.svcID) { // the old value would end up in a request its author can read
		return errf(403, "you don't have access to the %s environment", sc.env.Slug)
	}
	var enc []byte
	var action string
	err = a.db.QueryRow(`SELECT value,action FROM secret_versions WHERE env_id=? AND service_id=? AND key=? AND version=?`,
		sc.env.ID, sc.svcID, in.Key, in.Version).Scan(&enc, &action)
	if err == sql.ErrNoRows {
		return errf(404, "version %d of %s isn't there any more", in.Version, clip(in.Key, 60))
	} else if err != nil {
		return err
	}
	ch := change{Exact: true}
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

// The unique index on secrets has every name; no value has to be read for this.
const driftQuery = `SELECT s.key,e.slug FROM environments e CROSS JOIN secrets s ON s.env_id=e.id WHERE e.project_id=? AND e.deleted_at=0 AND s.service_id IN (?, '')`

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
	all, err := a.projectEnvs(acc.Proj.ID)
	if err != nil {
		return err
	}
	envs, hidden := []string{}, map[string]bool{}
	for _, e := range all {
		if acc.Org.Policy.HideNames && !acc.canRead(e, sid) {
			hidden[e.Slug] = true
			continue
		}
		envs = append(envs, e.Slug)
	}
	presence := map[string]map[string]bool{}
	rows, err := a.db.Query(driftQuery, acc.Proj.ID, sid)
	if err != nil {
		return err
	}
	for rows.Next() {
		var k, e string
		rows.Scan(&k, &e)
		if hidden[e] {
			continue
		}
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

// ---------- notes and rotation ----------

// PATCH /secrets/meta {env, service, key, note?, rotate_days?, due_at?, flagged?} describes a variable. It never
// touches the value, so it needs no approval.
func (a *App) handleSecretsMeta(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Env, Service, Key string
		Note              *string
		RotateDays        *int   `json:"rotate_days"`
		DueAt             *int64 `json:"due_at"`
		Flagged           *string
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	sc, err := a.writeScope(p, r, in.Env, in.Service)
	if err != nil {
		return err
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var id, note, flagged string
	var days int
	var due, updated int64
	if tx.QueryRow(`SELECT id,note,rotate_days,due_at,flagged,updated_at FROM secrets WHERE env_id=? AND service_id=? AND key=?`, sc.env.ID, sc.svcID, in.Key).Scan(&id, &note, &days, &due, &flagged, &updated) != nil {
		return errf(404, "%s not found", clip(in.Key, 60))
	}
	var what []string
	if in.Note != nil && clip(*in.Note, 500) != note {
		note = clip(*in.Note, 500)
		what = append(what, "note")
	}
	if in.RotateDays != nil && *in.RotateDays != days {
		if days = *in.RotateDays; days < 0 || days > 3650 {
			return errf(400, "rotate_days must be between 0 and 3650")
		}
		due = 0
		if days > 0 {
			due = updated + int64(days)*86400
		}
		what = append(what, fmt.Sprintf("replace every %d days", days))
	}
	if in.DueAt != nil && *in.DueAt != due {
		if due = *in.DueAt; due < 0 {
			return errf(400, "due_at must be a unix time")
		}
		what = append(what, "due date")
	}
	if in.Flagged != nil && clip(*in.Flagged, 200) != flagged {
		flagged = clip(*in.Flagged, 200)
		what = append(what, map[bool]string{true: "marked for replacement", false: "mark removed"}[flagged != ""])
	}
	if _, err := tx.Exec(`UPDATE secrets SET note=?,rotate_days=?,due_at=?,flagged=? WHERE id=?`, note, days, due, flagged, id); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if len(what) > 0 {
		a.audit(p, sc.acc.Org.ID, sc.acc.Proj.ID, "secrets.describe", scopeLabel(sc), in.Key+": "+strings.Join(what, ", "))
	}
	writeJSON(w, 200, map[string]any{"note": note, "rotate_days": days, "due_at": due, "flagged": flagged})
	return nil
}
