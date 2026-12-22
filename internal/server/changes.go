package server

import (
	"encoding/json"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"github.com/brittytino/envx/internal/vault"
)

// ---------- ${REFERENCES} between variables ----------

var refRe = regexp.MustCompile(`\$?\$\{[A-Za-z_][A-Za-z0-9_]*\}`)

const maxExpanded = 256 * 1024 // stops "billion laughs" style expansion

func hasRef(s string) bool { return strings.Contains(s, "${") }

func itemMap(items []item) map[string]string {
	m := make(map[string]string, len(items))
	for _, it := range items {
		m[it.Key] = it.Value
	}
	return m
}

// expandRefs replaces ${NAME} with the value of NAME when NAME exists in the same resolved set.
// Unknown names, cycles and oversized results are left as written; $${NAME} yields a literal ${NAME}.
func expandRefs(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	busy := map[string]bool{}
	var get func(k string) string
	get = func(k string) string {
		if v, ok := out[k]; ok {
			return v
		}
		raw := m[k]
		if !hasRef(raw) {
			out[k] = raw
			return raw
		}
		busy[k] = true
		size, cyclic := 0, false
		v := refRe.ReplaceAllStringFunc(raw, func(tok string) string {
			if strings.HasPrefix(tok, "$$") {
				return tok[1:]
			}
			name := tok[2 : len(tok)-1]
			if _, ok := m[name]; !ok {
				return tok
			}
			if busy[name] {
				cyclic = true
				return tok
			}
			if size > maxExpanded {
				return tok
			}
			r := get(name)
			size += len(r)
			return r
		})
		delete(busy, k)
		if len(v) > maxExpanded {
			v = raw
		}
		if cyclic && len(busy) > 0 {
			return v // part of a cycle seen from elsewhere: don't cache a partial answer
		}
		out[k] = v
		return v
	}
	for k := range m {
		get(k)
	}
	return out
}

// ---------- the single write path ----------

type change struct {
	Set          map[string]string `json:"set"`
	Delete       []string          `json:"delete"`
	Replace      bool              `json:"replace"`
	SkipExisting bool              `json:"skip_existing"`
}

func (c change) summary() string {
	keys := make([]string, 0, len(c.Set))
	for k := range c.Set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := []string{}
	if len(keys) > 0 {
		parts = append(parts, "set "+strings.Join(keys, ", "))
	}
	if len(c.Delete) > 0 {
		parts = append(parts, "delete "+strings.Join(c.Delete, ", "))
	}
	if c.Replace {
		parts = append(parts, "delete everything else in this scope")
	}
	return strings.Join(parts, "; ")
}

func payloadAAD(id string) []byte { return []byte("change|" + id) }

// commit applies a change, or files a change request when the environment needs approval.
func (a *App) commit(w http.ResponseWriter, p *Principal, sc *scopeCtx, ch change, action string) error {
	if !sc.env.Approval {
		res, err := a.apply(sc, ch.Set, ch.Delete, ch.Replace, ch.SkipExisting, p.User.Email)
		if err != nil {
			return err
		}
		a.published(p, sc, action, res)
		writeJSON(w, 200, res)
		return nil
	}
	if err := validateChange(ch.Set, ch.Delete); err != nil {
		return err
	}
	if len(ch.Set)+len(ch.Delete) == 0 && !ch.Replace {
		return errf(400, "nothing to change")
	}
	dek, err := a.dek(sc.acc.Proj)
	if err != nil {
		return err
	}
	id := newID()
	b, _ := json.Marshal(ch)
	enc, err := vault.Seal(dek, b, payloadAAD(id))
	if err != nil {
		return err
	}
	if _, err := a.db.Exec(`INSERT INTO change_requests(id,project_id,env_id,service_id,payload,summary,created_by,created_at) VALUES(?,?,?,?,?,?,?,?)`,
		id, sc.acc.Proj.ID, sc.env.ID, sc.svcID, enc, ch.summary(), p.User.Email, now()); err != nil {
		return err
	}
	a.audit(p, sc.acc.Org.ID, sc.acc.Proj.ID, "change.request", scopeLabel(sc), ch.summary())
	a.notify(sc, p.Actor(), "change.request", "requested a change ("+ch.summary()+")", nil)
	writeJSON(w, 202, map[string]any{"pending": true, "id": id, "created": []string{}, "updated": []string{}, "deleted": []string{}})
	return nil
}

// published runs everything that follows a successful change.
func (a *App) published(p *Principal, sc *scopeCtx, action string, res *changeResult) {
	a.auditChange(p, sc, action, res)
	if changed(res) {
		a.afterChange(sc)
		a.notify(sc, p.Actor(), action, "changed variables", res)
	}
}

// ---------- change requests ----------

func (a *App) handleChangeList(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "viewer")
	if err != nil {
		return err
	}
	rows, err := a.db.Query(`SELECT c.id,e.slug,e.read_role,e.write_role,COALESCE(s.name,''),c.summary,c.status,c.created_by,c.created_at,c.reviewed_by,c.reviewed_at
	  FROM change_requests c JOIN environments e ON e.id=c.env_id LEFT JOIN services s ON s.id=c.service_id
	  WHERE c.project_id=? ORDER BY (c.status='pending') DESC, c.created_at DESC LIMIT 50`, acc.Proj.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, env, rr, wr, svc, sum, status, by, rev string
		var at, rat int64
		if err := rows.Scan(&id, &env, &rr, &wr, &svc, &sum, &status, &by, &at, &rev, &rat); err != nil {
			return err
		}
		mine := strings.EqualFold(by, p.User.Email)
		if !mine && !acc.atLeast(rr) {
			continue
		}
		out = append(out, map[string]any{"id": id, "env": env, "service": svc, "summary": sum, "status": status, "created_by": by, "created_at": at,
			"reviewed_by": rev, "reviewed_at": rat, "mine": mine, "can_review": !mine && acc.atLeast(rr) && acc.atLeast(wr)})
	}
	writeJSON(w, 200, map[string]any{"changes": out})
	return nil
}

func (a *App) loadChange(r *http.Request, p *Principal) (*scopeCtx, *change, string, string, error) {
	fail := func(e error) (*scopeCtx, *change, string, string, error) { return nil, nil, "", "", e }
	acc, err := a.projectFor(p, r.PathValue("org"), r.PathValue("proj"))
	if err != nil {
		return fail(err)
	}
	if p.User == nil {
		return fail(errForbidden)
	}
	id := r.PathValue("id")
	var env, svcID, by, status string
	var enc []byte
	if a.db.QueryRow(`SELECT e.slug,c.service_id,c.created_by,c.status,c.payload FROM change_requests c JOIN environments e ON e.id=c.env_id WHERE c.id=? AND c.project_id=?`,
		id, acc.Proj.ID).Scan(&env, &svcID, &by, &status, &enc) != nil {
		return fail(errNotFound)
	}
	e, err := a.envFor(acc.Proj.ID, env)
	if err != nil {
		return fail(err)
	}
	if !acc.canRead(e, svcID) && !strings.EqualFold(by, p.User.Email) {
		return fail(errForbidden)
	}
	dek, err := a.dek(acc.Proj)
	if err != nil {
		return fail(err)
	}
	pt, err := vault.Open(dek, enc, payloadAAD(id))
	if err != nil {
		return fail(err)
	}
	var ch change
	if err := json.Unmarshal(pt, &ch); err != nil {
		return fail(err)
	}
	raw := ""
	if svcID != "" {
		raw = a.serviceNames(acc.Proj.ID)[svcID]
	}
	return &scopeCtx{acc, e, svcID, raw}, &ch, by, status, nil
}

func (a *App) handleChangeGet(w http.ResponseWriter, r *http.Request, p *Principal) error {
	sc, ch, by, status, err := a.loadChange(r, p)
	if err != nil {
		return err
	}
	a.audit(p, sc.acc.Org.ID, sc.acc.Proj.ID, "change.view", scopeLabel(sc), ch.summary())
	writeJSON(w, 200, map[string]any{"set": ch.Set, "delete": ch.Delete, "replace": ch.Replace, "created_by": by, "status": status})
	return nil
}

func (a *App) handleChangeReview(w http.ResponseWriter, r *http.Request, p *Principal) error {
	sc, ch, by, _, err := a.loadChange(r, p)
	if err != nil {
		return err
	}
	verb, id := r.PathValue("verb"), r.PathValue("id")
	mine := strings.EqualFold(by, p.User.Email)
	status := map[string]string{"approve": "approved", "reject": "rejected"}[verb]
	switch {
	case status == "":
		return errNotFound
	case verb == "approve" && mine:
		return errf(403, "someone else has to approve your change")
	case !mine && (!sc.acc.canWrite(sc.env) || !sc.acc.canRead(sc.env, sc.svcID)):
		return errForbidden
	}
	// claim it first so two reviewers can't both act
	res, err := a.db.Exec(`UPDATE change_requests SET status=?,reviewed_by=?,reviewed_at=? WHERE id=? AND status='pending'`, status, p.User.Email, now(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errf(409, "this change was already reviewed")
	}
	if verb == "reject" {
		a.audit(p, sc.acc.Org.ID, sc.acc.Proj.ID, "change.reject", scopeLabel(sc), ch.summary())
		writeJSON(w, 200, map[string]string{"status": status})
		return nil
	}
	out, err := a.apply(sc, ch.Set, ch.Delete, ch.Replace, ch.SkipExisting, by)
	if err != nil {
		a.db.Exec(`UPDATE change_requests SET status='pending',reviewed_by='',reviewed_at=0 WHERE id=?`, id)
		return err
	}
	a.audit(p, sc.acc.Org.ID, sc.acc.Proj.ID, "change.approve", scopeLabel(sc), "requested by "+by)
	a.published(p, sc, "secrets.update", out)
	writeJSON(w, 200, out)
	return nil
}
