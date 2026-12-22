package server

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/brittytino/envx/internal/dotenv"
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
	Note         string            `json:"note,omitempty"`  // why, for the reviewer
	Exact        bool              `json:"exact,omitempty"` // store the values as they are, even one that a ${REFERENCE} gives today
	Keep         []string          `json:"keep,omitempty"`  // left alone by Replace
	Back         int64             `json:"back,omitempty"`  // the moment this goes back to

	own []string // left out because these are the author's own values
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
	if err := validateChange(ch.Set, ch.Delete); err != nil {
		return err
	}
	if !sc.acc.needsApproval(sc.env) {
		for k := range ch.Set {
			if dotenv.Loader(k) && !sc.acc.atLeast("admin") {
				return errf(403, "%s changes how programs start, so only an admin of this project can set it", k)
			}
		}
		res, err := a.apply(p, sc, action, ch, p.User.Email)
		if err != nil {
			return err
		}
		if !sc.acc.canRead(sc.env, sc.svcID) { // don't confirm a guess at a hidden value
			res.Skipped, res.Unchanged = res.Skipped+res.Unchanged, 0
		}
		res.Personal, res.Skipped = ch.own, res.Skipped+len(ch.own)
		writeJSON(w, 200, res)
		return nil
	}
	if len(ch.Set)+len(ch.Delete) == 0 && !ch.Replace {
		if len(ch.own) > 0 {
			return errf(400, "nothing to change: these are your own values (%s)", clip(strings.Join(ch.own, ", "), 200))
		}
		return errf(400, "nothing to change")
	}
	dek, err := a.dek(sc.acc.Proj)
	if err != nil {
		return err
	}
	base, err := a.versions(sc)
	if err != nil {
		return err
	}
	was := map[string]int{}
	for k := range ch.Set {
		was[k] = base[k]
	}
	for _, k := range ch.Delete {
		was[k] = base[k]
	}
	wb, _ := json.Marshal(was)
	id := newID()
	b, _ := json.Marshal(ch)
	enc, err := vault.Seal(dek, b, payloadAAD(id))
	if err != nil {
		return err
	}
	if _, err := a.db.Exec(`INSERT INTO change_requests(id,project_id,env_id,service_id,payload,summary,created_by,user_id,base,note,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		id, sc.acc.Proj.ID, sc.env.ID, sc.svcID, enc, ch.summary(), p.User.Email, p.User.ID, string(wb), clip(ch.Note, 500), now()); err != nil {
		return err
	}
	a.audit(p, sc.acc.Org.ID, sc.acc.Proj.ID, "change.request", scopeLabel(sc), ch.summary())
	a.notify(sc, p.Actor(), "change.request", "requested a change ("+ch.summary()+")", nil)
	a.mailReviewers(sc.acc, sc.env, p.User.ID, fmt.Sprintf("%s wants to change %s/%s", p.User.Email, sc.acc.Proj.Slug, sc.env.Slug), ch.summary()+"\n"+clip(ch.Note, 500))
	out := map[string]any{"pending": true, "id": id, "created": []string{}, "updated": []string{}, "deleted": []string{}}
	if len(ch.own) > 0 {
		out["personal"], out["skipped"] = ch.own, len(ch.own)
	}
	writeJSON(w, 202, out)
	return nil
}

// versions returns the current version of every variable in exactly this scope.
func (a *App) versions(sc *scopeCtx) (map[string]int, error) {
	out := map[string]int{}
	return out, a.each(`SELECT key,'',version FROM secrets WHERE env_id=? AND service_id=?`, []any{sc.env.ID, sc.svcID}, func(k, _ string, v int) { out[k] = v })
}

// ---------- change requests ----------

type changeRow struct {
	ID         string `json:"id"`
	Project    string `json:"project,omitempty"`
	Env        string `json:"env"`
	Service    string `json:"service"`
	Summary    string `json:"summary"`
	Status     string `json:"status"`
	Note       string `json:"note"`
	CreatedBy  string `json:"created_by"`
	CreatedAt  int64  `json:"created_at"`
	ReviewedBy string `json:"reviewed_by"`
	ReviewedAt int64  `json:"reviewed_at"`
	ReviewNote string `json:"review_note"`
	Mine       bool   `json:"mine"`
	CanReview  bool   `json:"can_review"`
}

// canReview: the reviewer's own role has to cover the environment. Temporary access is for looking and fixing,
// not for signing off other people's changes.
func (acc *Access) canReview(e *Env) bool {
	return rank[acc.Role] >= rank[e.ReadRole] && rank[acc.Role] >= rank[e.WriteRole]
}

// changeRows lists a project's change requests that the caller may see: their own, and those in environments
// they can open.
func (a *App) changeRows(acc *Access, p *Principal, where string) ([]*changeRow, error) {
	rows, err := a.db.Query(`SELECT c.id,e.id,e.slug,e.read_role,e.write_role,COALESCE(s.name,''),c.summary,c.status,c.note,c.created_by,c.user_id,c.created_at,c.reviewed_by,c.reviewed_at,c.review_note
	  FROM change_requests c JOIN environments e ON e.id=c.env_id LEFT JOIN services s ON s.id=c.service_id
	  WHERE c.project_id=? AND e.deleted_at=0 AND COALESCE(s.deleted_at,0)=0 AND `+where+` ORDER BY (c.status='pending') DESC, c.created_at DESC LIMIT 100`, acc.Proj.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*changeRow{}
	for rows.Next() {
		c, e := &changeRow{}, &Env{}
		var uid string
		if err := rows.Scan(&c.ID, &e.ID, &e.Slug, &e.ReadRole, &e.WriteRole, &c.Service, &c.Summary, &c.Status, &c.Note, &c.CreatedBy, &uid, &c.CreatedAt, &c.ReviewedBy, &c.ReviewedAt, &c.ReviewNote); err != nil {
			return nil, err
		}
		c.Env, c.Mine = e.Slug, uid == p.User.ID
		if !c.Mine && !acc.canRead(e, "") {
			continue
		}
		c.CanReview = c.Status == "pending" && !c.Mine && acc.canReview(e)
		out = append(out, c)
	}
	return out, rows.Err()
}

func (a *App) handleChangeList(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "viewer")
	if err != nil {
		return err
	}
	out, err := a.changeRows(acc, p, `1`)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"changes": out})
	return nil
}

// request is a loaded change request.
type request struct {
	sc                  *scopeCtx
	ch                  change
	id, by, uid, status string
	note                string
	base                map[string]int
	createdAt           int64
	mine, canRead       bool
	trimmed             bool // decided long ago, its values are gone
	staleKeys           []string
}

func (a *App) loadChange(r *http.Request, p *Principal) (*request, error) {
	acc, err := a.projectFor(p, r.PathValue("org"), r.PathValue("proj"))
	if err != nil {
		return nil, err
	}
	if p.User == nil {
		return nil, errForbidden
	}
	q := &request{id: r.PathValue("id")}
	var env, svcID, base string
	var enc []byte
	if a.db.QueryRow(`SELECT e.slug,c.service_id,c.created_by,c.user_id,c.status,c.payload,c.base,c.note,c.created_at FROM change_requests c JOIN environments e ON e.id=c.env_id WHERE c.id=? AND c.project_id=? AND `+live("c"),
		q.id, acc.Proj.ID).Scan(&env, &svcID, &q.by, &q.uid, &q.status, &enc, &base, &q.note, &q.createdAt) != nil {
		return nil, errNotFound
	}
	e, err := a.envExact(acc.Proj.ID, env)
	if err != nil {
		return nil, err
	}
	q.mine, q.canRead = q.uid == p.User.ID, acc.canRead(e, svcID)
	if !q.canRead && !q.mine {
		return nil, errForbidden
	}
	dek, err := a.dek(acc.Proj)
	if err != nil {
		return nil, err
	}
	if len(enc) > 0 { // empty once the organization's rule for old values has removed it (trimHistory)
		pt, err := vault.Open(dek, enc, payloadAAD(q.id))
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(pt, &q.ch); err != nil {
			return nil, err
		}
	} else {
		q.ch, q.trimmed = change{Set: map[string]string{}, Delete: []string{}}, true
	}
	raw := ""
	if svcID != "" {
		raw = a.serviceNames(acc.Proj.ID)[svcID]
	}
	q.sc = &scopeCtx{acc, e, svcID, raw}
	json.Unmarshal([]byte(base), &q.base)
	if q.status == "pending" {
		cur, err := a.versions(q.sc)
		if err != nil {
			return nil, err
		}
		for k, v := range q.base {
			if cur[k] != v {
				q.staleKeys = append(q.staleKeys, k)
			}
		}
		sort.Strings(q.staleKeys)
	}
	return q, nil
}

func (a *App) handleChangeGet(w http.ResponseWriter, r *http.Request, p *Principal) error {
	q, err := a.loadChange(r, p)
	if err != nil {
		return err
	}
	out := map[string]any{"set": q.ch.Set, "delete": q.ch.Delete, "replace": q.ch.Replace, "created_by": q.by, "status": q.status, "note": q.note, "values_removed": q.trimmed}
	if q.canRead && q.status == "pending" { // what it would replace, for people who may see that anyway
		items, err := a.load(q.sc, false)
		if err != nil {
			return err
		}
		cur, gone := map[string]string{}, []string{}
		for _, it := range items {
			if _, ok := q.ch.Set[it.Key]; ok || slices.Contains(q.ch.Delete, it.Key) {
				cur[it.Key] = it.Value
			} else if q.ch.Replace && !slices.Contains(q.ch.Keep, it.Key) {
				gone = append(gone, it.Key)
			}
		}
		out["current"], out["also_deletes"], out["stale"] = cur, gone, append([]string{}, q.staleKeys...)
	}
	if q.canRead && !q.trimmed { // values are only handed out when the log says so, and count as seen
		err = a.auditUse(p, q.sc, "change.view", "view", q.ch.summary())
	} else {
		err = a.audit(p, q.sc.acc.Org.ID, q.sc.acc.Proj.ID, "change.view", scopeLabel(q.sc), q.ch.summary())
	}
	if err != nil {
		return err
	}
	writeJSON(w, 200, out)
	return nil
}

// secondPerson applies the organization's strict rule: the reviewer must be a separate, proven person who was
// already here when the change was requested.
func (a *App) secondPerson(p *Principal, q *request) error {
	if !q.sc.acc.Org.Policy.StrictApproval {
		return nil
	}
	var verified bool
	var by string
	var since int64
	if err := a.db.QueryRow(`SELECT u.email_verified,m.invited_by,m.created_at FROM users u JOIN members m ON m.user_id=u.id AND m.org_id=? WHERE u.id=?`, q.sc.acc.Org.ID, p.User.ID).Scan(&verified, &by, &since); err != nil {
		return err
	}
	switch {
	case !verified:
		return errf(403, "your email address isn't confirmed yet, so you can't approve changes. Connect GitHub under Account, or use a password reset link")
	case by == q.uid:
		return errf(403, "%s invited you, so somebody else has to approve their changes", q.by)
	case since > q.createdAt:
		return errf(403, "you joined after this change was requested, so somebody else has to approve it")
	}
	return nil
}

func (a *App) handleChangeReview(w http.ResponseWriter, r *http.Request, p *Principal) error {
	q, err := a.loadChange(r, p)
	if err != nil {
		return err
	}
	var in struct {
		Note  string
		Force bool // approve although somebody changed the same variables meanwhile
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	in.Note = clip(in.Note, 500)
	sc, verb := q.sc, r.PathValue("verb")
	status := map[string]string{"approve": "approved", "reject": "rejected"}[verb]
	switch {
	case status == "":
		return errNotFound
	case verb == "approve" && q.mine:
		return errf(403, "someone else has to approve your change")
	case !q.mine && !sc.acc.canReview(sc.env):
		return errForbidden
	}
	if verb == "approve" {
		if err := a.secondPerson(p, q); err != nil {
			return err
		}
		if len(q.staleKeys) > 0 && !in.Force {
			return &apiErr{code: 409, why: "stale", msg: strings.Join(q.staleKeys, ", ") + " changed after this was requested. Approving would overwrite the newer value"}
		}
	}
	// Two reviewers can't both act, and an approval and what it changes are saved together or not at all.
	decide := func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE change_requests SET status=?,reviewed_by=?,reviewed_at=?,review_note=? WHERE id=? AND status='pending'`, status, p.User.Email, now(), in.Note, q.id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return errf(409, "this change was already reviewed")
		}
		return nil
	}
	tell := func(what string) {
		if !q.mine {
			a.mailUsers([]string{q.uid}, fmt.Sprintf("Your change to %s/%s was %s", sc.acc.Proj.Slug, sc.env.Slug, what), fmt.Sprintf("%s %s: %s\n%s\n", p.User.Email, what, q.ch.summary(), in.Note))
		}
	}
	if verb == "reject" {
		tx, err := a.db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if err := decide(tx); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		a.audit(p, sc.acc.Org.ID, sc.acc.Proj.ID, "change.reject", scopeLabel(sc), strings.TrimSpace(q.ch.summary()+" "+in.Note))
		tell("rejected")
		writeJSON(w, 200, map[string]string{"status": status})
		return nil
	}
	out, err := a.applyWith(p, sc, "secrets.update", q.ch, q.by, decide)
	if err != nil {
		return err
	}
	a.audit(p, sc.acc.Org.ID, sc.acc.Proj.ID, "change.approve", scopeLabel(sc), "requested by "+q.by)
	tell("approved")
	writeJSON(w, 200, out)
	return nil
}
