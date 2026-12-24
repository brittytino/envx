package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Every event is sealed: seal = HMAC(server key, previous seal + event). Editing or removing an event in the
// middle breaks every seal after it. Cutting off the newest events can't be detected from inside the database,
// which is why the log can also be streamed to another system.

type event struct {
	ID                                                                          int64
	OrgID, ProjectID, Project, Actor, ActorID, Action, Target, Detail, IP, Seal string
	At                                                                          int64
	Reads                                                                       bool // somebody only looked
}

func (a *App) seal(prev string, e *event) string {
	b, _ := json.Marshal([]any{prev, e.OrgID, e.ProjectID, e.Project, e.Actor, e.ActorID, e.Action, e.Target, e.Detail, e.IP, e.At})
	m := hmac.New(sha256.New, a.sealKey)
	m.Write(b)
	return hex.EncodeToString(m.Sum(nil))
}

// Looking at variables happens far more often than changing them, so those events form their own chain and can be
// kept for a shorter time.
var readActions = map[string]bool{"secrets.pull": true, "secrets.view": true, "secrets.history": true, "change.view": true, "trust.use": true}

// audit records an event. Values are never part of it.
func (a *App) audit(p *Principal, orgID, projID, action, target, detail string) error {
	return a.auditWith(p, orgID, projID, action, target, detail, nil)
}

// errAudit: values are only handed out when the log says so.
var errAudit = &apiErr{code: 503, msg: "envx can't write its audit log right now, so it won't show variables. Try again shortly; if it stays, check the server's disk."}

func newEvent(p *Principal, orgID, projID, action, target, detail string) *event {
	if r := []rune(detail); len(r) > 600 {
		detail = string(r[:600]) + "…"
	}
	if p.Tok != nil && p.Tok.Kind == "app" {
		detail = strings.TrimSpace(detail + " (through " + p.Tok.Name + ")")
	}
	return &event{OrgID: orgID, ProjectID: projID, Actor: p.Actor(), ActorID: p.ActorID(), Action: action, Target: target, Detail: detail, IP: p.IP, At: now(), Reads: readActions[action]}
}

// auditWith also runs extra in the same transaction (used for the usage counters).
func (a *App) auditWith(p *Principal, orgID, projID, action, target, detail string, extra func(*sql.Tx) error) error {
	e := newEvent(p, orgID, projID, action, target, detail)
	err := func() error {
		a.auditMu.Lock() // a queue in memory is kinder than SQLite's retries when many events arrive at once
		defer a.auditMu.Unlock()
		tx, err := a.db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if err := a.writeEvent(tx, e, extra); err != nil {
			return err
		}
		return tx.Commit()
	}()
	if err != nil {
		a.ops.metrics.auditErrors.Add(1)
		log.Printf("audit: %v", err)
		return errAudit
	}
	a.ops.metrics.event(e)
	a.alert(e)
	return nil
}

func (a *App) alert(e *event) {
	if text := alertText(e); text != "" && e.OrgID != "" {
		go a.sendAlerts(e, text)
	}
}

// writeEvent adds an event inside tx. Transactions take the write lock when they begin, so reading the last seal
// and adding to it can't interleave with another writer.
func (a *App) writeEvent(tx *sql.Tx, e *event, extra func(*sql.Tx) error) error {
	var prev string
	if err := tx.QueryRow(`SELECT head FROM audit_heads WHERE org_id=? AND reads=?`, e.OrgID, e.Reads).Scan(&prev); err != nil && err != sql.ErrNoRows {
		return err
	}
	if e.ProjectID != "" {
		tx.QueryRow(`SELECT CASE WHEN old_slug<>'' THEN old_slug ELSE slug END FROM projects WHERE id=?`, e.ProjectID).Scan(&e.Project)
	}
	e.Seal = a.seal(prev, e)
	if _, err := tx.Exec(`INSERT INTO audit(org_id,project_id,project,actor,actor_id,action,target,detail,ip,at,seal,reads) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.OrgID, e.ProjectID, e.Project, e.Actor, e.ActorID, e.Action, e.Target, e.Detail, e.IP, e.At, e.Seal, e.Reads); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO audit_heads(org_id,reads,head) VALUES(?,?,?) ON CONFLICT DO UPDATE SET head=excluded.head`, e.OrgID, e.Reads, e.Seal); err != nil {
		return err
	}
	if extra != nil {
		return extra(tx)
	}
	return nil
}

// auditUser records something a person did to their own account (signing in, two-factor, password). It is shown
// to the admins of every organization they belong to.
func (a *App) auditUser(p *Principal, u *User, action, target, detail string) {
	q := &Principal{User: u, IP: p.IP}
	a.audit(q, "", "", action, target, detail)
	rows, err := a.db.Query(`SELECT o.id FROM members m JOIN orgs o ON o.id=m.org_id WHERE m.user_id=? AND o.personal=0`, u.ID)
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
		a.audit(q, id, "", action, target, detail)
	}
}

// auditUse records that somebody looked at variables and updates the counters behind the analytics.
func (a *App) auditUse(p *Principal, sc *scopeCtx, action, kind, detail string) error {
	return a.auditWith(p, sc.acc.Org.ID, sc.acc.Proj.ID, action, scopeLabel(sc), detail, countUse(p, sc, kind))
}

func countUse(p *Principal, sc *scopeCtx, kind string) func(*sql.Tx) error {
	who, t := "human", now()
	if p.User == nil {
		who = "machine"
	}
	return func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO usage_daily(org_id,project_id,env_id,day,kind,who,n) VALUES(?,?,?,?,?,?,1)
		  ON CONFLICT DO UPDATE SET n=n+1`, sc.acc.Org.ID, sc.acc.Proj.ID, sc.env.ID, t/86400, kind, who); err != nil {
			return err
		}
		if kind == "change" {
			return nil
		}
		_, err := tx.Exec(`INSERT INTO reads(env_id,service_id,subject,first_at,last_at,n) VALUES(?,?,?,?,?,1)
		  ON CONFLICT DO UPDATE SET last_at=excluded.last_at,n=n+1`, sc.env.ID, sc.svcID, p.ActorID(), t, t)
		return err
	}
}

// ---------- reading the log ----------

// auditFilter turns the query string into SQL. Everything is a bound parameter.
func (a *App) auditFilter(orgID string, r *http.Request) (string, []any, error) {
	q := r.URL.Query()
	where, args := `a.org_id=?`, []any{orgID}
	add := func(s string, v ...any) { where += " AND " + s; args = append(args, v...) }
	like := func(s string) string { return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s) }
	if v := q.Get("actor"); v != "" { // an e-mail address, "token:<name>", or a user id
		add(`(a.actor=? OR a.actor_id=?)`, v, v)
	}
	if v := q.Get("action"); v != "" { // "secrets" matches secrets.pull, secrets.update, …
		add(`(a.action=? OR a.action LIKE ? ESCAPE '\')`, v, like(v)+".%")
	}
	if v := q.Get("kind"); v != "" { // one of the kinds that the activity page counts
		s, args, ok := kindFilter(v)
		if !ok {
			return "", nil, errf(400, "kind must be one of %s", strings.Join(activityKinds, ", "))
		}
		add(s, args...)
	}
	if q.Get("reads") == "0" { // only what changed something
		add(`a.reads=0`)
	}
	if v := q.Get("project"); v != "" {
		add(`a.project=?`, v)
	}
	if v := q.Get("q"); v != "" {
		add(`(a.target LIKE ? ESCAPE '\' OR a.detail LIKE ? ESCAPE '\' OR a.actor LIKE ? ESCAPE '\')`, "%"+like(v)+"%", "%"+like(v)+"%", "%"+like(v)+"%")
	}
	for name, op := range map[string]string{"from": ">=", "to": "<"} {
		if v := q.Get(name); v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return "", nil, errf(400, "%s must be a unix time", name)
			}
			add(`a.at`+op+`?`, n)
		}
	}
	if v := q.Get("before"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return "", nil, errf(400, "before must be an event id")
		}
		add(`a.id<?`, n)
	}
	return where, args, nil
}

const auditCols = `SELECT a.id,a.actor,a.action,a.target,a.detail,a.ip,a.at,a.project FROM audit a WHERE `

type eventRow struct {
	ID      int64  `json:"id"`
	Actor   string `json:"actor"`
	Action  string `json:"action"`
	Target  string `json:"target"`
	Detail  string `json:"detail"`
	IP      string `json:"ip"`
	At      int64  `json:"at"`
	Project string `json:"project"`
}

func (e *eventRow) scan(rows *sql.Rows) error {
	return rows.Scan(&e.ID, &e.Actor, &e.Action, &e.Target, &e.Detail, &e.IP, &e.At, &e.Project)
}

func (a *App) handleAudit(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	return a.listAudit(w, r, p, org)
}

// listAudit answers with one page of an organization's events, or all of them as a file.
func (a *App) listAudit(w http.ResponseWriter, r *http.Request, p *Principal, org *Org) error {
	where, args, err := a.auditFilter(org.ID, r)
	if err != nil {
		return err
	}
	switch f := r.URL.Query().Get("format"); f {
	case "csv", "jsonl":
		return a.exportAudit(w, p, org, where, args, f)
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := a.db.Query(auditCols+where+` ORDER BY a.id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []eventRow{}
	for rows.Next() {
		var e eventRow
		if err := e.scan(rows); err != nil {
			return err
		}
		out = append(out, e)
	}
	writeJSON(w, 200, map[string]any{"events": out, "more": len(out) == limit})
	return rows.Err()
}

// csvSafe stops spreadsheet programs from running a cell as a formula.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func (a *App) exportAudit(w http.ResponseWriter, p *Principal, org *Org, where string, args []any, format string) error {
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(10 * time.Minute))
	a.audit(p, org.ID, "", "audit.export", org.Slug, format)
	rows, err := a.db.Query(auditCols+where+` ORDER BY a.id`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="envx-audit-%s-%s.%s"`, org.Slug, time.Now().UTC().Format("2006-01-02"), format))
	var row func(e *eventRow) error
	if format == "csv" {
		h.Set("Content-Type", "text/csv; charset=utf-8")
		c := csv.NewWriter(w)
		defer c.Flush()
		c.Write([]string{"id", "time", "actor", "action", "project", "target", "detail", "ip"})
		row = func(e *eventRow) error {
			return c.Write([]string{strconv.FormatInt(e.ID, 10), time.Unix(e.At, 0).UTC().Format(time.RFC3339), csvSafe(e.Actor), e.Action, e.Project, csvSafe(e.Target), csvSafe(e.Detail), e.IP})
		}
	} else {
		h.Set("Content-Type", "application/x-ndjson")
		enc := json.NewEncoder(w)
		row = func(e *eventRow) error { return enc.Encode(e) }
	}
	for rows.Next() {
		var e eventRow
		if err := e.scan(rows); err != nil {
			log.Printf("audit export: %v", err)
			return nil
		}
		if row(&e) != nil {
			return nil // the client went away
		}
	}
	return nil
}

// handleAuditVerify recomputes every seal.
func (a *App) handleAuditVerify(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(10 * time.Minute))
	res, err := a.verifyAudit(org.ID)
	if err != nil {
		return err
	}
	a.audit(p, org.ID, "", "audit.verify", org.Slug, fmt.Sprintf("intact=%v checked=%d", res["ok"], res["checked"]))
	writeJSON(w, 200, res)
	return nil
}

func (a *App) verifyAudit(orgID string) (map[string]any, error) {
	total := map[string]any{"ok": true, "checked": 0, "unsealed": 0}
	for _, reads := range []bool{false, true} {
		res, err := a.verifyChain(orgID, reads)
		if err != nil {
			return nil, err
		}
		total["checked"] = total["checked"].(int) + res["checked"].(int)
		total["unsealed"] = total["unsealed"].(int) + res["unsealed"].(int)
		if res["ok"] == false && total["ok"] == true {
			total["ok"], total["first_bad"], total["first_bad_at"] = false, res["first_bad"], res["first_bad_at"]
		}
	}
	return total, nil
}

func (a *App) verifyChain(orgID string, reads bool) (map[string]any, error) {
	tx, err := a.db.BeginTx(a.ctx, &sql.TxOptions{ReadOnly: true}) // one snapshot, so events written meanwhile don't matter
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var prev, head string
	if err := tx.QueryRow(`SELECT anchor,head FROM audit_heads WHERE org_id=? AND reads=?`, orgID, reads).Scan(&prev, &head); err != nil && err != sql.ErrNoRows {
		return nil, err
	}
	rows, err := tx.Query(`SELECT id,project_id,project,actor,actor_id,action,target,detail,ip,at,seal FROM audit WHERE org_id=? AND reads=? ORDER BY id`, orgID, reads)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	checked, before := 0, 0
	bad := func(id, at int64) map[string]any {
		return map[string]any{"ok": false, "checked": checked, "unsealed": before, "first_bad": id, "first_bad_at": at}
	}
	for rows.Next() {
		e := event{OrgID: orgID}
		if err := rows.Scan(&e.ID, &e.ProjectID, &e.Project, &e.Actor, &e.ActorID, &e.Action, &e.Target, &e.Detail, &e.IP, &e.At, &e.Seal); err != nil {
			return nil, err
		}
		if e.Seal == "" && checked == 0 && prev == "" { // written before envx sealed its log
			before++
			continue
		}
		want := a.seal(prev, &e)
		if !hmac.Equal([]byte(want), []byte(e.Seal)) {
			return bad(e.ID, e.At), nil
		}
		prev = e.Seal
		checked++
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if prev != head { // the newest events are gone
		return bad(0, 0), nil
	}
	return map[string]any{"ok": true, "checked": checked, "unsealed": before}, nil
}

// trimAudit applies an organization's retention rule in small steps, keeping the rest verifiable.
func (a *App) trimAudit(orgID string, reads bool, days int) error {
	cut := now() - int64(days)*86400
	for {
		n, err := a.trimAuditStep(orgID, reads, cut)
		if err != nil || n == 0 {
			return err
		}
		select { // let everybody else write in between
		case <-a.ctx.Done():
			return nil
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (a *App) trimAuditStep(orgID string, reads bool, cut int64) (int, error) {
	a.auditMu.Lock()
	defer a.auditMu.Unlock()
	tx, err := a.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	hold, err := streamHold(tx, orgID, reads) // a stream that hasn't delivered an event yet keeps it
	if err != nil {
		return 0, err
	}
	rows, err := tx.Query(`SELECT id,at,seal FROM audit WHERE org_id=? AND reads=? ORDER BY id LIMIT 2000`, orgID, reads)
	if err != nil {
		return 0, err
	}
	var last int64
	var anchor string
	n := 0
	for rows.Next() {
		var id, at int64
		var seal string
		rows.Scan(&id, &at, &seal)
		if at >= cut || id > hold {
			break
		}
		last, anchor = id, seal
		n++
	}
	rows.Close()
	if n == 0 {
		return 0, nil
	}
	if err := a.countLost(tx, orgID, reads, last); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`DELETE FROM audit WHERE org_id=? AND reads=? AND id<=?`, orgID, reads, last); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`UPDATE audit_heads SET anchor=? WHERE org_id=? AND reads=?`, anchor, orgID, reads); err != nil {
		return 0, err
	}
	return n, tx.Commit()
}
