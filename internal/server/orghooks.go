package server

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/http"
	"net/textproto"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Organization webhooks come in two kinds:
//   alerts  one message per important event (Slack, Discord or any endpoint)
//   audit   the whole audit log in order, delivered at least once (Splunk, Datadog, Elastic, your own endpoint)

var alertActions = map[string]string{
	"member.invite": "invited %t (%d)", "member.join": "%t joined (%d)", "member.role": "changed the role of %t: %d", "member.remove": "removed %t",
	"policy.update": "changed the organization rules: %d", "org.rename": "renamed the organization: %d", "group.delete": "deleted the group %t",
	"token.create": "created the access token %t (%d)", "trust.create": "let CI in without a token: %t (%d)",
	"access.request": "asked for access to %t (%d)", "access.approve": "approved access to %t (%d)", "access.emergency": "opened %t with emergency access (%d)",
	"project.access": "changed who can open %t (%d)", "change.request": "wants to change %t: %d", "service.delete": "moved the service %t to the trash", "env.access": "changed the access rules of %t (%d)", "env.delete": "moved the environment %t to the trash", "project.delete": "moved the project %t to the trash",
	"trash.purge": "deleted %t for good", "secrets.restore": "restored %t (%d)", "audit.export": "exported the audit log", "user.2fa.disable": "turned off two-factor for %t",
	"rotation.due": "%d in %t should get new values", "token.expiring": "the token %t expires soon (%d)", "hook.create": "added a webhook to %t (%d)", "hook.delete": "removed a webhook to %t",
	"hook.broken": "the webhook to %t has failed for a week: %d", "hook.gap": "audit stream to %t: %d",
	"github.connect": "connected %p to the repository %t (%d)", "github.disconnect": "disconnected %p from %t (%d)", "github.target": "sends %t of %p %d",
	"incident.open": "opened the list %t: %d", "incident.close": "closed the list %t (%d)",
	"hosting.sync.failed": "%t of %p could not be sent: %d", "hosting.sync.recovered": "%t of %p is sent again (%d)", "hosting.sync.held": "%t of %p waits with a deployment: %d",
	"github.sync.failed": "%t of %p could not be sent to GitHub: %d", "github.sync.recovered": "%t of %p reaches GitHub again (%d)",
}

func alertText(e *event) string {
	f, ok := alertActions[e.Action]
	if !ok {
		return ""
	}
	t := strings.ReplaceAll(strings.NewReplacer("%t", e.Target, "%d", e.Detail, "%p", e.Project).Replace(f), " ()", "")
	if e.Actor == "envx" {
		return "envx: " + t
	}
	return "envx: " + e.Actor + " " + t
}

var headerRe = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

func orgHookAAD(id string) string { return "org-hook|" + id }

func (a *App) orgHook(id string) (hookConfig, error) {
	var c hookConfig
	var enc []byte
	if err := a.db.QueryRow(`SELECT config_enc FROM org_hooks WHERE id=?`, id).Scan(&enc); err != nil {
		return c, errNotFound
	}
	pt, err := a.v.OpenMaster(enc, orgHookAAD(id))
	if err != nil {
		return c, err
	}
	return c, json.Unmarshal(pt, &c)
}

func (a *App) sendAlerts(e *event, text string) {
	var slug string
	ids := []string{}
	if err := a.each(`SELECT h.id,o.slug FROM org_hooks h JOIN orgs o ON o.id=h.org_id WHERE h.org_id=? AND h.kind='alerts'`, []any{e.OrgID}, func(id, org string, _ int) { ids, slug = append(ids, id), org }); err != nil {
		log.Printf("alerts: %v", err)
	}
	for _, id := range ids {
		a.send(hookRef{"org_hooks", id}, map[string]any{"event": e.Action, "org": slug, "project": e.Project, "actor": e.Actor, "target": e.Target, "detail": e.Detail, "at": e.At, "text": text})
	}
}

// ---------- streaming the audit log ----------

// A stream keeps its place in the database (org_hooks.cursor) and moves it only after the receiver said yes. So
// events arrive in order and at least once: after a crash or a lost answer the last batch comes again, and the
// receiver can tell by the ids. Each stream is delivered on its own, with one batch in memory, so a slow or dead
// receiver holds up nobody else.

const (
	streamBatch    = 200
	streamEvery    = 5 * time.Second
	streamPatience = int64(30 * 86400) // a stream that has failed for this long no longer keeps old events from being deleted
)

func (a *App) streamAudit() {
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		a.startStreams(&wg)
		if !a.sleep(streamEvery) {
			return
		}
	}
}

// startStreams starts every stream that is due and not already running.
func (a *App) startStreams(wg *sync.WaitGroup) {
	var due []string
	if err := a.each(`SELECT id,'' FROM org_hooks WHERE kind='audit' AND retry_at<=?`, []any{now()}, func(id, _ string, _ int) { due = append(due, id) }); err != nil {
		logHook(err)
		return
	}
	a.hooks.mu.Lock()
	defer a.hooks.mu.Unlock()
	if a.hooks.streams == nil {
		a.hooks.streams = map[string]bool{}
	}
	for _, id := range due {
		if a.hooks.streams[id] {
			continue
		}
		a.hooks.streams[id] = true
		wg.Go(func() {
			for a.streamOnce(id) {
			}
			a.hooks.mu.Lock()
			delete(a.hooks.streams, id)
			a.hooks.mu.Unlock()
		})
	}
}

// streamEvent adds to an event whether somebody only looked, so that a receiver can filter.
type streamEvent struct {
	eventRow
	Reads bool `json:"reads"`
}

// streamOnce delivers the next batch of one stream. more is true when there is probably another one.
func (a *App) streamOnce(id string) (more bool) {
	var org, host string
	var cursor, fails, lost, top int64
	var changesOnly bool
	if err := a.db.QueryRow(`SELECT org_id,host,cursor,fails,lost,changes_only FROM org_hooks WHERE id=?`, id).Scan(&org, &host, &cursor, &fails, &lost, &changesOnly); err != nil {
		return false // deleted, or the database can't be read; then the next round tries again
	}
	// The newest id is read first. Everything up to it has been looked at, even if this stream leaves some out.
	if err := a.db.QueryRow(`SELECT COALESCE(MAX(id),0) FROM audit WHERE org_id=?`, org).Scan(&top); err != nil || top <= cursor {
		return false
	}
	evs, err := a.streamEvents(org, cursor, top, changesOnly)
	if err != nil {
		logHook(err)
		return false
	}
	to := top
	if len(evs) == streamBatch {
		to = evs[len(evs)-1].ID
	}
	if len(evs) > 0 {
		status := "error: internal"
		if c, err := a.orgHook(id); err == nil {
			status = a.deliverEvents(c, evs)
		}
		if a.ctx.Err() != nil {
			return false
		}
		a.hookResult(hookRef{"org_hooks", id}, status)
		if status != "ok" {
			wait := min(int64(10)<<min(fails, 9), 3600) // 10 seconds up to an hour
			_, err := a.db.Exec(`UPDATE org_hooks SET fails=fails+1,retry_at=? WHERE id=?`, now()+wait, id)
			logHook(err)
			return false
		}
	}
	if _, err := a.db.Exec(`UPDATE org_hooks SET cursor=?,fails=0,retry_at=0,lost=0 WHERE id=?`, to, id); err != nil {
		logHook(err)
		return false
	}
	if lost > 0 { // goes to the receiver as well, as the next event
		a.hookEvent(org, "hook.gap", host, fmt.Sprintf("the stream works again, but %d events are missing: they were too old to keep before they could be delivered", lost))
	}
	return len(evs) == streamBatch
}

func (a *App) streamEvents(org string, after, upTo int64, changesOnly bool) ([]streamEvent, error) {
	rows, err := a.db.Query(`SELECT a.id,a.actor,a.action,a.target,a.detail,a.ip,a.at,a.project,a.reads FROM audit a WHERE a.org_id=? AND a.id>? AND a.id<=? AND (a.reads=0 OR ?=0) ORDER BY a.id LIMIT ?`, org, after, upTo, changesOnly, streamBatch)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []streamEvent
	for rows.Next() {
		var e streamEvent
		if err := rows.Scan(&e.ID, &e.Actor, &e.Action, &e.Target, &e.Detail, &e.IP, &e.At, &e.Project, &e.Reads); err != nil {
			return nil, err // better late than with a hole
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// hookEvent records something that envx itself has to say about a webhook.
func (a *App) hookEvent(orgID, action, host, detail string) {
	ev := newEvent(&Principal{}, orgID, "", action, host, detail)
	ev.Actor = "envx"
	a.save(ev, func(*sql.Tx) error { return nil })
	a.alert(ev)
}

// deliverEvents sends a batch as newline-delimited JSON, which Splunk HEC, Datadog, Elastic and Vector accept.
func (a *App) deliverEvents(c hookConfig, evs []streamEvent) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	splunk := strings.Contains(c.URL, "/services/collector")
	for i := range evs {
		if splunk {
			enc.Encode(map[string]any{"time": evs[i].At, "source": "envx", "sourcetype": "_json", "event": evs[i]})
		} else {
			enc.Encode(evs[i])
		}
	}
	return a.post(c, b.Bytes(), "application/x-ndjson", fmt.Sprintf("audit-%d-%d", evs[0].ID, evs[len(evs)-1].ID))
}

// streamHold returns the newest event that the retention rule may delete: what a stream hasn't delivered yet stays.
// Only a stream that has failed for a month gives up that right, or a forgotten receiver would keep the log forever.
func streamHold(tx *sql.Tx, orgID string, reads bool) (int64, error) {
	var c sql.NullInt64
	err := tx.QueryRow(`SELECT MIN(cursor) FROM org_hooks WHERE org_id=? AND kind='audit' AND (?=0 OR changes_only=0) AND (failing_since=0 OR failing_since>?)`, orgID, reads, now()-streamPatience).Scan(&c)
	if !c.Valid {
		return math.MaxInt64, err
	}
	return c.Int64, err
}

// countLost notes on every stream how many events are about to be deleted before it could deliver them. The first
// time is an event of its own, and so is the end of it, with the number.
func (a *App) countLost(tx *sql.Tx, orgID string, reads bool, upTo int64) error {
	type stream struct {
		id, host     string
		cursor, lost int64
	}
	rows, err := tx.Query(`SELECT id,host,cursor,lost FROM org_hooks WHERE org_id=? AND kind='audit' AND cursor<? AND (?=0 OR changes_only=0)`, orgID, upTo, reads)
	if err != nil {
		return err
	}
	var behind []stream
	for rows.Next() {
		var s stream
		if err := rows.Scan(&s.id, &s.host, &s.cursor, &s.lost); err != nil {
			rows.Close()
			return err
		}
		behind = append(behind, s)
	}
	rows.Close()
	for _, s := range behind {
		var n int64
		if err := tx.QueryRow(`SELECT COUNT(*) FROM audit WHERE org_id=? AND reads=? AND id>? AND id<=?`, orgID, reads, s.cursor, upTo).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			continue
		}
		if _, err := tx.Exec(`UPDATE org_hooks SET lost=lost+? WHERE id=?`, n, s.id); err != nil {
			return err
		}
		if s.lost == 0 {
			ev := newEvent(&Principal{}, orgID, "", "hook.lost", s.host, "this stream has failed for a month, so the retention rule now deletes events that it never delivered")
			ev.Actor = "envx"
			if err := a.writeEvent(tx, ev, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

// ---------- settings ----------

func (a *App) handleOrgHookList(w http.ResponseWriter, r *http.Request, p *Principal) error {
	o, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	rows, err := a.db.Query(`SELECT h.id,h.kind,h.name,h.created_by,h.host,h.last_status,h.last_at,h.fails,CASE h.kind WHEN 'audit' THEN (SELECT COUNT(*) FROM audit x WHERE x.org_id=h.org_id AND x.id>h.cursor AND (x.reads=0 OR h.changes_only=0)) ELSE 0 END,
	    h.changes_only,h.lost,h.failing_since,h.last_error,h.last_error_at
	  FROM org_hooks h WHERE h.org_id=? ORDER BY h.created_at`, o.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, kind, name, by, host, st, lastErr string
		var at, fails, waiting, lost, since, errAt int64
		var changesOnly bool
		if err := rows.Scan(&id, &kind, &name, &by, &host, &st, &at, &fails, &waiting, &changesOnly, &lost, &since, &lastErr, &errAt); err != nil {
			return err
		}
		out = append(out, map[string]any{"id": id, "kind": kind, "name": name, "created_by": by, "host": host, "last_status": st, "last_at": at, "fails": fails, "waiting": waiting,
			"changes_only": changesOnly, "lost": lost, "failing_since": since, "broken": since > 0 && since <= now()-hookBroken, "last_error": lastErr, "last_error_at": errAt})
	}
	writeJSON(w, 200, map[string]any{"hooks": out})
	return rows.Err()
}

func (a *App) handleOrgHookCreate(w http.ResponseWriter, r *http.Request, p *Principal) error {
	o, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	var in struct {
		Kind, Name, URL, Header, Value string
		ChangesOnly                    bool `json:"changes_only"` // audit: leave out the events where somebody only looked
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	if in.Kind != "alerts" && in.Kind != "audit" {
		return errf(400, "kind must be alerts or audit")
	}
	u, err := a.hookURL(in.URL)
	if err != nil {
		return err
	}
	in.Header, in.Value = strings.TrimSpace(in.Header), strings.TrimSpace(in.Value)
	if in.Header != "" {
		if !headerRe.MatchString(in.Header) || strings.ContainsAny(in.Value, "\r\n") {
			return errf(400, "that is not a valid header")
		}
		switch h := textproto.CanonicalMIMEHeaderKey(in.Header); {
		case h == "Host", h == "Content-Length", h == "Transfer-Encoding", h == "Connection", strings.HasPrefix(h, "X-Envx-"):
			return errf(400, "the header %s can't be set", in.Header)
		}
	}
	id, secret := newID(), randToken(24)
	b, _ := json.Marshal(hookConfig{URL: u.String(), Secret: secret, Header: in.Header, Value: in.Value})
	enc, err := a.v.SealMaster(b, orgHookAAD(id))
	if err != nil {
		return err
	}
	var cursor int64 // a stream starts now; older events can be exported
	a.db.QueryRow(`SELECT COALESCE(MAX(id),0) FROM audit WHERE org_id=?`, o.ID).Scan(&cursor)
	if _, err := a.db.Exec(`INSERT INTO org_hooks(id,org_id,kind,name,host,config_enc,cursor,changes_only,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		id, o.ID, in.Kind, clip(in.Name, 60), u.Hostname(), enc, cursor, in.Kind == "audit" && in.ChangesOnly, p.User.Email, now()); err != nil {
		return err
	}
	what := in.Kind
	if in.Kind == "audit" && in.ChangesOnly {
		what += ", changes only"
	}
	a.audit(p, o.ID, "", "hook.create", u.Hostname(), what)
	writeJSON(w, 201, map[string]string{"id": id, "secret": secret})
	return nil
}

func (a *App) handleOrgHookTest(w http.ResponseWriter, r *http.Request, p *Principal) error {
	o, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	id := r.PathValue("id")
	var kind string
	if a.db.QueryRow(`SELECT kind FROM org_hooks WHERE id=? AND org_id=?`, id, o.ID).Scan(&kind) != nil {
		return errNotFound
	}
	c, err := a.orgHook(id)
	if err != nil {
		return err
	}
	var st string
	if kind == "audit" {
		st = a.deliverEvents(c, []streamEvent{{eventRow: eventRow{Actor: p.Actor(), Action: "test", Target: o.Slug, Detail: "test event from envx", At: now()}}})
	} else {
		st = a.deliver(c, map[string]any{"event": "test", "org": o.Slug, "at": now(), "text": "envx: test message from " + o.Name}, newID())
	}
	a.hookResult(hookRef{"org_hooks", id}, st)
	if st == "ok" { // it works again: don't wait for the next try
		a.db.Exec(`UPDATE org_hooks SET retry_at=0 WHERE id=?`, id)
	}
	writeJSON(w, 200, map[string]string{"status": st})
	return nil
}

func (a *App) handleOrgHookDelete(w http.ResponseWriter, r *http.Request, p *Principal) error {
	o, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	var host string
	if a.db.QueryRow(`DELETE FROM org_hooks WHERE id=? AND org_id=? RETURNING host`, r.PathValue("id"), o.ID).Scan(&host) != nil {
		return errNotFound
	}
	a.audit(p, o.ID, "", "hook.delete", host, "")
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

// hookURL validates a webhook address. Whether it is a public address is checked again when connecting.
func (a *App) hookURL(s string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && !(a.cfg.AllowPrivateWebhooks && u.Scheme == "http")) {
		return nil, errf(400, "enter a valid https:// webhook URL")
	}
	return u, nil
}
