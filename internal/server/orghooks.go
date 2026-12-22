package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/textproto"
	"net/url"
	"strings"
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
}

func alertText(e *event) string {
	f, ok := alertActions[e.Action]
	if !ok {
		return ""
	}
	t := strings.NewReplacer("%t", e.Target, "%d", e.Detail).Replace(f)
	if e.Actor == "envx" {
		return "envx: " + t
	}
	return "envx: " + e.Actor + " " + strings.ReplaceAll(t, " ()", "")
}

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
	rows, err := a.db.Query(`SELECT h.id,o.slug FROM org_hooks h JOIN orgs o ON o.id=h.org_id WHERE h.org_id=? AND h.kind='alerts'`, e.OrgID)
	if err != nil {
		return
	}
	hooks := map[string]string{}
	for rows.Next() {
		var id, slug string
		rows.Scan(&id, &slug)
		hooks[id] = slug
	}
	rows.Close()
	for id, slug := range hooks {
		status := "error: internal"
		if c, err := a.orgHook(id); err == nil {
			status = a.deliver(c, map[string]any{"event": e.Action, "org": slug, "actor": e.Actor, "target": e.Target, "detail": e.Detail, "at": e.At, "text": text})
		}
		a.db.Exec(`UPDATE org_hooks SET last_status=?,last_at=? WHERE id=?`, status, now(), id)
	}
}

// streamAudit forwards new audit events until ctx ends. A failed batch is retried with growing pauses, so
// events arrive in order and at least once.
func (a *App) streamAudit() {
	for {
		for a.streamAuditOnce() {
		}
		select {
		case <-a.ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

const streamBatch = 200

func (a *App) streamAuditOnce() (more bool) {
	rows, err := a.db.Query(`SELECT id,org_id,cursor,fails FROM org_hooks WHERE kind='audit' AND retry_at<=?`, now())
	if err != nil {
		return false
	}
	type hook struct {
		id, org       string
		cursor, fails int64
	}
	var hooks []hook
	for rows.Next() {
		var h hook
		rows.Scan(&h.id, &h.org, &h.cursor, &h.fails)
		hooks = append(hooks, h)
	}
	rows.Close()
	for _, h := range hooks {
		rows, err := a.db.Query(auditCols+`a.org_id=? AND a.id>? ORDER BY a.id LIMIT ?`, h.org, h.cursor, streamBatch)
		if err != nil {
			continue
		}
		evs := []eventRow{}
		for rows.Next() {
			var e eventRow
			if e.scan(rows) == nil {
				evs = append(evs, e)
			}
		}
		rows.Close()
		if len(evs) == 0 {
			continue
		}
		c, err := a.orgHook(h.id)
		status := "error: internal"
		if err == nil {
			status = a.deliverEvents(c, evs)
		}
		if status == "ok" {
			a.db.Exec(`UPDATE org_hooks SET cursor=?,fails=0,retry_at=0,last_status='ok',last_at=? WHERE id=?`, evs[len(evs)-1].ID, now(), h.id)
			more = more || len(evs) == streamBatch
			continue
		}
		wait := int64(10) << min(h.fails, 9) // 10 seconds up to about an hour and a half
		a.db.Exec(`UPDATE org_hooks SET fails=fails+1,retry_at=?,last_status=?,last_at=? WHERE id=?`, now()+min(wait, 3600), status, now(), h.id)
	}
	return more
}

// deliverEvents sends a batch as newline-delimited JSON, which Splunk HEC, Datadog, Elastic and Vector accept.
func (a *App) deliverEvents(c hookConfig, evs []eventRow) string {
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
	return a.post(c, b.Bytes(), "application/x-ndjson")
}

func (a *App) handleOrgHookList(w http.ResponseWriter, r *http.Request, p *Principal) error {
	o, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	rows, err := a.db.Query(`SELECT h.id,h.kind,h.name,h.created_by,h.host,h.last_status,h.last_at,h.fails,CASE h.kind WHEN 'audit' THEN (SELECT COUNT(*) FROM audit x WHERE x.org_id=h.org_id AND x.id>h.cursor) ELSE 0 END
	  FROM org_hooks h WHERE h.org_id=? ORDER BY h.created_at`, o.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, kind, name, by, host, st string
		var at, fails, waiting int64
		if err := rows.Scan(&id, &kind, &name, &by, &host, &st, &at, &fails, &waiting); err != nil {
			return err
		}
		out = append(out, map[string]any{"id": id, "kind": kind, "name": name, "created_by": by, "host": host, "last_status": st, "last_at": at, "fails": fails, "waiting": waiting})
	}
	writeJSON(w, 200, map[string]any{"hooks": out})
	return rows.Err()
}

func (a *App) handleOrgHookCreate(w http.ResponseWriter, r *http.Request, p *Principal) error {
	o, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	var in struct{ Kind, Name, URL, Header, Value string }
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
		switch textproto.CanonicalMIMEHeaderKey(in.Header) {
		case "Host", "Content-Length", "Transfer-Encoding", "Connection", "X-Envx-Signature":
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
	if _, err := a.db.Exec(`INSERT INTO org_hooks(id,org_id,kind,name,host,config_enc,cursor,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?)`,
		id, o.ID, in.Kind, clip(in.Name, 60), u.Hostname(), enc, cursor, p.User.Email, now()); err != nil {
		return err
	}
	a.audit(p, o.ID, "", "hook.create", u.Hostname(), in.Kind)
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
		st = a.deliverEvents(c, []eventRow{{Actor: p.Actor(), Action: "test", Target: o.Slug, Detail: "test event from envx", At: now()}})
	} else {
		st = a.deliver(c, map[string]any{"event": "test", "org": o.Slug, "at": now(), "text": "envx: test message from " + o.Name})
	}
	a.db.Exec(`UPDATE org_hooks SET last_status=?,last_at=?,retry_at=0 WHERE id=?`, st, now(), id)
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
