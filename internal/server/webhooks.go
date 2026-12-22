package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/brittytino/envx/internal/vault"
)

func hookAAD(id string) []byte { return []byte("webhook|" + id) }

// notify tells every webhook of the project about an event. Names only, never values.
func (a *App) notify(sc *scopeCtx, actor, action, what string, res *changeResult) {
	rows, err := a.db.Query(`SELECT id FROM webhooks WHERE project_id=?`, sc.acc.Proj.ID)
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
	if len(ids) == 0 {
		return
	}
	ev := map[string]any{"event": action, "org": sc.acc.Org.Slug, "project": sc.acc.Proj.Slug, "environment": sc.env.Slug,
		"service": sc.svcRaw, "actor": actor, "at": now()}
	text := fmt.Sprintf("envx: %s %s in %s · %s", actor, what, sc.acc.Proj.Slug, scopeLabel(sc))
	if res != nil {
		ev["created"], ev["updated"], ev["deleted"] = res.Created, res.Updated, res.Deleted
		for _, g := range []struct {
			n string
			k []string
		}{{"added", res.Created}, {"updated", res.Updated}, {"deleted", res.Deleted}} {
			if len(g.k) > 0 {
				text += " · " + g.n + " " + strings.Join(g.k, ", ")
			}
		}
	}
	ev["text"] = text
	for _, id := range ids {
		a.send(hookRef{"webhooks", id}, ev)
	}
}

func (a *App) handleWebhookList(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	out, err := a.webhookRows(`w.project_id=? ORDER BY w.created_at`, acc.Proj.ID)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"webhooks": out})
	return nil
}

type webhookRow struct {
	Project      string `json:"project"`
	ID           string `json:"id"`
	Host         string `json:"host"` // the address itself is a secret
	Name         string `json:"name"`
	CreatedBy    string `json:"created_by"`
	LastStatus   string `json:"last_status"`
	LastAt       int64  `json:"last_at"`
	FailingSince int64  `json:"failing_since"` // 0 = the last delivery worked
	Broken       bool   `json:"broken"`        // failing for a week or longer
	LastError    string `json:"last_error"`    // the last failure, also when later deliveries worked
	LastErrorAt  int64  `json:"last_error_at"`
}

func (a *App) webhookRows(where string, args ...any) ([]*webhookRow, error) {
	rows, err := a.db.Query(`SELECT p.slug,w.id,w.host,w.name,w.created_by,w.last_status,w.last_at,w.failing_since,w.last_error,w.last_error_at FROM webhooks w JOIN projects p ON p.id=w.project_id WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*webhookRow{}
	for rows.Next() {
		h := &webhookRow{}
		if err := rows.Scan(&h.Project, &h.ID, &h.Host, &h.Name, &h.CreatedBy, &h.LastStatus, &h.LastAt, &h.FailingSince, &h.LastError, &h.LastErrorAt); err != nil {
			return nil, err
		}
		h.Broken = h.FailingSince > 0 && h.FailingSince <= now()-hookBroken
		out = append(out, h)
	}
	return out, rows.Err()
}

func (a *App) handleWebhookCreate(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	var in struct{ URL, Name string }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	u, err := a.hookURL(in.URL)
	if err != nil {
		return err
	}
	dek, err := a.dek(acc.Proj)
	if err != nil {
		return err
	}
	id, secret := newID(), randToken(24)
	b, _ := json.Marshal(hookConfig{URL: u.String(), Secret: secret})
	enc, err := vault.Seal(dek, b, hookAAD(id))
	if err != nil {
		return err
	}
	if _, err := a.db.Exec(`INSERT INTO webhooks(id,project_id,host,name,config_enc,created_by,created_at) VALUES(?,?,?,?,?,?,?)`, id, acc.Proj.ID, u.Hostname(), clip(in.Name, 60), enc, p.User.Email, now()); err != nil {
		return err
	}
	a.audit(p, acc.Org.ID, acc.Proj.ID, "webhook.create", u.Hostname(), "")
	writeJSON(w, 201, map[string]string{"id": id, "secret": secret})
	return nil
}

func (a *App) handleWebhookTest(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	var id string
	if a.db.QueryRow(`SELECT id FROM webhooks WHERE id=? AND project_id=?`, r.PathValue("id"), acc.Proj.ID).Scan(&id) != nil {
		return errNotFound
	}
	st, _ := a.sendNow(hookRef{"webhooks", id}, &delivery{id: newID(), event: map[string]any{"event": "test", "org": acc.Org.Slug, "project": acc.Proj.Slug, "at": now(),
		"text": "envx: test message from " + acc.Proj.Slug}})
	writeJSON(w, 200, map[string]string{"status": st})
	return nil
}

func (a *App) handleWebhookDelete(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	var host string
	if a.db.QueryRow(`DELETE FROM webhooks WHERE id=? AND project_id=? RETURNING host`, r.PathValue("id"), acc.Proj.ID).Scan(&host) != nil {
		return errNotFound
	}
	a.audit(p, acc.Org.ID, acc.Proj.ID, "webhook.delete", host, "")
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}
