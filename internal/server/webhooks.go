package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/brittytino/envx/internal/vault"
)

type hookConfig struct {
	URL    string `json:"url"`
	Secret string `json:"secret"`
	Header string `json:"header,omitempty"` // an extra header, e.g. Authorization for a log collector
	Value  string `json:"value,omitempty"`
}

var headerRe = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

var blockedNets = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("64:ff9b::/96"),
}

func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, n := range blockedNets {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

// hookClient refuses private addresses at dial time (after DNS), so webhooks can't be used to reach
// internal services or cloud metadata. Redirects are not followed.
func (a *App) hookClient() *http.Client {
	d := &net.Dialer{Timeout: 5 * time.Second, ControlContext: func(_ context.Context, _, addr string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(addr)
		if err != nil {
			return err
		}
		if !a.cfg.AllowPrivateWebhooks && !publicIP(ap.Addr()) {
			return fmt.Errorf("address is not public")
		}
		return nil
	}}
	return &http.Client{
		Timeout:       10 * time.Second,
		Transport:     &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func hookAAD(id string) []byte { return []byte("webhook|" + id) }

func (a *App) sendHook(pr *Project, id string, event map[string]any) string {
	status := func() string {
		var enc []byte
		if a.db.QueryRow(`SELECT config_enc FROM webhooks WHERE id=? AND project_id=?`, id, pr.ID).Scan(&enc) != nil {
			return "error: webhook not found"
		}
		dek, err := a.dek(pr)
		if err != nil {
			return "error: internal"
		}
		pt, err := vault.Open(dek, enc, hookAAD(id))
		if err != nil {
			return "error: internal"
		}
		var c hookConfig
		json.Unmarshal(pt, &c)
		return a.deliver(c, event)
	}()
	a.db.Exec(`UPDATE webhooks SET last_status=?,last_at=? WHERE id=?`, status, now(), id)
	return status
}

// deliver posts one event, in the shape Slack and Discord expect when the address is theirs.
func (a *App) deliver(c hookConfig, event map[string]any) string {
	u, err := url.Parse(c.URL)
	if err != nil {
		return "error: invalid URL"
	}
	var body any = event
	text, _ := event["text"].(string)
	switch host := u.Hostname(); {
	case host == "hooks.slack.com":
		body = map[string]any{"text": strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(text)}
	case host == "discord.com" || host == "discordapp.com":
		if t := []rune(text); len(t) > 1900 {
			text = string(t[:1900]) + "…"
		}
		body = map[string]any{"content": text, "allowed_mentions": map[string]any{"parse": []string{}}}
	}
	b, _ := json.Marshal(body)
	return a.post(c, b, "application/json")
}

func (a *App) post(c hookConfig, b []byte, contentType string) string {
	req, err := http.NewRequestWithContext(a.ctx, "POST", c.URL, bytes.NewReader(b))
	if err != nil {
		return "error: invalid URL"
	}
	mac := hmac.New(sha256.New, []byte(c.Secret))
	mac.Write(b)
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "envx")
	if c.Header != "" {
		req.Header.Set(c.Header, c.Value)
	}
	req.Header.Set("X-Envx-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	resp, err := a.hookClient().Do(req)
	if err != nil { // the error text can contain the URL, which is itself a secret
		return "error: could not deliver (unreachable or not a public address)"
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Sprintf("error: HTTP %d", resp.StatusCode)
	}
	return "ok"
}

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
	pr := *sc.acc.Proj
	for _, id := range ids {
		go a.sendHook(&pr, id, ev)
	}
}

func (a *App) handleWebhookList(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	rows, err := a.db.Query(`SELECT id,host,created_by,last_status,last_at FROM webhooks WHERE project_id=? ORDER BY created_at`, acc.Proj.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, host, by, st string
		var at int64
		rows.Scan(&id, &host, &by, &st, &at)
		out = append(out, map[string]any{"id": id, "host": host, "created_by": by, "last_status": st, "last_at": at})
	}
	writeJSON(w, 200, map[string]any{"webhooks": out})
	return nil
}

func (a *App) handleWebhookCreate(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	var in struct {
		URL string `json:"url"`
	}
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
	if _, err := a.db.Exec(`INSERT INTO webhooks(id,project_id,host,config_enc,created_by,created_at) VALUES(?,?,?,?,?,?)`, id, acc.Proj.ID, u.Hostname(), enc, p.User.Email, now()); err != nil {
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
	st := a.sendHook(acc.Proj, r.PathValue("id"), map[string]any{"event": "test", "org": acc.Org.Slug, "project": acc.Proj.Slug, "at": now(),
		"text": "envx: test message from " + acc.Proj.Slug})
	writeJSON(w, 200, map[string]string{"status": st})
	return nil
}

func (a *App) handleWebhookDelete(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	a.db.Exec(`DELETE FROM webhooks WHERE id=? AND project_id=?`, r.PathValue("id"), acc.Proj.ID)
	a.audit(p, acc.Org.ID, acc.Proj.ID, "webhook.delete", r.PathValue("id"), "")
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}
