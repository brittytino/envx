package server

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/mail"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/brittytino/envx/internal/github"
)

// What whoever runs the server sets up in the web app after the first start: e-mail and GitHub sign-in. Environment
// variables win over what is stored here, so an installation that is managed by a script stays that way.

func (a *App) routesSetup(mux *http.ServeMux) {
	admin := func(fn hfn) http.HandlerFunc {
		return a.api(true, func(w http.ResponseWriter, r *http.Request, p *Principal) error {
			if err := a.serverAdmin(p); err != nil {
				return err
			}
			return fn(w, r, p)
		})
	}
	mux.HandleFunc("GET /api/admin/guide", admin(a.handleGuide))
	mux.HandleFunc("POST /api/admin/guide/{verb}", admin(a.handleGuideHide))
	mux.HandleFunc("GET /api/admin/mail", admin(a.handleMailGet))
	mux.HandleFunc("PUT /api/admin/mail", admin(a.handleMailPut))
	mux.HandleFunc("DELETE /api/admin/mail", admin(a.handleMailDelete))
	mux.HandleFunc("POST /api/admin/mail/test", admin(a.handleMailTest))
	mux.HandleFunc("GET /api/admin/github", admin(a.handleGitHubAppGet))
	mux.HandleFunc("PUT /api/admin/github", admin(a.handleGitHubAppPut))
	mux.HandleFunc("DELETE /api/admin/github", admin(a.handleGitHubAppDelete))
}

// ---------- e-mail ----------

type mailConf struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	From     string `json:"from"`
	// Implicit is TLS from the first byte (port 465). Otherwise STARTTLS is used when the server offers it.
	Implicit bool `json:"implicit"`
}

// mailSettings returns nil when no mail server is set up. source is "environment" or "settings".
func (a *App) mailSettings() (c *mailConf, source string, err error) {
	if a.cfg.SMTPURL != "" {
		u, err := url.Parse(a.cfg.SMTPURL)
		if err != nil || u.Hostname() == "" || (u.Scheme != "smtp" && u.Scheme != "smtps") {
			return nil, "environment", errors.New("ENVX_SMTP_URL is not a valid smtp:// or smtps:// URL") // don't log the URL: it holds the password
		}
		c = &mailConf{Host: u.Hostname(), From: a.cfg.SMTPFrom, Implicit: u.Scheme == "smtps"}
		c.Port, _ = strconv.Atoi(u.Port())
		if u.User != nil {
			c.User = u.User.Username()
			c.Password, _ = u.User.Password()
		}
		if c.Port == 0 {
			c.Port = map[bool]int{true: 465, false: 587}[c.Implicit]
		}
		return c, "environment", nil
	}
	c = &mailConf{}
	if ok, err := a.settingJSON("mail", c); err != nil || !ok {
		return nil, "", err
	}
	return c, "settings", nil
}

// Links in e-mails must come from configuration, never from the request's Host header.
func (a *App) emailEnabled() bool {
	if a.cfg.PublicURL == "" {
		return false
	}
	c, _, err := a.mailSettings()
	return err == nil && c != nil && c.From != ""
}

func (a *App) handleMailGet(w http.ResponseWriter, r *http.Request, p *Principal) error {
	c, source, err := a.mailSettings()
	out := map[string]any{"enabled": a.emailEnabled(), "source": source, "public_url": a.cfg.PublicURL, "problem": ""}
	if err != nil {
		out["problem"] = err.Error()
	}
	if c != nil {
		out["host"], out["port"], out["user"], out["from"], out["has_password"] = c.Host, c.Port, c.User, c.From, c.Password != ""
	}
	writeJSON(w, 200, out)
	return nil
}

// readMail checks the form. An empty password means the stored one, but only for the same server and user: it must not
// be possible to send it to another server.
func (a *App) readMail(r *http.Request) (*mailConf, error) {
	var c mailConf
	if err := readJSON(r, &c); err != nil {
		return nil, err
	}
	c.Host, c.User, c.From = strings.ToLower(strings.TrimSpace(c.Host)), strings.TrimSpace(c.User), strings.TrimSpace(c.From)
	if c.Host == "" || strings.ContainsAny(c.Host, "/:@ \r\n\t") {
		return nil, errf(400, "enter the mail server's name, for example smtp-relay.brevo.com")
	}
	if c.Port == 0 {
		c.Port = 587
	}
	if c.Port < 1 || c.Port > 65535 {
		return nil, errf(400, "the port must be between 1 and 65535, usually 587")
	}
	if ad, err := mail.ParseAddress(c.From); err != nil || ad.Address != c.From || strings.ContainsAny(c.From, "\r\n<>") {
		return nil, errf(400, "enter the address the mails come from, for example envx@example.com")
	}
	if strings.ContainsAny(c.User+c.Password, "\r\n\x00") {
		return nil, errf(400, "the username or password contains a line break")
	}
	if strings.HasSuffix(c.Host, ".gmail.com") { // Google shows app passwords in groups of four
		c.Password = strings.ReplaceAll(c.Password, " ", "")
	}
	c.Implicit = c.Port == 465
	if c.Password == "" && c.User != "" {
		var old mailConf
		if ok, err := a.settingJSON("mail", &old); err != nil {
			return nil, err
		} else if !ok || old.Host != c.Host || old.User != c.User || old.Port != c.Port {
			return nil, errf(400, "enter the password for this mail server")
		}
		c.Password = old.Password
	}
	return &c, nil
}

func (a *App) handleMailPut(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if a.cfg.SMTPURL != "" {
		return errf(409, "e-mail is set up with ENVX_SMTP_URL in the server's environment, change it there")
	}
	c, err := a.readMail(r)
	if err != nil {
		return err
	}
	if err := a.setSettingJSON("mail", c); err != nil {
		return err
	}
	a.audit(p, "", "", "server.mail", c.Host, "sends as "+c.From)
	writeJSON(w, 200, map[string]any{"enabled": a.emailEnabled()})
	return nil
}

func (a *App) handleMailDelete(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if a.cfg.SMTPURL != "" {
		return errf(409, "e-mail is set up with ENVX_SMTP_URL in the server's environment, change it there")
	}
	if _, err := a.db.Exec(`DELETE FROM settings WHERE key='mail'`); err != nil {
		return err
	}
	a.audit(p, "", "", "server.mail", "", "turned off")
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

// POST /api/admin/mail/test sends one mail to the person who asks, with what is in the form before it is saved.
func (a *App) handleMailTest(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if !a.rl.allow("mailtest:"+p.User.ID, 10, 10*time.Minute) {
		return errf(429, "that were many tests, wait a few minutes")
	}
	var c *mailConf
	var err error
	if a.cfg.SMTPURL != "" {
		c, _, err = a.mailSettings()
		if err == nil && c.From == "" {
			err = errors.New("ENVX_SMTP_FROM is not set")
		}
	} else {
		c, err = a.readMail(r)
	}
	if err != nil {
		var ae *apiErr
		if errors.As(err, &ae) {
			return err
		}
		return errf(400, "%v", err)
	}
	where := orDefault(a.cfg.PublicURL, "your envx server")
	if err := c.send(p.User.Email, "envx can send e-mail", "This is the test you asked for on "+where+".\n\nInvitations, password resets and alerts will come from this address.\n"); err != nil {
		return errf(400, "%s", mailProblem(c, err))
	}
	writeJSON(w, 200, map[string]string{"to": p.User.Email})
	return nil
}

// mailProblem says what a person can do about an error of the mail server.
func mailProblem(c *mailConf, err error) string {
	var te *textproto.Error
	var ne net.Error
	msg := clip(err.Error(), 300)
	switch {
	case errors.As(err, &te) && (te.Code == 535 || te.Code == 534 || te.Code == 530):
		s := "The mail server didn't accept the username or password."
		if strings.HasSuffix(c.Host, "gmail.com") {
			s += " Gmail needs an app password: turn on 2-Step Verification and create one at myaccount.google.com/apppasswords. Your normal password doesn't work."
		}
		return s + " It said: " + msg
	case errors.As(err, &te) && te.Code >= 500:
		return "The mail server refused the message. Often the from address isn't verified there yet. It said: " + msg
	case errors.As(err, &ne) && ne.Timeout():
		return fmt.Sprintf("No answer from %s on port %d. Many hosting companies block outgoing mail ports; try 587, 2525 or 465.", c.Host, c.Port)
	}
	return "That didn't work: " + msg
}

// ---------- GitHub sign-in ----------

type githubApp struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

// githubLogin returns the OAuth app that people sign in with. source is "environment", "settings" or empty.
func (a *App) githubLogin() (app githubApp, source string) {
	if a.cfg.GitHubClientID != "" && a.cfg.GitHubClientSecret != "" {
		return githubApp{a.cfg.GitHubClientID, a.cfg.GitHubClientSecret}, "environment"
	}
	if ok, err := a.settingJSON("github_login", &app); ok && err == nil && app.ClientID != "" {
		return app, "settings"
	}
	return githubApp{}, ""
}

func (a *App) githubEnabled() bool {
	_, source := a.githubLogin()
	return source != ""
}

func (a *App) oauth() github.OAuth {
	app, _ := a.githubLogin()
	return github.OAuth{URL: a.cfg.GitHubURL, API: a.cfg.GitHubAPI, ClientID: app.ClientID, ClientSecret: app.ClientSecret}
}

func (a *App) handleGitHubAppGet(w http.ResponseWriter, r *http.Request, p *Principal) error {
	app, source := a.githubLogin()
	base := a.baseURL(r)
	writeJSON(w, 200, map[string]any{"enabled": source != "", "source": source, "client_id": app.ClientID, "homepage": base, "callback_url": base + "/api/auth/github/callback",
		"new_app_url": strings.TrimRight(orDefault(a.cfg.GitHubURL, github.DefaultURL), "/") + "/settings/applications/new"})
	return nil
}

func (a *App) handleGitHubAppPut(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in githubApp
	if err := readJSON(r, &in); err != nil {
		return err
	}
	old, source := a.githubLogin()
	if source == "environment" {
		return errf(409, "GitHub sign-in is set up in the server's environment, change it there")
	}
	in.ClientID, in.ClientSecret = strings.TrimSpace(in.ClientID), strings.TrimSpace(in.ClientSecret)
	if in.ClientSecret == "" && in.ClientID == old.ClientID {
		in.ClientSecret = old.ClientSecret
	}
	if in.ClientID == "" || in.ClientSecret == "" {
		return errf(400, "enter the client ID and the client secret")
	}
	o := github.OAuth{URL: a.cfg.GitHubURL, API: a.cfg.GitHubAPI, ClientID: in.ClientID, ClientSecret: in.ClientSecret}
	if err := o.Check(a.baseURL(r) + "/api/auth/github/callback"); err != nil {
		return errf(400, "%v", err)
	}
	if err := a.setSettingJSON("github_login", in); err != nil {
		return err
	}
	a.audit(p, "", "", "server.github_login", in.ClientID, "turned on")
	writeJSON(w, 200, map[string]bool{"enabled": true})
	return nil
}

func (a *App) handleGitHubAppDelete(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if _, source := a.githubLogin(); source == "environment" {
		return errf(409, "GitHub sign-in is set up in the server's environment, change it there")
	}
	if _, err := a.db.Exec(`DELETE FROM settings WHERE key='github_login'`); err != nil {
		return err
	}
	a.audit(p, "", "", "server.github_login", "", "turned off")
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

// ---------- the guide after the first start ----------

type guideStep struct {
	ID       string `json:"id"`
	Done     bool   `json:"done"`
	Optional bool   `json:"optional,omitempty"`
	Org      string `json:"org,omitempty"` // where to go for it
}

// GET /api/admin/guide lists what is left to do, in the order that makes sense.
func (a *App) handleGuide(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var twofa, claude bool
	var org string
	var people, projects, backups int
	a.db.QueryRow(`SELECT totp_enabled=1 OR EXISTS(SELECT 1 FROM identities i WHERE i.user_id=u.id AND i.provider<>'github') FROM users u WHERE id=?`, p.User.ID).Scan(&twofa)
	a.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM app_grants)`).Scan(&claude)
	a.db.QueryRow(`SELECT o.slug FROM orgs o JOIN members m ON m.org_id=o.id AND m.user_id=? WHERE o.personal=0 AND m.role IN ('owner','admin') ORDER BY o.created_at LIMIT 1`, p.User.ID).Scan(&org)
	if err := a.db.QueryRow(`SELECT (SELECT COUNT(*) FROM users)-1+(SELECT COUNT(*) FROM invites WHERE expires_at>?),(SELECT COUNT(*) FROM projects WHERE deleted_at=0)`, now()).Scan(&people, &projects); err != nil {
		return err
	}
	if a.cfg.BackupDir != "" {
		backups = 1
	}
	var hidden bool
	if b, ok, _ := a.setting("guide"); ok && string(b) == "hidden" {
		hidden = true
	}
	steps := []guideStep{
		{ID: "https", Done: strings.HasPrefix(a.cfg.PublicURL, "https://")},
		{ID: "2fa", Done: twofa},
		{ID: "mail", Done: a.emailEnabled()},
		{ID: "signin", Done: a.githubEnabled() || a.ssoPublic() != nil, Optional: true},
		{ID: "org", Done: org != ""},
		{ID: "people", Done: people > 0, Org: org},
		{ID: "project", Done: projects > 0, Org: org},
		{ID: "backup", Done: backups > 0},
		{ID: "claude", Done: claude, Optional: true},
	}
	left := 0
	for _, s := range steps {
		if !s.Done && !s.Optional {
			left++
		}
	}
	writeJSON(w, 200, map[string]any{"steps": steps, "left": left, "hidden": hidden, "public_url": a.cfg.PublicURL})
	return nil
}

func (a *App) handleGuideHide(w http.ResponseWriter, r *http.Request, p *Principal) error {
	v := r.PathValue("verb")
	if v != "hide" && v != "show" {
		return errNotFound
	}
	if err := a.setSetting("guide", []byte(map[string]string{"hide": "hidden", "show": "shown"}[v])); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}
