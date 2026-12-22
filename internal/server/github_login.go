package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/brittytino/envx/internal/github"
)

// noPassword marks accounts created through GitHub: no password can ever match it.
const noPassword = "!"

const oauthCookie = "envx_oauth"

func (a *App) githubEnabled() bool {
	return a.cfg.GitHubClientID != "" && a.cfg.GitHubClientSecret != ""
}

func (a *App) oauth() github.OAuth {
	return github.OAuth{URL: a.cfg.GitHubURL, API: a.cfg.GitHubAPI, ClientID: a.cfg.GitHubClientID, ClientSecret: a.cfg.GitHubClientSecret}
}

func (a *App) baseURL(r *http.Request) string {
	if a.cfg.PublicURL != "" {
		return a.cfg.PublicURL
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func randToken(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func redirectErr(w http.ResponseWriter, r *http.Request, msg string) {
	http.Redirect(w, r, "/#/login?error="+url.QueryEscape(msg), http.StatusFound)
}

// failSignIn sends somebody who comes back from an identity provider to the sign-in page, with the reason.
func failSignIn(w http.ResponseWriter, r *http.Request, err error) error {
	msg := "Something went wrong — please try again"
	if ae, ok := err.(*apiErr); ok {
		msg = ae.msg
	} else {
		log.Printf("sign-in: %v", err)
	}
	redirectErr(w, r, msg)
	return nil
}

// GET /api/auth/github/start[?invite=TOKEN] — sends the browser to GitHub.
func (a *App) handleGitHubStart(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if !a.githubEnabled() {
		return errf(404, "GitHub login is not enabled on this server")
	}
	state := randToken(24)
	// SameSite=Lax (not Strict): GitHub redirects back cross-site and the cookie must survive that.
	// The second part is an invite, or a ticket for connecting GitHub to an account that is already signed in.
	extra := r.URL.Query().Get("invite")
	if l := r.URL.Query().Get("link"); l != "" {
		if !a.links.belongs(l, p) {
			redirectErr(w, r, "Start again from your account page")
			return nil
		}
		extra = "link:" + l
	}
	http.SetCookie(w, &http.Cookie{
		Name: oauthCookie, Value: state + "|" + url.QueryEscape(clip(extra, 200)), Path: "/api/auth/github/",
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: strings.HasPrefix(a.baseURL(r), "https://"), MaxAge: 600,
	})
	http.Redirect(w, r, a.oauth().AuthorizeURL(state, a.baseURL(r)+"/api/auth/github/callback"), http.StatusFound)
	return nil
}

// GET /api/auth/github/callback — GitHub returns here with ?code&state.
func (a *App) handleGitHubCallback(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if !a.githubEnabled() {
		return errf(404, "GitHub login is not enabled on this server")
	}
	http.SetCookie(w, &http.Cookie{Name: oauthCookie, Value: "", Path: "/api/auth/github/", MaxAge: -1})
	c, err := r.Cookie(oauthCookie)
	q := r.URL.Query()
	if q.Get("error") != "" {
		redirectErr(w, r, "GitHub sign-in was cancelled")
		return nil
	}
	if err != nil {
		redirectErr(w, r, "Sign-in session expired — please try again")
		return nil
	}
	state, extra, _ := strings.Cut(c.Value, "|")
	extra, _ = url.QueryUnescape(extra)
	if state == "" || subtle.ConstantTimeCompare([]byte(state), []byte(q.Get("state"))) != 1 || q.Get("code") == "" {
		redirectErr(w, r, "Sign-in could not be verified — please try again")
		return nil
	}
	if !a.rl.allow("gh:"+ipKey(p.IP), 30, 10*time.Minute) {
		redirectErr(w, r, "Too many attempts, try again later")
		return nil
	}
	tok, err := a.oauth().Exchange(q.Get("code"), a.baseURL(r)+"/api/auth/github/callback")
	if err != nil {
		redirectErr(w, r, err.Error())
		return nil
	}
	prof, err := github.NewClient(a.cfg.GitHubAPI, tok).Profile()
	if err != nil {
		redirectErr(w, r, err.Error())
		return nil
	}
	fail := func(err error) error { return failSignIn(w, r, err) }
	x := extProfile{provider: "github", id: strconv.FormatInt(prof.ID, 10), login: prof.Login, name: prof.Name, emails: prof.Emails}
	if ticket, ok := strings.CutPrefix(extra, "link:"); ok {
		uid, ok := a.links.take(ticket)
		if !ok {
			return fail(errf(410, "That took too long — please try again"))
		}
		u := User{ID: uid}
		if err := a.db.QueryRow(`SELECT email,name FROM users WHERE id=? AND disabled=0`, uid).Scan(&u.Email, &u.Name); err != nil {
			return fail(err)
		}
		if err := a.linkIdentity(p, &u, x); err != nil {
			return fail(err)
		}
		http.Redirect(w, r, "/#/account", http.StatusFound)
		return nil
	}
	uid, err := a.externalUser(p, x, extra)
	if err != nil {
		return fail(err)
	}
	return a.finishExternal(w, r, p, uid, "github", prof.Login)
}

// finishExternal signs somebody in after GitHub or single sign-on vouched for them. After GitHub, an account with
// two-factor still owes its code; a company's single sign-on has its own second factor.
func (a *App) finishExternal(w http.ResponseWriter, r *http.Request, p *Principal, uid, method, login string) error {
	u := User{ID: uid}
	var disabled bool
	if err := a.db.QueryRow(`SELECT email,disabled FROM users WHERE id=?`, uid).Scan(&u.Email, &disabled); err != nil {
		return err
	}
	if disabled {
		redirectErr(w, r, "This account is turned off. Ask the server administrator.")
		return nil
	}
	if method != "sso" && a.has2FA(uid) {
		http.Redirect(w, r, "/#/login?otp="+a.otp.add(uid, method), http.StatusFound)
		return nil
	}
	if _, err := a.startSession(w, uid, "web", "", signIn{method: method}); err != nil {
		return err
	}
	a.auditUser(p, &u, "user.login", u.Email, strings.TrimSpace(method+" "+login))
	http.Redirect(w, r, "/#/", http.StatusFound)
	return nil
}

// otpStore remembers who passed the first step elsewhere. Tickets last five minutes and allow five tries.
type otpStore struct {
	mu sync.Mutex
	m  map[string]*otpTicket
}

type otpTicket struct {
	uid, method string
	tries       int
	expires     time.Time
}

func (s *otpStore) init() { s.m = map[string]*otpTicket{} }

func (s *otpStore) add(uid, method string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, t := range s.m {
		if time.Now().After(t.expires) {
			delete(s.m, k)
		}
	}
	id := randToken(24)
	s.m[id] = &otpTicket{uid: uid, method: method, expires: time.Now().Add(5 * time.Minute)}
	return id
}

func (s *otpStore) try(id string) (otpTicket, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.m[id]
	if t == nil || time.Now().After(t.expires) || t.tries >= 5 {
		delete(s.m, id)
		return otpTicket{}, false
	}
	t.tries++
	return *t, true
}

func (s *otpStore) done(id string) { s.mu.Lock(); delete(s.m, id); s.mu.Unlock() }

// POST /api/auth/otp {ticket, code} finishes a GitHub sign-in for an account with two-factor.
func (a *App) handleOTP(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct{ Ticket, Code string }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	if !a.rl.allow("otp:"+ipKey(p.IP), 30, 10*time.Minute) {
		return errf(429, "too many attempts, try again in a few minutes")
	}
	t, ok := a.otp.try(in.Ticket)
	if !ok {
		return errf(410, "this sign-in expired; start again")
	}
	if !a.rl.allow("2fa:"+t.uid, 10, 10*time.Minute) {
		return errf(429, "too many attempts, try again in a few minutes")
	}
	if _, ok := a.check2FA(t.uid, in.Code); !ok {
		return errf(401, "that code is not valid")
	}
	a.otp.done(in.Ticket)
	if _, err := a.startSession(w, t.uid, "web", "", signIn{t.method, true}); err != nil {
		return err
	}
	u := User{ID: t.uid}
	a.db.QueryRow(`SELECT email FROM users WHERE id=?`, t.uid).Scan(&u.Email)
	a.auditUser(p, &u, "user.login", u.Email, t.method+" + two-factor")
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

func (a *App) isDisabled(uid string) bool {
	var d bool
	a.db.QueryRow(`SELECT disabled FROM users WHERE id=?`, uid).Scan(&d)
	return d
}

// ---------- browser-approved CLI login ("envx login") ----------
//
// On somebody's own computer the terminal opens a link, and one click there is enough: the answer goes to 127.0.0.1, so
// a link that somebody else sent signs nobody in. Over SSH the terminal shows a short code to type in the browser.
// That code is never part of a link, because it opens the login wherever it was started.

type cliLogin struct {
	userCode string
	token    string
	approved bool
	expires  time.Time
	device   string
	ip       string
	started  int64
	// One click instead of a typed code: the terminal listens on its own computer, and only what the approving browser
	// brings there (the grant) opens the login. Whoever talks somebody else into clicking gets nothing.
	id    string
	port  int
	grant string
}

type cliAuthStore struct {
	mu sync.Mutex
	m  map[string]*cliLogin // secret code -> login
}

func (s *cliAuthStore) init() { s.m = map[string]*cliLogin{} }

func (s *cliAuthStore) gc() {
	for k, v := range s.m {
		if time.Now().After(v.expires) {
			delete(s.m, k)
		}
	}
}

func newUserCode() string {
	const al = "BCDFGHJKLMNPQRSTVWXZ23456789"
	b := make([]byte, 8)
	rand.Read(b)
	out := make([]byte, 9)
	for i := 0; i < 8; i++ {
		j := i
		if i >= 4 {
			j = i + 1
		}
		out[j] = al[int(b[i])%len(al)]
	}
	out[4] = '-'
	return string(out)
}

func (a *App) handleCLIStart(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if !a.rl.allow("cli-start:"+ipKey(p.IP), 20, 10*time.Minute) {
		return errf(429, "too many attempts, try again later")
	}
	var in struct {
		Device string
		Port   int // where the terminal listens on 127.0.0.1, 0 if it doesn't
	}
	readJSON(r, &in)
	l := &cliLogin{userCode: newUserCode(), expires: time.Now().Add(10 * time.Minute), device: clip(in.Device, 64), ip: p.IP, started: now()}
	secret := randToken(32)
	if in.Port >= 1024 && in.Port <= 65535 {
		l.id, l.port = randToken(16), in.Port
	}
	a.cliAuth.mu.Lock()
	a.cliAuth.gc()
	if len(a.cliAuth.m) >= 5000 {
		a.cliAuth.mu.Unlock()
		return errf(503, "too many terminals are signing in right now, try again in a few minutes")
	}
	a.cliAuth.m[secret] = l
	a.cliAuth.mu.Unlock()
	writeJSON(w, 200, map[string]any{
		"login": l.id, "code": secret, "user_code": l.userCode, "interval": 2, "expires_in": 600,
		"url": a.baseURL(r) + "/#/cli",
	})
	return nil
}

func (a *App) handleCLIPoll(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct{ Code, Grant string }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	a.cliAuth.mu.Lock()
	defer a.cliAuth.mu.Unlock()
	l := a.cliAuth.m[in.Code]
	if l == nil || time.Now().After(l.expires) {
		delete(a.cliAuth.m, in.Code)
		return errf(410, "login request expired — run `envx login` again")
	}
	if !l.approved || subtle.ConstantTimeCompare([]byte(l.grant), []byte(in.Grant)) != 1 {
		writeJSON(w, 202, map[string]string{"status": "pending"})
		return nil
	}
	delete(a.cliAuth.m, in.Code) // one-time retrieval
	writeJSON(w, 200, map[string]string{"token": l.token})
	return nil
}

// GET /api/auth/cli/info?code= or ?login= tells which terminal is asking, before anyone approves it.
func (a *App) handleCLIInfo(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if err := browserOnly(p); err != nil {
		return err
	}
	if !a.rl.allow("cli-code:"+p.User.ID, 20, 10*time.Minute) {
		return errf(429, "too many attempts, try again in a few minutes")
	}
	a.cliAuth.mu.Lock()
	defer a.cliAuth.mu.Unlock()
	l := a.cliAuth.find(r.URL.Query().Get("code"), r.URL.Query().Get("login"))
	if l == nil {
		return errf(404, "code not found or expired — check the code in your terminal")
	}
	writeJSON(w, 200, map[string]any{"device": orDefault(l.device, "cli"), "ip": l.ip, "your_ip": p.IP, "started": l.started})
	return nil
}

// find looks for a login by the code somebody typed, or by the id in the link that their own terminal opened.
func (s *cliAuthStore) find(code, id string) *cliLogin {
	s.gc()
	if id != "" {
		for _, l := range s.m {
			if !l.approved && l.id != "" && subtle.ConstantTimeCompare([]byte(l.id), []byte(id)) == 1 {
				return l
			}
		}
		return nil
	}
	code = strings.ToUpper(strings.TrimSpace(code))
	if len(code) == 8 { // typed without the dash
		code = code[:4] + "-" + code[4:]
	}
	for _, l := range s.m {
		if !l.approved && subtle.ConstantTimeCompare([]byte(l.userCode), []byte(code)) == 1 {
			return l
		}
	}
	return nil
}

func (a *App) handleCLIApprove(w http.ResponseWriter, r *http.Request, p *Principal) error {
	// A terminal stays signed in for months, so an old browser session must not be enough to start one: it would get
	// around every rule about signing in again.
	if err := recentSignIn(p); err != nil {
		return err
	}
	var in struct {
		UserCode string `json:"user_code"`
		Login    string
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	if !a.rl.allow("cli-code:"+p.User.ID, 20, 10*time.Minute) {
		return errf(429, "too many attempts, try again in a few minutes")
	}
	a.cliAuth.mu.Lock()
	defer a.cliAuth.mu.Unlock()
	l := a.cliAuth.find(in.UserCode, in.Login)
	if l == nil {
		return errf(404, "code not found or expired — check the code in your terminal")
	}
	name := orDefault(l.device, "cli")
	tok := newToken("envxc")
	if _, err := a.db.Exec(`INSERT INTO tokens(id,hash,kind,name,user_id,created_by,created_at,expires_at,method,mfa,last_ip) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		newID(), hashToken(tok), "cli", name, p.User.ID, p.User.ID, now(), now()+cliTTL, p.Tok.Method, p.Tok.MFA, l.ip); err != nil {
		return err
	}
	l.token, l.approved = tok, true
	out := map[string]any{"ok": true}
	if in.Login != "" {
		l.grant = randToken(32)
		out["next"] = fmt.Sprintf("http://127.0.0.1:%d/done?grant=%s", l.port, l.grant)
	}
	a.auditUser(p, p.User, "cli.login", name, "approved in the browser for "+l.ip)
	writeJSON(w, 200, out)
	return nil
}
