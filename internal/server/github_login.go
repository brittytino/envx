package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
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

// GET /api/auth/github/start[?invite=TOKEN] — sends the browser to GitHub.
func (a *App) handleGitHubStart(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if !a.githubEnabled() {
		return errf(404, "GitHub login is not enabled on this server")
	}
	state := randToken(24)
	// SameSite=Lax (not Strict): GitHub redirects back cross-site and the cookie must survive that.
	http.SetCookie(w, &http.Cookie{
		Name: oauthCookie, Value: state + "|" + r.URL.Query().Get("invite"), Path: "/api/auth/github/",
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
	state, invite, _ := strings.Cut(c.Value, "|")
	if state == "" || subtle.ConstantTimeCompare([]byte(state), []byte(q.Get("state"))) != 1 || q.Get("code") == "" {
		redirectErr(w, r, "Sign-in could not be verified — please try again")
		return nil
	}
	if !a.rl.allow("gh:"+p.IP, 30, 10*time.Minute) {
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
	uid, err := a.githubUser(prof, invite)
	if err != nil {
		msg := err.Error()
		if ae, ok := err.(*apiErr); ok {
			msg = ae.msg
		}
		redirectErr(w, r, msg)
		return nil
	}
	if _, err := a.startSession(w, uid, "web", ""); err != nil {
		return err
	}
	a.audit(&Principal{User: &User{Email: prof.Login + "@github"}, IP: p.IP}, "", "", "user.login", prof.Login, "github")
	http.Redirect(w, r, "/#/", http.StatusFound)
	return nil
}

// githubUser finds, links or creates the local account for a GitHub profile.
func (a *App) githubUser(prof *github.Profile, inviteToken string) (string, error) {
	gid := strconv.FormatInt(prof.ID, 10)
	var uid string
	// 1. already linked
	if a.db.QueryRow(`SELECT user_id FROM identities WHERE provider='github' AND provider_id=?`, gid).Scan(&uid) == nil {
		return uid, nil
	}
	if len(prof.Emails) == 0 {
		return "", errf(400, "your GitHub account has no verified email address")
	}
	// 2. same VERIFIED email as an existing account → link (never link on unverified emails)
	for _, e := range prof.Emails {
		if a.db.QueryRow(`SELECT id FROM users WHERE email=?`, e).Scan(&uid) == nil {
			_, err := a.db.Exec(`INSERT INTO identities(provider,provider_id,user_id,login,created_at) VALUES('github',?,?,?,?)`, gid, uid, prof.Login, now())
			return uid, err
		}
	}
	// 3. new account — same rules as password sign-up
	var invID, invOrg, invRole string
	first := a.userCount() == 0
	email := prof.Emails[0]
	if first && !a.setupCodeOK(inviteToken) {
		return "", errf(403, "enter the setup code for this server first")
	}
	if !first {
		if inviteToken != "" {
			var invEmail string
			var exp int64
			err := a.db.QueryRow(`SELECT id,org_id,email,role,expires_at FROM invites WHERE token_hash=?`, hashToken(inviteToken)).
				Scan(&invID, &invOrg, &invEmail, &invRole, &exp)
			if err != nil || exp < now() {
				return "", errf(400, "this invite is invalid or has expired")
			}
			match := false
			for _, e := range prof.Emails {
				if strings.EqualFold(e, invEmail) {
					match, email = true, strings.ToLower(invEmail)
				}
			}
			if !match {
				return "", errf(400, "this invite was issued for %s, which isn't a verified email on your GitHub account", invEmail)
			}
		} else if a.cfg.Signup != "open" {
			return "", errf(403, "sign-up is invite-only; ask an admin for an invite link")
		}
	}
	name := prof.Name
	if name == "" {
		name = prof.Login
	}
	uid = newID()
	tx, err := a.db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO users(id,email,name,pw_hash,created_at) VALUES(?,?,?,?,?)`, uid, email, name, noPassword, now()); err != nil {
		if isUnique(err) {
			return "", errf(409, "an account with this email already exists")
		}
		return "", err
	}
	if _, err := tx.Exec(`INSERT INTO identities(provider,provider_id,user_id,login,created_at) VALUES('github',?,?,?,?)`, gid, uid, prof.Login, now()); err != nil {
		return "", err
	}
	if _, err := createOrg(tx, uid, name+"'s workspace", slugify(prof.Login), true); err != nil {
		return "", err
	}
	if invID != "" {
		if _, err := tx.Exec(`INSERT INTO members(org_id,user_id,role,created_at) VALUES(?,?,?,?)`, invOrg, uid, invRole, now()); err != nil {
			return "", err
		}
		tx.Exec(`DELETE FROM invites WHERE id=?`, invID)
	}
	return uid, tx.Commit()
}

// ---------- browser-approved CLI login ("envx login --web") ----------
//
// The CLI shows a short code, the user confirms the SAME code in the browser, and only then does the
// CLI receive a token. The code check stops someone from tricking you into approving their terminal.

type cliLogin struct {
	userCode string
	token    string
	approved bool
	expires  time.Time
	device   string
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
	if !a.rl.allow("cli-start:"+p.IP, 20, 10*time.Minute) {
		return errf(429, "too many attempts, try again later")
	}
	var in struct{ Device string }
	readJSON(r, &in)
	l := &cliLogin{userCode: newUserCode(), expires: time.Now().Add(10 * time.Minute), device: in.Device}
	secret := randToken(32)
	a.cliAuth.mu.Lock()
	a.cliAuth.gc()
	a.cliAuth.m[secret] = l
	a.cliAuth.mu.Unlock()
	writeJSON(w, 200, map[string]any{
		"code": secret, "user_code": l.userCode, "interval": 2, "expires_in": 600,
		"url": a.baseURL(r) + "/#/cli?code=" + url.QueryEscape(l.userCode),
	})
	return nil
}

func (a *App) handleCLIPoll(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct{ Code string }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	a.cliAuth.mu.Lock()
	defer a.cliAuth.mu.Unlock()
	l := a.cliAuth.m[in.Code]
	if l == nil || time.Now().After(l.expires) {
		delete(a.cliAuth.m, in.Code)
		return errf(410, "login request expired — run `envx login --web` again")
	}
	if !l.approved {
		writeJSON(w, 202, map[string]string{"status": "pending"})
		return nil
	}
	delete(a.cliAuth.m, in.Code) // one-time retrieval
	writeJSON(w, 200, map[string]string{"token": l.token})
	return nil
}

func (a *App) handleCLIApprove(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if p.User == nil {
		return errForbidden
	}
	var in struct {
		UserCode string `json:"user_code"`
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	code := strings.ToUpper(strings.TrimSpace(in.UserCode))
	a.cliAuth.mu.Lock()
	defer a.cliAuth.mu.Unlock()
	a.cliAuth.gc()
	for _, l := range a.cliAuth.m {
		if l.userCode == code && !l.approved {
			name := l.device
			if name == "" {
				name = "cli"
			}
			tok := newToken("envxc")
			if _, err := a.db.Exec(`INSERT INTO tokens(id,hash,kind,name,user_id,created_by,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?)`,
				newID(), hashToken(tok), "cli", name, p.User.ID, p.User.ID, now(), now()+180*24*3600); err != nil {
				return err
			}
			l.token, l.approved = tok, true
			a.audit(p, "", "", "cli.login", name, "browser approval")
			writeJSON(w, 200, map[string]bool{"ok": true})
			return nil
		}
	}
	return errf(404, "code not found or expired — check the code in your terminal")
}
