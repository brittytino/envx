package server

import (
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"github.com/brittytino/envx/internal/brand"
	"golang.org/x/crypto/argon2"
)

const minPassword = 10

// Hashing takes 19 MiB each time, so only a few run at once: a crowd of login attempts waits its turn instead of
// using up the server's memory.
var hashing = make(chan struct{}, 4)

func argon(pw string, salt []byte) []byte {
	hashing <- struct{}{}
	defer func() { <-hashing }()
	return argon2.IDKey([]byte(pw), salt, 2, 19*1024, 1, 32)
}

func hashPassword(pw string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	h := argon(pw, salt)
	e := base64.RawStdEncoding
	return "argon2id$" + e.EncodeToString(salt) + "$" + e.EncodeToString(h)
}

var dummyHash = hashPassword("envx-dummy-password")

func checkPassword(stored, pw string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 3 || parts[0] != "argon2id" {
		if stored != dummyHash {
			checkPassword(dummyHash, pw) // take as long as for anybody else
		}
		return false
	}
	e := base64.RawStdEncoding
	salt, err1 := e.DecodeString(parts[1])
	want, err2 := e.DecodeString(parts[2])
	if err1 != nil || err2 != nil {
		return false
	}
	got := argon(pw, salt)
	return subtle.ConstantTimeCompare(got, want) == 1
}

func (a *App) userCount() int {
	var n int
	a.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n)
	return n
}

func (a *App) handleConfig(w http.ResponseWriter, r *http.Request, p *Principal) error {
	writeJSON(w, 200, map[string]any{
		"name": brand.Name, "version": brand.Version,
		"first_run": a.userCount() == 0, "signup": a.signupMode(),
		"github": a.githubEnabled(), "sso": a.ssoPublic(), "email": a.emailEnabled(),
		"setup_code": a.userCount() == 0 && a.cfg.SetupCode != "",
	})
	return nil
}

type authReq struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Name     string `json:"name"`
	Invite   string `json:"invite"`
	Client   string `json:"client"` // "cli" returns a bearer token instead of a cookie
	Device   string `json:"device"`
	OTP      string `json:"otp"`     // 2FA or recovery code
	Connect  bool   `json:"connect"` // also connect the GitHub account that waits in this browser
}

// signIn describes how somebody proved who they are.
type signIn struct {
	method string // password | github | sso
	mfa    bool
}

const (
	webTTL = int64(30 * 24 * 3600)
	cliTTL = int64(180 * 24 * 3600)
)

func (a *App) startSession(w http.ResponseWriter, userID, client, device string, how signIn) (token string, err error) {
	kind, name, ttl := "session", "web", webTTL
	if client == "cli" {
		kind, name, ttl = "cli", orDefault(clip(device, 64), "cli"), cliTTL
	}
	token = newToken("envx" + kind[:1])
	_, err = a.db.Exec(`INSERT INTO tokens(id,hash,kind,name,user_id,created_by,created_at,expires_at,method,mfa) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		newID(), hashToken(token), kind, name, userID, userID, now(), now()+ttl, how.method, how.mfa)
	if err != nil {
		return "", err
	}
	if client != "cli" {
		http.SetCookie(w, &http.Cookie{
			Name: cookieName, Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode,
			Secure: strings.HasPrefix(a.cfg.PublicURL, "https://"), Expires: time.Now().Add(time.Duration(ttl) * time.Second),
		})
		return "", nil
	}
	return token, nil
}

func (a *App) handleSignup(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in authReq
	if err := readJSON(r, &in); err != nil {
		return err
	}
	if !a.rl.allow("signup:"+ipKey(p.IP), 10, time.Hour) {
		return errf(429, "too many attempts, try again later")
	}
	addr, err := mail.ParseAddress(strings.TrimSpace(in.Email))
	if err != nil {
		return errf(400, "enter a valid email address")
	}
	email := strings.ToLower(addr.Address)
	if len(in.Password) < minPassword {
		return errf(400, "password must be at least %d characters", minPassword)
	}

	// who may sign up?
	var inv *invite
	first := a.userCount() == 0
	switch {
	case first:
		if !a.setupCodeOK(in.Invite) {
			return errf(403, "enter the setup code for this server")
		}
	case in.Invite != "":
		if inv, err = a.findInvite(in.Invite); err != nil {
			return err
		}
		if !strings.EqualFold(inv.Email, email) {
			return errf(400, "this invite was issued for a different email address")
		}
	case a.signupMode() != "open":
		return errf(403, "sign-up is invite-only; ask an admin for an invite link")
	}

	name := clip(in.Name, 80)
	if name == "" {
		name = strings.Split(email, "@")[0]
	}
	uid, pw := newID(), hashPassword(in.Password) // before the transaction, which blocks other writers
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO users(id,email,name,pw_hash,created_at,server_admin) VALUES(?,?,?,?,?,?)`, uid, email, name, pw, now(), first); err != nil {
		if isUnique(err) {
			return errf(409, "an account with this email already exists")
		}
		return err
	}
	// every user gets a personal workspace (hobby projects)
	if _, err := createOrg(tx, uid, name+"'s workspace", slugify(strings.Split(email, "@")[0]), true); err != nil {
		return err
	}
	joined := false
	if inv != nil {
		if joined, err = inv.join(tx, uid); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	tok, err := a.startSession(w, uid, in.Client, in.Device, signIn{method: "password"})
	if err != nil {
		return err
	}
	u := &User{ID: uid, Email: email, Name: name}
	a.auditUser(p, u, "user.signup", email, "password")
	if joined {
		a.auditJoin(p, inv, u)
	}
	writeJSON(w, 201, map[string]any{"user": User2{uid, email, name}, "token": tok})
	return nil
}

type User2 struct {
	ID    string `json:"id"`
	Email string `json:"email"`
	Name  string `json:"name"`
}

// createOrg inserts an org with the user as owner. The slug is made unique.
func createOrg(tx *sql.Tx, userID, name, slug string, personal bool) (string, error) {
	if slug == "" {
		slug = "org"
	}
	base := slug
	for i := 0; i < 20; i++ {
		id := newID()
		_, err := tx.Exec(`INSERT INTO orgs(id,name,slug,personal,created_at) VALUES(?,?,?,?,?)`, id, name, slug, personal, now())
		if err == nil {
			_, err = tx.Exec(`INSERT INTO members(org_id,user_id,role,created_at,last_active) VALUES(?,?,?,?,?)`, id, userID, "owner", now(), now())
			return slug, err
		}
		if !isUnique(err) {
			return "", err
		}
		slug = fmt.Sprintf("%s-%s", base, newID()[:4])
	}
	return "", errf(409, "could not allocate a unique slug")
}

func (a *App) handleLogin(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in authReq
	if err := readJSON(r, &in); err != nil {
		return err
	}
	email := strings.ToLower(strings.TrimSpace(in.Email))
	// The tight limit counts one network and one account together, so a stranger can't lock somebody out.
	ip := ipKey(p.IP)
	if !a.rl.allow("login:"+ip, 60, 10*time.Minute) || !a.rl.allow("login:"+email+"|"+ip, 10, 10*time.Minute) || !a.rl.allow("login:"+email, 100, 10*time.Minute) {
		return errf(429, "too many login attempts, try again in a few minutes")
	}
	var u User2
	var hash string
	err := a.db.QueryRow(`SELECT id,email,name,pw_hash FROM users WHERE email=?`, email).Scan(&u.ID, &u.Email, &u.Name, &hash)
	if err != nil {
		checkPassword(dummyHash, in.Password) // equalize timing
		a.ops.metrics.loginsFailed.Add(1)     // the others are counted with their audit event
		return errf(401, "incorrect email or password")
	}
	who := &User{ID: u.ID, Email: u.Email, Name: u.Name}
	if !checkPassword(hash, in.Password) {
		a.auditUser(p, who, "user.login.failed", u.Email, "wrong password")
		return errf(401, "incorrect email or password")
	}
	if a.isDisabled(u.ID) {
		return errf(403, "this account is turned off; ask the server administrator")
	}
	need, ok := a.check2FA(u.ID, in.OTP)
	if need && !ok {
		msg := "enter the 6-digit code from your authenticator app"
		if in.OTP != "" {
			msg = "that code is not valid"
			a.auditUser(p, who, "user.login.failed", u.Email, "wrong two-factor code")
			if !a.rl.allow("2fa:"+u.ID, 20, time.Hour) {
				return errf(429, "too many wrong codes, try again in an hour")
			}
		}
		writeJSON(w, 401, map[string]any{"error": msg, "otp_required": true})
		return nil
	}
	tok, err := a.startSession(w, u.ID, in.Client, in.Device, signIn{"password", need})
	if err != nil {
		return err
	}
	a.auditUser(p, who, "user.login", u.Email, strings.TrimSpace("password "+in.Client))
	out := map[string]any{"user": u, "token": tok}
	if in.Connect && in.Client != "cli" {
		if login, err := a.connectWaiting(w, r, p, who); err != nil {
			out["connect_error"] = err.Error() // the password was right, so they are signed in either way
		} else {
			out["connected"] = login
		}
	}
	writeJSON(w, 200, out)
	return nil
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if p.Tok != nil && p.Tok.Kind != "service" {
		a.db.Exec(`DELETE FROM tokens WHERE id=?`, p.Tok.ID)
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

func (a *App) handleMe(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if p.User == nil {
		return errForbidden
	}
	rows, err := a.db.Query(`SELECT o.slug,o.name,o.personal,m.role FROM members m JOIN orgs o ON o.id=m.org_id WHERE m.user_id=? ORDER BY o.personal DESC, o.name`, p.User.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	orgs := []map[string]any{}
	for rows.Next() {
		var slug, name, role string
		var personal bool
		rows.Scan(&slug, &name, &personal, &role)
		orgs = append(orgs, map[string]any{"slug": slug, "name": name, "personal": personal, "role": role})
	}
	writeJSON(w, 200, map[string]any{"user": User2{p.User.ID, p.User.Email, p.User.Name}, "orgs": orgs, "two_factor": a.has2FA(p.User.ID),
		"server_admin": p.User.ServerAdmin, "session": map[string]any{"method": p.Tok.Method, "mfa": p.Tok.MFA}})
	return nil
}

func (a *App) handlePassword(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if p.User == nil {
		return errForbidden
	}
	var in struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	var hash string
	a.db.QueryRow(`SELECT pw_hash FROM users WHERE id=?`, p.User.ID).Scan(&hash)
	if !a.rl.allow("password:"+p.User.ID, 10, 10*time.Minute) {
		return errf(429, "too many attempts, try again in a few minutes")
	}
	if hash == noPassword { // nothing to check against, so ask for a fresh sign-in instead
		if err := recentSignIn(p); err != nil {
			return err
		}
	} else if !checkPassword(hash, in.Current) {
		return errf(400, "current password is incorrect")
	}
	if len(in.New) < minPassword {
		return errf(400, "password must be at least %d characters", minPassword)
	}
	a.db.Exec(`UPDATE users SET pw_hash=? WHERE id=?`, hashPassword(in.New), p.User.ID)
	// sign out everywhere else
	a.db.Exec(`DELETE FROM tokens WHERE user_id=? AND id<>?`, p.User.ID, p.Tok.ID)
	a.db.Exec(`DELETE FROM app_grants WHERE user_id=?`, p.User.ID)
	a.db.Exec(`DELETE FROM resets WHERE user_id=?`, p.User.ID)
	a.auditUser(p, p.User, "user.password.change", p.User.Email, "")
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}
