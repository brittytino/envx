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

func hashPassword(pw string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	h := argon2.IDKey([]byte(pw), salt, 2, 19*1024, 1, 32)
	e := base64.RawStdEncoding
	return "argon2id$" + e.EncodeToString(salt) + "$" + e.EncodeToString(h)
}

var dummyHash = hashPassword("envx-dummy-password")

func checkPassword(stored, pw string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 3 || parts[0] != "argon2id" {
		return false
	}
	e := base64.RawStdEncoding
	salt, err1 := e.DecodeString(parts[1])
	want, err2 := e.DecodeString(parts[2])
	if err1 != nil || err2 != nil {
		return false
	}
	got := argon2.IDKey([]byte(pw), salt, 2, 19*1024, 1, 32)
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
		"first_run": a.userCount() == 0, "signup": a.cfg.Signup,
		"github": a.githubEnabled(), "email": a.emailEnabled(),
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
	OTP      string `json:"otp"` // 2FA or recovery code
}

func (a *App) startSession(w http.ResponseWriter, userID, client, device string) (token string, err error) {
	kind, name, ttl := "session", "web", int64(30*24*3600)
	if client == "cli" {
		kind, name, ttl = "cli", device, int64(180*24*3600)
		if name == "" {
			name = "cli"
		}
	}
	token = newToken("envx" + kind[:1])
	_, err = a.db.Exec(`INSERT INTO tokens(id,hash,kind,name,user_id,created_by,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?)`,
		newID(), hashToken(token), kind, name, userID, userID, now(), now()+ttl)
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
	if !a.rl.allow("signup:"+p.IP, 10, time.Hour) {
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
	var inv struct{ id, orgID, role string }
	first := a.userCount() == 0
	if first && !a.setupCodeOK(in.Invite) {
		return errf(403, "enter the setup code for this server")
	}
	if !first {
		if in.Invite != "" {
			var invEmail string
			var exp int64
			err := a.db.QueryRow(`SELECT id,org_id,email,role,expires_at FROM invites WHERE token_hash=?`, hashToken(in.Invite)).
				Scan(&inv.id, &inv.orgID, &invEmail, &inv.role, &exp)
			if err != nil || exp < now() {
				return errf(400, "this invite is invalid or has expired")
			}
			if !strings.EqualFold(invEmail, email) {
				return errf(400, "this invite was issued for a different email address")
			}
		} else if a.cfg.Signup != "open" {
			return errf(403, "sign-up is invite-only; ask an admin for an invite link")
		}
	}

	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = strings.Split(email, "@")[0]
	}
	uid := newID()
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO users(id,email,name,pw_hash,created_at) VALUES(?,?,?,?,?)`, uid, email, name, hashPassword(in.Password), now()); err != nil {
		if isUnique(err) {
			return errf(409, "an account with this email already exists")
		}
		return err
	}
	// every user gets a personal workspace (hobby projects)
	if _, err := createOrg(tx, uid, name+"'s workspace", slugify(strings.Split(email, "@")[0]), true); err != nil {
		return err
	}
	if inv.id != "" {
		if _, err := tx.Exec(`INSERT INTO members(org_id,user_id,role,created_at) VALUES(?,?,?,?)`, inv.orgID, uid, inv.role, now()); err != nil {
			return err
		}
		tx.Exec(`DELETE FROM invites WHERE id=?`, inv.id)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	tok, err := a.startSession(w, uid, in.Client, in.Device)
	if err != nil {
		return err
	}
	a.audit(&Principal{User: &User{Email: email}, IP: p.IP}, "", "", "user.signup", email, "")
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
			_, err = tx.Exec(`INSERT INTO members(org_id,user_id,role,created_at) VALUES(?,?,?,?)`, id, userID, "owner", now())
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
	if !a.rl.allow("login:"+p.IP, 30, 10*time.Minute) || !a.rl.allow("login:"+email, 10, 10*time.Minute) {
		return errf(429, "too many login attempts, try again in a few minutes")
	}
	var u User2
	var hash string
	err := a.db.QueryRow(`SELECT id,email,name,pw_hash FROM users WHERE email=?`, email).Scan(&u.ID, &u.Email, &u.Name, &hash)
	if err != nil {
		checkPassword(dummyHash, in.Password) // equalize timing
		return errf(401, "incorrect email or password")
	}
	if !checkPassword(hash, in.Password) {
		return errf(401, "incorrect email or password")
	}
	if need, ok := a.check2FA(u.ID, in.OTP); need && !ok {
		msg := "enter the 6-digit code from your authenticator app"
		if in.OTP != "" {
			msg = "that code is not valid"
		}
		writeJSON(w, 401, map[string]any{"error": msg, "otp_required": true})
		return nil
	}
	tok, err := a.startSession(w, u.ID, in.Client, in.Device)
	if err != nil {
		return err
	}
	a.audit(&Principal{User: &User{Email: u.Email}, IP: p.IP}, "", "", "user.login", u.Email, in.Client)
	writeJSON(w, 200, map[string]any{"user": u, "token": tok})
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
	writeJSON(w, 200, map[string]any{"user": User2{p.User.ID, p.User.Email, p.User.Name}, "orgs": orgs, "two_factor": a.has2FA(p.User.ID)})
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
	if hash != noPassword && !checkPassword(hash, in.Current) {
		return errf(400, "current password is incorrect")
	}
	if len(in.New) < minPassword {
		return errf(400, "password must be at least %d characters", minPassword)
	}
	a.db.Exec(`UPDATE users SET pw_hash=? WHERE id=?`, hashPassword(in.New), p.User.ID)
	// sign out everywhere else
	a.db.Exec(`DELETE FROM tokens WHERE user_id=? AND id<>?`, p.User.ID, p.Tok.ID)
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

// ---------- invites ----------

func (a *App) handleInviteInfo(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var org, email, role string
	var exp int64
	err := a.db.QueryRow(`SELECT o.name,i.email,i.role,i.expires_at FROM invites i JOIN orgs o ON o.id=i.org_id WHERE i.token_hash=?`,
		hashToken(r.PathValue("token"))).Scan(&org, &email, &role, &exp)
	if err != nil || exp < now() {
		return errf(404, "this invite is invalid or has expired")
	}
	var exists int
	a.db.QueryRow(`SELECT COUNT(*) FROM users WHERE email=?`, email).Scan(&exists)
	writeJSON(w, 200, map[string]any{"org": org, "email": email, "role": role, "has_account": exists > 0})
	return nil
}

func (a *App) handleInviteAccept(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if p.User == nil {
		return errForbidden
	}
	var id, orgID, email, role, slug string
	var exp int64
	err := a.db.QueryRow(`SELECT i.id,i.org_id,i.email,i.role,i.expires_at,o.slug FROM invites i JOIN orgs o ON o.id=i.org_id WHERE i.token_hash=?`,
		hashToken(r.PathValue("token"))).Scan(&id, &orgID, &email, &role, &exp, &slug)
	if err != nil || exp < now() {
		return errf(404, "this invite is invalid or has expired")
	}
	if !strings.EqualFold(email, p.User.Email) {
		return errf(403, "this invite was issued for %s", email)
	}
	if _, err := a.db.Exec(`INSERT OR IGNORE INTO members(org_id,user_id,role,created_at) VALUES(?,?,?,?)`, orgID, p.User.ID, role, now()); err != nil {
		return err
	}
	a.db.Exec(`DELETE FROM invites WHERE id=?`, id)
	a.audit(p, orgID, "", "member.join", p.User.Email, role)
	writeJSON(w, 200, map[string]string{"org": slug})
	return nil
}
