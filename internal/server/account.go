package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"crypto/tls"
	b32 "encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"mime"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func (a *App) setupCodeOK(code string) bool {
	return a.cfg.SetupCode == "" || subtle.ConstantTimeCompare([]byte(strings.TrimSpace(code)), []byte(a.cfg.SetupCode)) == 1
}

// janitor removes expired credentials.
func (a *App) janitor() {
	for {
		a.db.Exec(`DELETE FROM tokens WHERE expires_at<>0 AND expires_at<? AND (kind<>'service' OR expires_at<?)`, now(), now()-30*86400) // expired service tokens stay listed for a month
		a.sweepCI()
		a.db.Exec(`DELETE FROM invites WHERE expires_at<?`, now())
		a.db.Exec(`DELETE FROM resets WHERE expires_at<?`, now())
		a.sweepApps()
		a.emptyTrash()
		a.remind()
		select {
		case <-a.ctx.Done():
			return
		case <-time.After(time.Hour):
		}
	}
}

// ---------- two-factor authentication (TOTP, RFC 6238) ----------

func totpAt(secret []byte, step int64) string {
	var c [8]byte
	binary.BigEndian.PutUint64(c[:], uint64(step))
	m := hmac.New(sha1.New, secret)
	m.Write(c[:])
	s := m.Sum(nil)
	o := s[len(s)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(s[o:o+4])&0x7fffffff)%1000000)
}

func matchTOTP(secret []byte, code string, last int64) (step int64, ok bool) {
	cur := now() / 30
	for _, s := range []int64{cur, cur - 1, cur + 1} {
		if s > last && subtle.ConstantTimeCompare([]byte(totpAt(secret, s)), []byte(code)) == 1 {
			return s, true
		}
	}
	return 0, false
}

func (a *App) has2FA(uid string) bool {
	var on bool
	a.db.QueryRow(`SELECT totp_enabled FROM users WHERE id=?`, uid).Scan(&on)
	return on
}

// check2FA reports whether a second factor is needed and whether the given code satisfies it.
// Codes are single-use: both TOTP steps and recovery codes are consumed atomically.
func (a *App) check2FA(uid, code string) (need, ok bool) {
	var on bool
	var enc []byte
	var last int64
	var rec string
	if err := a.db.QueryRow(`SELECT totp_enabled,totp_secret,totp_last,recovery_codes FROM users WHERE id=?`, uid).Scan(&on, &enc, &last, &rec); err != nil {
		return true, false
	}
	if !on {
		return false, true
	}
	code = strings.ToLower(strings.NewReplacer(" ", "", "-", "").Replace(code))
	if code == "" {
		return true, false
	}
	secret, err := a.v.OpenMaster(enc, "totp|"+uid)
	if err != nil {
		return true, false
	}
	used := func(q string, args ...any) bool {
		r, err := a.db.Exec(q, args...)
		if err != nil {
			return false
		}
		n, _ := r.RowsAffected()
		return n == 1
	}
	if step, hit := matchTOTP(secret, code, last); hit {
		return true, used(`UPDATE users SET totp_last=? WHERE id=? AND totp_last<?`, step, uid, step)
	}
	var codes []string
	json.Unmarshal([]byte(rec), &codes)
	for i, h := range codes {
		if h == hashToken(code) {
			b, _ := json.Marshal(append(append([]string{}, codes[:i]...), codes[i+1:]...))
			return true, used(`UPDATE users SET recovery_codes=? WHERE id=? AND recovery_codes=?`, string(b), uid, rec)
		}
	}
	return true, false
}

func (a *App) handle2FASetup(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if err := browserOnly(p); err != nil {
		return err
	}
	if a.has2FA(p.User.ID) {
		return errf(400, "two-factor authentication is already on")
	}
	secret := make([]byte, 20)
	rand.Read(secret)
	enc, err := a.v.SealMaster(secret, "totp|"+p.User.ID)
	if err != nil {
		return err
	}
	if _, err := a.db.Exec(`UPDATE users SET totp_secret=?,totp_last=0 WHERE id=? AND totp_enabled=0`, enc, p.User.ID); err != nil {
		return err
	}
	s := b32.StdEncoding.WithPadding(b32.NoPadding).EncodeToString(secret)
	writeJSON(w, 200, map[string]string{"secret": s,
		"uri": "otpauth://totp/envx:" + url.PathEscape(p.User.Email) + "?secret=" + s + "&issuer=envx"})
	return nil
}

func (a *App) handle2FAEnable(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if p.User == nil {
		return errForbidden
	}
	var in struct{ Code string }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	var enc []byte
	var on bool
	a.db.QueryRow(`SELECT totp_secret,totp_enabled FROM users WHERE id=?`, p.User.ID).Scan(&enc, &on)
	if on || enc == nil {
		return errf(400, "start two-factor setup first")
	}
	if !a.rl.allow("2fa:"+p.User.ID, 10, 10*time.Minute) {
		return errf(429, "too many attempts, try again in a few minutes")
	}
	secret, err := a.v.OpenMaster(enc, "totp|"+p.User.ID)
	if err != nil {
		return err
	}
	step, ok := matchTOTP(secret, strings.ReplaceAll(in.Code, " ", ""), 0)
	if !ok {
		return errf(400, "that code is not valid — check your phone's clock")
	}
	plain, stored := newRecoveryCodes()
	if _, err := a.db.Exec(`UPDATE users SET totp_enabled=1,totp_last=?,recovery_codes=? WHERE id=?`, step, stored, p.User.ID); err != nil {
		return err
	}
	a.db.Exec(`UPDATE tokens SET mfa=1 WHERE id=?`, p.Tok.ID) // this session just proved it has the second factor
	a.auditUser(p, p.User, "user.2fa.enable", p.User.Email, "")
	writeJSON(w, 200, map[string]any{"recovery_codes": plain})
	return nil
}

// newRecoveryCodes returns eight codes to show once, and their hashes to store.
func newRecoveryCodes() (plain []string, stored string) {
	hashed := []string{}
	for i := 0; i < 8; i++ {
		c := newID()[:10]
		plain = append(plain, c[:5]+"-"+c[5:])
		hashed = append(hashed, hashToken(c))
	}
	b, _ := json.Marshal(hashed)
	return plain, string(b)
}

// POST /api/me/2fa/codes {code} replaces the recovery codes, for somebody who lost or used up theirs.
func (a *App) handle2FACodes(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if err := browserOnly(p); err != nil {
		return err
	}
	var in struct{ Code string }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	if !a.rl.allow("2fa:"+p.User.ID, 10, 10*time.Minute) {
		return errf(429, "too many attempts, try again in a few minutes")
	}
	need, ok := a.check2FA(p.User.ID, in.Code)
	if !need {
		return errf(400, "turn on two-factor first")
	}
	if !ok {
		return errf(400, "that code is not valid")
	}
	plain, stored := newRecoveryCodes()
	if _, err := a.db.Exec(`UPDATE users SET recovery_codes=? WHERE id=? AND totp_enabled=1`, stored, p.User.ID); err != nil {
		return err
	}
	a.auditUser(p, p.User, "user.2fa.codes", p.User.Email, "")
	writeJSON(w, 200, map[string]any{"recovery_codes": plain})
	return nil
}

func (a *App) handle2FADisable(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if p.User == nil {
		return errForbidden
	}
	var in struct{ Code string }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	if !a.rl.allow("2fa:"+p.User.ID, 10, 10*time.Minute) {
		return errf(429, "too many attempts, try again in a few minutes")
	}
	if need, ok := a.check2FA(p.User.ID, in.Code); need && !ok {
		return errf(400, "that code is not valid")
	}
	a.clear2FA(p.User.ID)
	a.db.Exec(`UPDATE tokens SET mfa=0 WHERE user_id=?`, p.User.ID)
	a.auditUser(p, p.User, "user.2fa.disable", p.User.Email, "")
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

func (a *App) clear2FA(uid string) error {
	_, err := a.db.Exec(`UPDATE users SET totp_enabled=0,totp_secret=NULL,totp_last=0,recovery_codes='[]' WHERE id=?`, uid)
	return err
}

// ---------- sessions ----------

func (a *App) handleSessions(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if p.User == nil {
		return errForbidden
	}
	rows, err := a.db.Query(`SELECT id,kind,name,method,last_ip,created_at,last_used FROM tokens WHERE user_id=? AND expires_at>? ORDER BY last_used DESC, created_at DESC`, p.User.ID, now())
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, kind, name, method, ip string
		var c, l int64
		rows.Scan(&id, &kind, &name, &method, &ip, &c, &l)
		out = append(out, map[string]any{"id": id, "kind": kind, "name": name, "method": method, "ip": ip, "created_at": c, "last_used": l, "current": id == p.Tok.ID})
	}
	writeJSON(w, 200, map[string]any{"sessions": out})
	return nil
}

func (a *App) handleSessionDelete(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if p.User == nil {
		return errForbidden
	}
	var name string
	if a.db.QueryRow(`DELETE FROM tokens WHERE id=? AND user_id=? RETURNING name`, r.PathValue("id"), p.User.ID).Scan(&name) != nil {
		return errNotFound
	}
	a.auditUser(p, p.User, "user.session.end", p.User.Email, name)
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

// ---------- password reset ----------

func (a *App) handleForgot(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if !a.emailEnabled() {
		return errf(404, "this server can't send e-mail; ask its operator to reset your password")
	}
	var in struct{ Email string }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	email := strings.ToLower(strings.TrimSpace(in.Email))
	if !a.rl.allow("forgot:"+ipKey(p.IP), 10, time.Hour) || !a.rl.allow("forgot:"+email, 3, time.Hour) {
		return errf(429, "too many requests, try again later")
	}
	go func() { // in the background so timing doesn't reveal whether the account exists
		var uid string
		if a.db.QueryRow(`SELECT id FROM users WHERE email=?`, email).Scan(&uid) != nil {
			return
		}
		tok := newToken("envxr")
		if _, err := a.db.Exec(`INSERT INTO resets(token_hash,user_id,expires_at) VALUES(?,?,?)`, hashToken(tok), uid, now()+3600); err != nil {
			return
		}
		if err := a.sendMail(email, "Reset your envx password", "Someone asked to reset the password for this account.\n\nOpen this link within one hour to choose a new one:\n"+
			a.cfg.PublicURL+"/#/reset/"+tok+"\n\nIf it wasn't you, ignore this message.\n"); err != nil {
			log.Printf("mail: %v", err)
		}
	}()
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

func (a *App) handleReset(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct{ Token, Password string }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	if len(in.Password) < minPassword {
		return errf(400, "password must be at least %d characters", minPassword)
	}
	var uid, email string
	if a.db.QueryRow(`DELETE FROM resets WHERE token_hash=? AND expires_at>? RETURNING user_id`, hashToken(in.Token), now()).Scan(&uid) != nil {
		return errf(400, "this reset link is invalid or has expired")
	}
	if err := a.setPassword(uid, in.Password); err != nil {
		return err
	}
	if !strings.HasPrefix(in.Token, shownReset+"_") {
		a.db.Exec(`UPDATE users SET email_verified=1 WHERE id=?`, uid) // the link only went to their mailbox
	}
	a.db.QueryRow(`SELECT email FROM users WHERE id=?`, uid).Scan(&email)
	a.auditUser(p, &User{ID: uid, Email: email}, "user.password.reset", email, "")
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

// shownReset starts the reset links that an administrator sees and passes on. Using one proves nothing about the
// person's mailbox.
const shownReset = "envxa"

// setPassword changes the password and signs the user out everywhere.
func (a *App) setPassword(uid, pw string) error {
	if _, err := a.db.Exec(`UPDATE users SET pw_hash=? WHERE id=?`, hashPassword(pw), uid); err != nil {
		return err
	}
	a.db.Exec(`DELETE FROM resets WHERE user_id=?`, uid)
	a.db.Exec(`DELETE FROM app_grants WHERE user_id=?`, uid)
	_, err := a.db.Exec(`DELETE FROM tokens WHERE user_id=?`, uid)
	return err
}

// ---------- e-mail ----------

func (a *App) mailInvite(to, org, from, role, tok string) bool {
	if !a.emailEnabled() {
		return false
	}
	go func() {
		if err := a.sendMail(to, "Join "+org+" on envx", fmt.Sprintf("%s invited you to %s on envx, as %s. envx keeps the team's environment variables in one place, so nobody has to send .env files around.\n\nAccept the invitation (valid for 7 days):\n%s/#/join/%s\n\nThe link is only for %s. If you didn't expect it, ignore this mail.\n",
			from, org, map[string]string{"guest": "a guest", "viewer": "a viewer", "member": "a member", "admin": "an admin", "owner": "an owner"}[role], a.cfg.PublicURL, tok, to)); err != nil {
			log.Printf("mail: %v", err)
		}
	}()
	return true
}

func (a *App) mailFailed(err error) { log.Printf("mail: %v", err) }

func (a *App) sendMail(to, subject, body string) error {
	c, _, err := a.mailSettings()
	if err != nil {
		return err
	}
	if c == nil || c.From == "" {
		return errors.New("no mail server is set up")
	}
	return c.send(to, subject, body)
}

// loginAuth is what Microsoft's mail servers want instead of PLAIN.
type loginAuth struct{ user, pw, host string }

func (l *loginAuth) Start(s *smtp.ServerInfo) (string, []byte, error) {
	if !s.TLS || s.Name != l.host {
		return "", nil, errors.New("the mail server doesn't offer encryption, so envx won't send it the password")
	}
	return "LOGIN", nil, nil
}

func (l *loginAuth) Next(q []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	if strings.HasPrefix(strings.ToLower(string(q)), "pass") {
		return []byte(l.pw), nil
	}
	return []byte(l.user), nil
}

func (m *mailConf) send(to, subject, body string) error {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(m.Host, strconv.Itoa(m.Port)), 10*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	if m.Implicit {
		conn = tls.Client(conn, &tls.Config{ServerName: m.Host})
	}
	c, err := smtp.NewClient(conn, m.Host)
	if err != nil {
		return err
	}
	if ok, _ := c.Extension("STARTTLS"); ok && !m.Implicit {
		if err := c.StartTLS(&tls.Config{ServerName: m.Host}); err != nil {
			return err
		}
	}
	if m.User != "" {
		_, offers := c.Extension("AUTH")
		var auth smtp.Auth = smtp.PlainAuth("", m.User, m.Password, m.Host) // refuses to run without TLS
		if strings.Contains(offers, "LOGIN") && !strings.Contains(offers, "PLAIN") {
			auth = &loginAuth{m.User, m.Password, m.Host}
		}
		if err := c.Auth(auth); err != nil {
			return err
		}
	}
	if err := c.Mail(m.From); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	wc, err := c.Data()
	if err != nil {
		return err
	}
	_, domain, _ := strings.Cut(m.From, "@")
	subject = strings.NewReplacer("\r", " ", "\n", " ").Replace(subject)
	fmt.Fprintf(wc, "From: envx <%s>\r\nTo: <%s>\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s",
		m.From, to, mime.QEncoding.Encode("utf-8", subject), time.Now().Format(time.RFC1123Z), newID(), domain, strings.ReplaceAll(body, "\n", "\r\n"))
	if err := wc.Close(); err != nil {
		return err
	}
	c.Quit() // the message is accepted: what comes after can't change that
	return nil
}
