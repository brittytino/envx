package server

import (
	"net/http"
	"strings"
	"sync"
	"time"
)

// extProfile is a person an identity provider vouched for. Every address in emails is verified by the provider.
type extProfile struct {
	provider, id, login, name string
	emails                    []string
	// trusted: the provider is the authority for these addresses (a company's own single sign-on), so an account
	// that already uses one of them may be connected without asking.
	trusted bool
	// open: people without an account may get one without an invite.
	open bool
}

func (x *extProfile) hasEmail(e string) bool {
	for _, v := range x.emails {
		if strings.EqualFold(v, e) {
			return true
		}
	}
	return false
}

// externalUser finds or creates the local account for somebody an identity provider vouched for.
func (a *App) externalUser(p *Principal, x extProfile, inviteToken string) (string, error) {
	var inv *invite
	first := a.userCount() == 0
	if inviteToken != "" && !first {
		i, err := a.findInvite(inviteToken)
		if err != nil {
			return "", err
		}
		inv = i
	}
	u := User{}
	// 1. already connected
	err := a.db.QueryRow(`SELECT u.id,u.email,u.name FROM identities i JOIN users u ON u.id=i.user_id WHERE i.provider=? AND i.provider_id=?`, x.provider, x.id).Scan(&u.ID, &u.Email, &u.Name)
	if err == nil {
		if inv != nil {
			if !x.hasEmail(inv.Email) && !strings.EqualFold(inv.Email, u.Email) {
				return "", errf(400, "this invite is for %s, but you signed in as %s", inv.Email, u.Email)
			}
			return u.ID, a.accept(p, inv, &u)
		}
		return u.ID, nil
	}
	if len(x.emails) == 0 {
		return "", errf(400, "your %s account has no verified email address", providerName(x.provider))
	}
	// 2. The address is already in use here. Whoever typed it at sign-up may not be its owner, and whoever controls
	// the mailbox today may not be the account's owner, so connecting the two takes the account's own password.
	for _, e := range x.emails {
		var verified, totp bool
		var pw string
		if a.db.QueryRow(`SELECT id,email,name,email_verified,totp_enabled,pw_hash FROM users WHERE email=?`, strings.ToLower(e)).Scan(&u.ID, &u.Email, &u.Name, &verified, &totp, &pw) != nil {
			continue
		}
		if !x.trusted && !(verified && !totp && pw == noPassword) {
			return "", errf(409, "an account for %s already exists. Sign in with your password, then connect %s under Account", u.Email, providerName(x.provider))
		}
		if err := a.linkIdentity(p, &u, x); err != nil {
			return "", err
		}
		if inv != nil && x.hasEmail(inv.Email) {
			return u.ID, a.accept(p, inv, &u)
		}
		return u.ID, nil
	}
	// 3. a new account, under the same rules as signing up with a password
	u = User{ID: newID(), Email: strings.ToLower(x.emails[0]), Name: clip(orDefault(x.name, x.login), 80)}
	switch {
	case first:
		if !a.setupCodeOK(inviteToken) {
			return "", errf(403, "enter the setup code for this server first")
		}
	case inv != nil:
		if !x.hasEmail(inv.Email) {
			return "", errf(400, "this invite was issued for %s, which isn't a verified email on your %s account", inv.Email, providerName(x.provider))
		}
		u.Email = strings.ToLower(inv.Email)
	case a.signupMode() != "open" && !x.open:
		return "", errf(403, "sign-up is invite-only; ask an admin for an invite link")
	}
	if u.Name == "" {
		u.Name, _, _ = strings.Cut(u.Email, "@")
	}
	tx, err := a.db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO users(id,email,name,pw_hash,created_at,server_admin,email_verified) VALUES(?,?,?,?,?,?,1)`, u.ID, u.Email, u.Name, noPassword, now(), first); err != nil {
		if isUnique(err) {
			return "", errf(409, "an account with this email already exists")
		}
		return "", err
	}
	if _, err := tx.Exec(`INSERT INTO identities(provider,provider_id,user_id,login,created_at) VALUES(?,?,?,?,?)`, x.provider, x.id, u.ID, x.login, now()); err != nil {
		return "", err
	}
	if _, err := createOrg(tx, u.ID, u.Name+"'s workspace", slugify(orDefault(x.login, u.Name)), true); err != nil {
		return "", err
	}
	joined := false
	if inv != nil {
		if joined, err = inv.join(tx, u.ID); err != nil {
			return "", err
		}
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	a.auditUser(p, &u, "user.signup", u.Email, x.provider)
	if joined {
		a.auditJoin(p, inv, &u)
	}
	return u.ID, nil
}

func providerName(p string) string {
	if p == "github" {
		return "GitHub"
	}
	return "single sign-on"
}

func (a *App) linkIdentity(p *Principal, u *User, x extProfile) error {
	var owner string
	if a.db.QueryRow(`SELECT user_id FROM identities WHERE provider=? AND provider_id=?`, x.provider, x.id).Scan(&owner) == nil {
		if owner == u.ID {
			return nil
		}
		return errf(409, "that %s account is already connected to somebody else here", providerName(x.provider))
	}
	if _, err := a.db.Exec(`INSERT INTO identities(provider,provider_id,user_id,login,created_at) VALUES(?,?,?,?,?)`, x.provider, x.id, u.ID, x.login, now()); err != nil {
		return err
	}
	if x.hasEmail(u.Email) {
		a.db.Exec(`UPDATE users SET email_verified=1 WHERE id=?`, u.ID)
	}
	a.auditUser(p, u, "user.identity.connect", u.Email, strings.TrimSpace(providerName(x.provider)+" "+x.login))
	return nil
}

// recentSignIn guards changes that would let somebody with a borrowed session keep the account for good. They need
// the web app (never a terminal token) and a sign-in from the last 15 minutes.
func recentSignIn(p *Principal) error {
	if p.User == nil || p.Tok == nil || p.Tok.Kind != "session" {
		return errf(403, "do this in the web app")
	}
	if p.Tok.CreatedAt < now()-900 {
		return &apiErr{code: 403, msg: "for your safety, sign out and in again before changing this", why: "session_old"}
	}
	return nil
}

func browserOnly(p *Principal) error {
	if p.User == nil || p.Tok == nil || p.Tok.Kind != "session" {
		return errf(403, "do this in the web app")
	}
	return nil
}

func (a *App) handleIdentities(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if p.User == nil {
		return errForbidden
	}
	rows, err := a.db.Query(`SELECT provider,login,created_at FROM identities WHERE user_id=? ORDER BY created_at`, p.User.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var pr, login string
		var at int64
		rows.Scan(&pr, &login, &at)
		out = append(out, map[string]any{"provider": pr, "name": providerName(pr), "login": login, "created_at": at})
	}
	var pw string
	a.db.QueryRow(`SELECT pw_hash FROM users WHERE id=?`, p.User.ID).Scan(&pw)
	writeJSON(w, 200, map[string]any{"identities": out, "has_password": pw != noPassword, "github": a.githubEnabled()})
	return nil
}

// linkStore remembers which signed-in person asked to connect an outside account. The session cookie is not sent
// when the browser comes back from another site, so the ticket carries that through the round trip.
type linkStore struct {
	mu sync.Mutex
	m  map[string]linkTicket
}

type linkTicket struct {
	uid     string
	expires time.Time
}

func (s *linkStore) add(uid string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]linkTicket{}
	}
	for k, t := range s.m {
		if time.Now().After(t.expires) {
			delete(s.m, k)
		}
	}
	id := randToken(24)
	s.m[id] = linkTicket{uid, time.Now().Add(10 * time.Minute)}
	return id
}

func (s *linkStore) take(id string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.m[id]
	delete(s.m, id)
	return t.uid, ok && time.Now().Before(t.expires)
}

// POST /api/me/identities/github starts connecting GitHub and returns where to send the browser.
func (a *App) handleIdentityLink(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if err := recentSignIn(p); err != nil {
		return err
	}
	if !a.githubEnabled() {
		return errf(404, "GitHub login is not enabled on this server")
	}
	writeJSON(w, 200, map[string]string{"url": "/api/auth/github/start?link=" + a.links.add(p.User.ID)})
	return nil
}

func (a *App) handleIdentityDelete(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if err := browserOnly(p); err != nil {
		return err
	}
	prov := r.PathValue("provider")
	var pw string
	var n int
	a.db.QueryRow(`SELECT pw_hash,(SELECT COUNT(*) FROM identities WHERE user_id=users.id AND provider<>?) FROM users WHERE id=?`, prov, p.User.ID).Scan(&pw, &n)
	if pw == noPassword && n == 0 {
		return errf(400, "set a password first, or you couldn't sign in any more")
	}
	res, err := a.db.Exec(`DELETE FROM identities WHERE user_id=? AND provider=?`, p.User.ID, prov)
	if err != nil {
		return err
	}
	if k, _ := res.RowsAffected(); k == 0 {
		return errNotFound
	}
	a.auditUser(p, p.User, "user.identity.disconnect", p.User.Email, providerName(prov))
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}
