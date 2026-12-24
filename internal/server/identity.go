package server

import (
	"database/sql"
	"fmt"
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
	// org is the organization (id) that single sign-on belongs to. New people it is open to join it with this role.
	org, role string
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
	// the mailbox today may not be the account's owner, so connecting the two takes the account's own password. The
	// one exception is a company's single sign-on whose administrator chose to trust it with existing accounts.
	for _, e := range x.emails {
		err := a.db.QueryRow(`SELECT id,email,name FROM users WHERE email=?`, strings.ToLower(e)).Scan(&u.ID, &u.Email, &u.Name)
		if err == sql.ErrNoRows {
			continue
		} else if err != nil {
			return "", unavailable(err)
		}
		if err := a.mayOpen(p, &u, x); err != nil {
			return "", err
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
		return "", &apiErr{code: 403, why: "not_connected", msg: "sign-up is invite-only; ask an admin for an invite link"}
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
	short, _, _ := strings.Cut(orDefault(x.login, u.Name), "@")
	if _, err := createOrg(tx, u.ID, u.Name+"'s workspace", slugify(short), true); err != nil {
		return "", err
	}
	joined := false
	if inv != nil {
		if joined, err = inv.join(tx, u.ID); err != nil {
			return "", err
		}
	}
	member := false
	if x.open && x.org != "" { // an invite to the same organization wins, because it is about this person
		if member, err = x.join(tx, &u); err != nil {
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
	if member {
		a.audit(&Principal{User: &u, IP: p.IP}, x.org, "", "member.join", u.Email, x.role+", through "+providerName(x.provider))
	}
	return u.ID, nil
}

// join adds a new person to the organization of their single sign-on, unless its own rules don't allow the address.
func (x *extProfile) join(tx *sql.Tx, u *User) (bool, error) {
	var personal bool
	var pol string
	if err := tx.QueryRow(`SELECT personal,policy FROM orgs WHERE id=?`, x.org).Scan(&personal, &pol); err == sql.ErrNoRows {
		return false, nil // deleted since
	} else if err != nil {
		return false, err
	}
	role := x.role
	if role != "guest" && role != "viewer" {
		role = "member" // never more, whatever the settings say
	}
	if rules := parsePolicy(pol); personal || !rules.emailAllowed(u.Email) {
		return false, nil
	}
	res, err := tx.Exec(`INSERT OR IGNORE INTO members(org_id,user_id,role,created_at,last_active) VALUES(?,?,?,?,?)`, x.org, u.ID, role, now(), now())
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// mayOpen decides whether an outside identity may be connected to an existing account just because the address is
// the same.
func (a *App) mayOpen(p *Principal, u *User, x extProfile) error {
	var verified, totp, disabled, server, member bool
	var pw string
	var others, same int
	prefix, _, _ := strings.Cut(x.id, "|")
	if err := a.db.QueryRow(`SELECT email_verified,totp_enabled,disabled,server_admin,pw_hash,
	    EXISTS(SELECT 1 FROM members m WHERE m.user_id=users.id AND m.org_id=?),
	    (SELECT COUNT(*) FROM identities i WHERE i.user_id=users.id),
	    (SELECT COUNT(*) FROM identities i WHERE i.user_id=users.id AND i.provider=? AND substr(i.provider_id,1,?)=?)
	  FROM users WHERE id=?`, x.org, x.provider, len(prefix)+1, prefix+"|", u.ID).Scan(&verified, &totp, &disabled, &server, &pw, &member, &others, &same); err != nil {
		return unavailable(err)
	}
	name := providerName(x.provider)
	switch {
	case disabled:
		return errf(403, "This account is turned off. Ask the server administrator.")
	case x.trusted && same > 0: // addresses are given to new colleagues; the id at the provider isn't
		return errf(409, "the account for %s belongs to somebody else at your %s. Ask the server administrator", u.Email, name)
	case x.trusted:
		if verified || member || server {
			break
		}
		// Nobody ever showed that this address is theirs, and the company's organization doesn't know the account.
		// Whoever made it must not keep a key to what its rightful owner does with it from now on.
		if err := a.disown(u.ID); err != nil {
			return err
		}
		a.auditUser(p, u, "user.signin.reset", u.Email, "the address had never been confirmed, so its password and other sign-ins were removed")
	case x.provider != "sso" && verified && !totp && pw == noPassword && others == 0: // no other way into it is left
	case pw == noPassword:
		return errf(409, "an account for %s already exists. Sign in the way you did before, then connect %s under Account", u.Email, name)
	default:
		return &apiErr{code: 409, why: "not_connected", msg: fmt.Sprintf("an account for %s already exists. Sign in with your password, then connect %s under Account", u.Email, name)}
	}
	if x.trusted {
		a.mailUsers([]string{u.ID}, "Your account can be opened with "+name, "The server administrator connected your account to your company's "+name+". If that surprises you, talk to them.\n")
	}
	return nil
}

// disown removes every way into an account.
func (a *App) disown(uid string) error {
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{
		`UPDATE users SET pw_hash='` + noPassword + `',totp_enabled=0,totp_secret=NULL,totp_last=0,recovery_codes='[]' WHERE id=?`,
		`DELETE FROM tokens WHERE user_id=?`, `DELETE FROM app_grants WHERE user_id=?`, `DELETE FROM resets WHERE user_id=?`, `DELETE FROM identities WHERE user_id=?`,
	} {
		if _, err := tx.Exec(q, uid); err != nil {
			return err
		}
	}
	return tx.Commit()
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
		return &apiErr{code: 403, msg: "for your safety, sign in again before doing this", why: "session_old"}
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
	rows, err := a.db.Query(`SELECT provider,login,created_at FROM identities WHERE user_id=? AND `+usable+` ORDER BY created_at`, append([]any{p.User.ID}, a.usableArgs()...)...)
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
	writeJSON(w, 200, map[string]any{"identities": out, "has_password": pw != noPassword, "github": a.githubEnabled(), "sso": a.ssoPublic()})
	return nil
}

// usable leaves out identities of a single sign-on provider that isn't the current one: nobody can sign in with them.
const usable = `(provider<>'sso' OR substr(provider_id,1,?)=?)`

func (a *App) usableArgs() []any {
	c, err := a.ssoReady()
	if err != nil {
		return []any{0, "-"}
	}
	pre := ssoPrefix(c.Issuer)
	return []any{len(pre), pre}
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

// belongs: a link that starts connecting an account only works for the person who asked for it. Otherwise somebody
// could send it to others and have their identity connected to an account of his own.
func (s *linkStore) belongs(id string, p *Principal) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.m[id]
	return ok && p.User != nil && t.uid == p.User.ID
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
	if err := a.db.QueryRow(`SELECT pw_hash,(SELECT COUNT(*) FROM identities WHERE user_id=users.id AND provider<>? AND `+usable+`) FROM users WHERE id=?`, append(append([]any{prov}, a.usableArgs()...), p.User.ID)...).Scan(&pw, &n); err != nil {
		return err
	}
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
