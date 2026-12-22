package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"net/mail"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/brittytino/envx/internal/oidc"
)

// Single sign-on (OpenID Connect): the company's own identity provider says who somebody is.
//
// Who is trusted with what: the provider decides who a person is (issuer and subject, never the e-mail address
// alone). An address only counts if the provider confirmed it, or if it is on a domain the administrator listed.
// Everything beyond signing in (new accounts, joining the organization, opening an existing account) needs a listed
// domain.

func (a *App) routesSSO(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/auth/sso/start", a.api(false, a.handleSSOStart))
	mux.HandleFunc("GET /api/auth/sso/callback", a.api(false, a.handleSSOCallback))
	mux.HandleFunc("POST /api/me/identities/sso", a.api(true, a.handleSSOLink))
	mux.HandleFunc("GET /api/admin/sso", a.api(true, a.handleSSOGet))
	mux.HandleFunc("PUT /api/admin/sso", a.api(true, a.handleSSOPut))
	mux.HandleFunc("DELETE /api/admin/sso", a.api(true, a.handleSSODelete))
	mux.HandleFunc("POST /api/admin/sso/test", a.api(true, a.handleSSOTest))
}

const (
	ssoCookie    = "envx_sso"
	googleIssuer = "https://accounts.google.com"
)

// federation is what envx keeps in memory about identity providers.
type federation struct {
	once   sync.Once
	client *oidc.Client

	mu   sync.Mutex
	used map[string]int64 // identity tokens that were exchanged -> when they stop being valid
}

func (a *App) idp() *oidc.Client {
	a.fed.once.Do(func() { a.fed.client = oidc.New(a.hookClient()) }) // the client that refuses private addresses
	return a.fed.client
}

// providerProblem turns an error of the oidc package into something for the person setting it up. It leaves out
// what a private name resolves to.
func providerProblem(issuer string, err error) string {
	if strings.Contains(err.Error(), "address is not public") {
		return clip(issuer, 200) + " is not a public address. If it runs inside your own network, set ENVX_ALLOW_PRIVATE_WEBHOOKS=1 on the server"
	}
	return clip(err.Error(), 400)
}

// ---------- settings ----------

type ssoConfig struct {
	Enabled      bool     `json:"enabled"`
	Issuer       string   `json:"issuer"` // exactly as the provider writes it
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret"`
	Name         string   `json:"name"`
	Domains      []string `json:"domains"`
	LinkExisting bool     `json:"link_existing"`
	OrgID        string   `json:"org_id"` // an id, so nobody can catch new people with an organization of the same name
	Role         string   `json:"role"`
	GroupsClaim  string   `json:"groups_claim"`
}

func (c *ssoConfig) ready() bool {
	return c.Enabled && c.Issuer != "" && c.ClientID != "" && c.ClientSecret != ""
}

// ssoSettings returns the settings and where they come from: settings, environment or "" for none.
func (a *App) ssoSettings() (*ssoConfig, string, error) {
	c := &ssoConfig{}
	ok, err := a.settingJSON("sso", c)
	switch {
	case err != nil:
		return nil, "", unavailable(err)
	case ok:
		return c, "settings", nil
	case a.cfg.OIDCIssuer != "" && a.cfg.OIDCClientID != "":
		return &ssoConfig{Enabled: true, Issuer: a.cfg.OIDCIssuer, ClientID: a.cfg.OIDCClientID, ClientSecret: a.cfg.OIDCClientSecret, Name: ssoName(a.cfg.OIDCIssuer)}, "environment", nil
	}
	return c, "", nil
}

func ssoName(issuer string) string {
	u, err := url.Parse(issuer)
	if err != nil {
		return "SSO"
	}
	for part, name := range map[string]string{"accounts.google.com": "Google", "login.microsoftonline.com": "Microsoft", ".okta.com": "Okta", ".auth0.com": "Auth0"} {
		if strings.HasSuffix(u.Hostname(), part) {
			return name
		}
	}
	return "SSO"
}

// ssoReady returns the settings if people can sign in with them.
func (a *App) ssoReady() (*ssoConfig, error) {
	c, _, err := a.ssoSettings()
	if err != nil {
		return nil, err
	}
	if !c.ready() {
		return nil, errf(404, "single sign-on is not set up on this server")
	}
	return c, nil
}

// ssoPublic is what the sign-in page needs to know, or nil.
func (a *App) ssoPublic() map[string]string {
	c, err := a.ssoReady()
	if err != nil {
		return nil
	}
	return map[string]string{"name": c.Name}
}

// ssoSubject names a person at a provider. It starts with the issuer, so after a change of provider nobody inherits
// the account of somebody who had the same id at the old one.
func ssoSubject(issuer, sub string) string { return ssoPrefix(issuer) + sub }
func ssoPrefix(issuer string) string       { return strings.TrimSuffix(issuer, "/") + "|" }

func emailDomain(e string) string { return e[strings.LastIndexByte(e, '@')+1:] }

func (c *ssoConfig) hasDomain(email string) bool {
	return slices.Contains(c.Domains, emailDomain(email))
}

// ---------- signing in ----------

// GET /api/auth/sso/start[?invite=TOKEN]
func (a *App) handleSSOStart(w http.ResponseWriter, r *http.Request, p *Principal) error {
	cfg, err := a.ssoReady()
	if err != nil {
		return err
	}
	q := r.URL.Query()
	extra := q.Get("invite")
	if l := q.Get("link"); l != "" {
		if !a.links.belongs(l, p) {
			redirectErr(w, r, "Start again from your account page")
			return nil
		}
		extra = "link:" + l
	}
	prov, err := a.idp().Provider(r.Context(), cfg.Issuer)
	if err == nil && prov.AuthURL == "" {
		err = errors.New("the provider has no authorization_endpoint")
	}
	if err != nil {
		log.Printf("single sign-on: %v", err)
		redirectErr(w, r, cfg.Name+" can't be reached right now. Try again in a minute")
		return nil
	}
	state, nonce, verifier := randToken(24), randToken(24), randToken(32)
	// SameSite=Lax (not Strict): the provider sends the browser back cross-site and the cookie must survive that.
	http.SetCookie(w, &http.Cookie{
		Name: ssoCookie, Value: strings.Join([]string{state, nonce, verifier, url.QueryEscape(clip(extra, 200))}, "|"), Path: "/api/auth/sso/",
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: strings.HasPrefix(a.baseURL(r), "https://"), MaxAge: 600,
	})
	h := sha256.Sum256([]byte(verifier))
	scopes := []string{"openid", "email", "profile"}
	if cfg.GroupsClaim != "" && slices.Contains(prov.Scopes, "groups") { // others refuse a scope they don't know
		scopes = append(scopes, "groups")
	}
	http.Redirect(w, r, prov.AuthCodeURL(cfg.ClientID, a.ssoCallback(r), state, nonce, base64.RawURLEncoding.EncodeToString(h[:]), scopes...), http.StatusFound)
	return nil
}

func (a *App) ssoCallback(r *http.Request) string { return a.baseURL(r) + "/api/auth/sso/callback" }

// GET /api/auth/sso/callback?code&state
func (a *App) handleSSOCallback(w http.ResponseWriter, r *http.Request, p *Principal) error {
	cfg, err := a.ssoReady()
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: ssoCookie, Value: "", Path: "/api/auth/sso/", MaxAge: -1})
	q := r.URL.Query()
	if q.Get("error") != "" { // its text could be anybody's, so it isn't shown
		log.Printf("single sign-on: the provider answered %q %q", clip(q.Get("error"), 60), clip(q.Get("error_description"), 300))
		redirectErr(w, r, cfg.Name+" didn't let you in. Ask your administrator whether you may use envx")
		return nil
	}
	c, err := r.Cookie(ssoCookie)
	if err != nil {
		redirectErr(w, r, "That took too long or cookies are blocked. Please sign in again")
		return nil
	}
	part := strings.SplitN(c.Value, "|", 4)
	if len(part) != 4 || part[0] == "" || part[1] == "" || subtle.ConstantTimeCompare([]byte(part[0]), []byte(q.Get("state"))) != 1 || q.Get("code") == "" {
		redirectErr(w, r, "This sign-in could not be verified. Please try again")
		return nil
	}
	// generous, because a whole office can share one address
	if !a.rl.allow("sso:"+ipKey(p.IP), 300, 10*time.Minute) {
		redirectErr(w, r, "Too many attempts, try again later")
		return nil
	}
	extra, _ := url.QueryUnescape(part[3])
	ctx, done := context.WithTimeout(r.Context(), 20*time.Second)
	defer done()
	claims, err := a.ssoClaims(ctx, cfg, q.Get("code"), a.ssoCallback(r), part[1], part[2], q.Get("iss"))
	if err != nil {
		log.Printf("single sign-on: %v", err)
		var bad oidc.Refusal
		if errors.As(err, &bad) {
			redirectErr(w, r, cfg.Name+" sent an answer that envx can't accept: "+clip(string(bad), 250))
		} else {
			redirectErr(w, r, cfg.Name+" can't be reached right now. Try again in a minute")
		}
		return nil
	}
	if err := a.ssoFinish(w, r, p, cfg, claims, extra); err != nil {
		return failSignIn(w, r, err)
	}
	return nil
}

// ssoClaims trades the code for a checked identity token and returns what it says.
func (a *App) ssoClaims(ctx context.Context, cfg *ssoConfig, code, redirect, nonce, verifier, iss string) (oidc.Claims, error) {
	prov, err := a.idp().Provider(ctx, cfg.Issuer)
	if err != nil {
		return nil, err
	}
	if iss != "" && iss != prov.Issuer {
		return nil, oidc.Refusal("it comes from another provider")
	}
	raw, access, err := a.idp().Exchange(ctx, prov, cfg.ClientID, cfg.ClientSecret, code, redirect, verifier)
	if err != nil {
		return nil, err
	}
	cl, err := a.idp().Verify(ctx, cfg.Issuer, raw, cfg.ClientID)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(cl.String("nonce")), []byte(nonce)) != 1 {
		return nil, oidc.Refusal("it belongs to a different sign-in")
	}
	sub := cl.String("sub")
	if sub == "" || len(sub) > 255 {
		return nil, oidc.Refusal("it doesn't say who you are")
	}
	// Okta and others leave the address and the groups out of the token and expect us to ask for them.
	_, mail := cl["email"]
	_, groups := cl[cfg.GroupsClaim]
	if (mail && (groups || cfg.GroupsClaim == "")) || access == "" || prov.UserInfoURL == "" {
		return cl, nil
	}
	info, err := a.idp().UserInfo(ctx, prov, access, sub)
	var bad oidc.Refusal
	if errors.As(err, &bad) {
		log.Printf("single sign-on: userinfo: %v", err)
		return cl, nil
	} else if err != nil {
		return nil, err
	}
	all := maps.Clone(cl)
	if mail { // an address and the word that it is confirmed have to come from the same place
		delete(info, "email")
		delete(info, "email_verified")
	} else {
		delete(all, "email_verified")
	}
	for k, v := range info {
		if _, have := all[k]; !have {
			all[k] = v
		}
	}
	return all, nil
}

// person decides what the claims are good for. The error says why the address doesn't count; somebody who has
// signed in before is known by their id and doesn't need one.
func (c *ssoConfig) person(cl oidc.Claims) (x extProfile, noMail error, err error) {
	email := strings.ToLower(strings.TrimSpace(cl.String("email")))
	x = extProfile{provider: "sso", id: ssoSubject(cl.String("iss"), cl.String("sub")), name: clip(cl.String("name"), 80), org: c.OrgID, role: c.Role,
		login: clip(orDefault(email, orDefault(cl.String("preferred_username"), cl.String("sub"))), 100)}
	ours := email != "" && c.hasDomain(email)
	// Anybody can get a Google account with any address. Only accounts that a Workspace manages carry "hd".
	if cl.String("iss") == googleIssuer && len(c.Domains) > 0 && !(ours && cl.String("hd") != "") {
		return x, nil, errf(403, "Use your work account: only people at %s can sign in here", strings.Join(c.Domains, ", "))
	}
	verified, sent := cl["email_verified"]
	addr, bad := mail.ParseAddress(email)
	switch {
	case email == "":
		return x, errf(403, "%s didn't send your e-mail address. Ask your administrator to add it", c.Name), nil
	case bad != nil || addr.Address != email || len(email) > 254 || strings.ContainsFunc(email, func(r rune) bool { return r > 126 }):
		return x, errf(403, "%s sent an e-mail address that envx can't use", c.Name), nil
	case verified == true || verified == "true":
	case !sent && ours: // Microsoft Entra doesn't say, but the administrator listed this domain as the company's own
	case !sent:
		return x, errf(403, "%s doesn't say whether %s is really yours. The server administrator can add its domain to the single sign-on settings", c.Name, email), nil
	default:
		return x, errf(403, "%s has not confirmed that %s is yours", c.Name, email), nil
	}
	x.emails, x.open, x.trusted = []string{email}, ours, ours && c.LinkExisting
	return x, nil, nil
}

func (a *App) ssoFinish(w http.ResponseWriter, r *http.Request, p *Principal, cfg *ssoConfig, cl oidc.Claims, extra string) error {
	x, noMail, err := cfg.person(cl)
	if err != nil {
		return err
	}
	if ticket, ok := strings.CutPrefix(extra, "link:"); ok {
		if noMail != nil {
			return noMail
		}
		return a.ssoConnect(w, r, p, ticket, x)
	}
	if noMail != nil {
		var n int
		if err := a.db.QueryRow(`SELECT COUNT(*) FROM identities WHERE provider=? AND provider_id=?`, x.provider, x.id).Scan(&n); err != nil {
			return unavailable(err)
		}
		if n == 0 {
			return noMail
		}
	}
	uid, err := a.externalUser(p, x, extra)
	if err != nil {
		return err
	}
	if !a.isDisabled(uid) {
		if err := a.syncGroups(p, cfg, uid, cl); err != nil {
			return err
		}
	}
	return a.finishExternal(w, r, p, uid, "sso", x.login)
}

// ssoConnect adds single sign-on to the account that asked for it. Both have to have the same address: a rule like
// "only single sign-on" would be worth nothing if a stolen password were enough to attach a stranger's identity.
func (a *App) ssoConnect(w http.ResponseWriter, r *http.Request, p *Principal, ticket string, x extProfile) error {
	uid, ok := a.links.take(ticket)
	if !ok {
		return errf(410, "That took too long. Please try again")
	}
	u := User{ID: uid}
	if err := a.db.QueryRow(`SELECT email,name FROM users WHERE id=? AND disabled=0`, uid).Scan(&u.Email, &u.Name); err != nil {
		return err
	}
	if !x.hasEmail(u.Email) {
		return errf(409, "You signed in as %s, but this account belongs to %s. Only an identity with the same address can be connected", x.emails[0], u.Email)
	}
	if err := a.linkIdentity(p, &u, x); err != nil {
		return err
	}
	http.Redirect(w, r, "/#/account", http.StatusFound)
	return nil
}

// POST /api/me/identities/sso starts connecting single sign-on and returns where to send the browser.
func (a *App) handleSSOLink(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if err := recentSignIn(p); err != nil {
		return err
	}
	if _, err := a.ssoReady(); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]string{"url": "/api/auth/sso/start?link=" + a.links.add(p.User.ID)})
	return nil
}

// syncGroups makes the groups that single sign-on fills match what the provider says about this person right now.
// People an admin added by hand stay.
func (a *App) syncGroups(p *Principal, cfg *ssoConfig, uid string, cl oidc.Claims) error {
	if cfg.GroupsClaim == "" || cfg.OrgID == "" {
		return nil
	}
	var member int
	if err := a.db.QueryRow(`SELECT COUNT(*) FROM members WHERE org_id=? AND user_id=?`, cfg.OrgID, uid).Scan(&member); err != nil {
		return unavailable(err)
	}
	if member == 0 {
		return nil
	}
	names := cl.Strings(cfg.GroupsClaim)
	rows, err := a.db.Query(`SELECT g.id,g.name,g.external,COALESCE(m.source,'') FROM groups g LEFT JOIN group_members m ON m.group_id=g.id AND m.user_id=? WHERE g.org_id=? ORDER BY g.name`, uid, cfg.OrgID)
	if err != nil {
		return unavailable(err)
	}
	defer rows.Close()
	var add, del, notes []string
	for rows.Next() {
		var id, name, external, source string
		if err := rows.Scan(&id, &name, &external, &source); err != nil {
			return unavailable(err)
		}
		in := external != "" && slices.Contains(names, external)
		if in && source == "" {
			add, notes = append(add, id), append(notes, "+"+name)
		} else if !in && source == "sso" {
			del, notes = append(del, id), append(notes, "-"+name)
		}
	}
	if err := rows.Err(); err != nil {
		return unavailable(err)
	}
	rows.Close()
	if len(notes) == 0 {
		return nil
	}
	if more, ok := cl["_claim_names"].(map[string]any); ok && more[cfg.GroupsClaim] != nil { // Entra, above 200 groups
		notes = append(notes, "(the provider left the groups out because there are too many)")
	}
	u := User{ID: uid}
	if err := a.db.QueryRow(`SELECT email FROM users WHERE id=?`, uid).Scan(&u.Email); err != nil {
		return unavailable(err)
	}
	return a.auditWith(&Principal{User: &u, IP: p.IP}, cfg.OrgID, "", "group.sync", u.Email, strings.Join(notes, " "), func(tx *sql.Tx) error {
		for _, id := range add {
			if _, err := tx.Exec(`INSERT OR IGNORE INTO group_members(group_id,user_id,source) VALUES(?,?,'sso')`, id, uid); err != nil {
				return err
			}
		}
		for _, id := range del {
			if _, err := tx.Exec(`DELETE FROM group_members WHERE group_id=? AND user_id=? AND source='sso'`, id, uid); err != nil {
				return err
			}
		}
		return nil
	})
}

// dropSSOGroups empties what single sign-on filled once nothing keeps it up to date any more. If it is turned on again,
// people are back in their groups the next time they sign in.
func (a *App) dropSSOGroups(p *Principal, old, next *ssoConfig) error {
	if old.OrgID == "" || (next.Enabled && next.OrgID == old.OrgID && next.GroupsClaim != "" && next.Issuer == old.Issuer) {
		return nil
	}
	const theirs = ` FROM group_members WHERE source='sso' AND group_id IN (SELECT id FROM groups WHERE org_id=?)`
	var n int
	if err := a.db.QueryRow(`SELECT COUNT(*)`+theirs, old.OrgID).Scan(&n); err != nil || n == 0 {
		return err
	}
	return a.auditWith(p, old.OrgID, "", "group.sync", "single sign-on", fmt.Sprintf("%d group memberships ended, because single sign-on no longer fills them", n), func(tx *sql.Tx) error {
		_, err := tx.Exec(`DELETE`+theirs, old.OrgID)
		return err
	})
}

// ---------- administration ----------

func (a *App) ssoView(r *http.Request) (map[string]any, error) {
	c, source, err := a.ssoSettings()
	if err != nil {
		return nil, err
	}
	slug := ""
	if c.OrgID != "" {
		if err := a.db.QueryRow(`SELECT slug FROM orgs WHERE id=?`, c.OrgID).Scan(&slug); err != nil && err != sql.ErrNoRows {
			return nil, unavailable(err)
		}
	}
	// organizations whose people can't get in while single sign-on is off (owners with two-factor can)
	need := []string{}
	if err := a.each(`SELECT name,'' FROM orgs WHERE json_extract(policy,'$.sso_only')=1 ORDER BY name`, nil, func(n, _ string, _ int) { need = append(need, n) }); err != nil {
		return nil, unavailable(err)
	}
	return map[string]any{"enabled": c.Enabled, "issuer": c.Issuer, "client_id": c.ClientID, "has_secret": c.ClientSecret != "", "name": c.Name,
		"domains": append([]string{}, c.Domains...), "link_existing": c.LinkExisting, "org": slug, "role": orDefault(c.Role, "member"), "groups_claim": c.GroupsClaim,
		"callback_url": a.ssoCallback(r), "source": source, "required_by": need}, nil
}

func (a *App) handleSSOGet(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if err := a.serverAdmin(p); err != nil {
		return err
	}
	v, err := a.ssoView(r)
	if err != nil {
		return err
	}
	writeJSON(w, 200, v)
	return nil
}

// Listing one of these would let the whole world in.
var publicMail = map[string]bool{"gmail.com": true, "googlemail.com": true, "outlook.com": true, "hotmail.com": true, "live.com": true, "msn.com": true,
	"yahoo.com": true, "icloud.com": true, "me.com": true, "aol.com": true, "proton.me": true, "protonmail.com": true, "gmx.net": true, "gmx.com": true, "gmx.de": true,
	"web.de": true, "mail.com": true, "zoho.com": true, "yandex.com": true, "yandex.ru": true, "mail.ru": true, "qq.com": true, "163.com": true}

func cleanDomains(in []string) ([]string, error) {
	out := []string{}
	for _, d := range in {
		d = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(d)), "@")
		switch {
		case d == "" || slices.Contains(out, d):
			continue
		case !strings.Contains(d, ".") || strings.ContainsFunc(d, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.') }):
			return nil, errf(400, "%q is not an e-mail domain like example.com", clip(d, 80))
		case publicMail[d]:
			return nil, errf(400, "anybody can get an address at %s, so it can't be your company's domain", d)
		}
		out = append(out, d)
	}
	return out, nil
}

func (a *App) handleSSOPut(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if err := a.serverAdmin(p); err != nil {
		return err
	}
	if err := recentSignIn(p); err != nil { // whoever controls these settings can become anybody
		return err
	}
	old, source, err := a.ssoSettings()
	if err != nil {
		return err
	}
	if source == "environment" {
		return errf(409, "single sign-on is set with ENVX_OIDC_ISSUER on the server. Remove the ENVX_OIDC_ settings there to change it here")
	}
	next, orgSlug, err := a.readSSO(r, old)
	if err != nil {
		return err
	}
	if err := a.checkSSO(r.Context(), p, old, next, orgSlug); err != nil {
		return err
	}
	if err := a.setSettingJSON("sso", next); err != nil {
		return err
	}
	if err := a.dropSSOGroups(p, old, next); err != nil {
		return err
	}
	a.auditSSO(p, old, next, "sso.update", ssoDiff(old, next, orgSlug))
	v, err := a.ssoView(r)
	if err != nil {
		return err
	}
	writeJSON(w, 200, v)
	return nil
}

func (a *App) readSSO(r *http.Request, old *ssoConfig) (*ssoConfig, string, error) {
	var in struct {
		ssoConfig
		Org string `json:"org"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, "", err
	}
	next := in.ssoConfig
	next.OrgID = ""
	next.Issuer, next.ClientID, next.ClientSecret = strings.TrimSpace(next.Issuer), strings.TrimSpace(next.ClientID), strings.TrimSpace(next.ClientSecret)
	if strings.TrimSuffix(next.Issuer, "/") == strings.TrimSuffix(old.Issuer, "/") {
		next.Issuer = old.Issuer
	}
	next.Name = orDefault(clip(next.Name, 40), ssoName(next.Issuer))
	next.GroupsClaim, next.Role = clip(next.GroupsClaim, 100), orDefault(next.Role, "member")
	if next.ClientSecret == "" && old.ClientSecret != "" {
		// The secret is sent to whatever the issuer names, so it doesn't move to another one by itself.
		if next.Issuer != old.Issuer || next.ClientID != old.ClientID {
			return nil, "", errf(400, "enter the client secret again, because the issuer or the client id changed")
		}
		next.ClientSecret = old.ClientSecret
	}
	var err error
	next.Domains, err = cleanDomains(next.Domains)
	return &next, strings.TrimSpace(in.Org), err
}

func (a *App) checkSSO(ctx context.Context, p *Principal, old, next *ssoConfig, orgSlug string) error {
	if next.Issuer != "" {
		if err := oidc.CheckURL(next.Issuer); err != nil {
			return errf(400, "issuer: %v", err)
		}
	}
	switch {
	case next.Enabled && (next.Issuer == "" || next.ClientID == "" || next.ClientSecret == ""):
		return errf(400, "issuer, client id and client secret are needed to turn single sign-on on")
	case next.LinkExisting && len(next.Domains) == 0:
		return errf(400, "name your e-mail domains first: single sign-on may only open existing accounts with an address of your own company")
	case next.Role != "guest" && next.Role != "viewer" && next.Role != "member":
		return errf(400, "new people can join as guest, viewer or member. Make somebody an admin by hand")
	case next.GroupsClaim != "" && orgSlug == "":
		return errf(400, "choose the organization whose groups single sign-on should fill")
	case next.Issuer == googleIssuer && next.Enabled && len(next.Domains) == 0:
		return errf(400, "anybody can have a Google account, so name the e-mail domains of your company")
	}
	if orgSlug != "" {
		if err := a.ssoOrg(p, old, next, orgSlug); err != nil {
			return err
		}
	}
	if next.Enabled && (next.Issuer != old.Issuer || !old.Enabled) {
		prov, err := a.idp().Discover(ctx, next.Issuer)
		if err == nil && (prov.AuthURL == "" || prov.TokenURL == "") {
			err = errors.New("the provider can sign tokens but has no sign-in page")
		}
		if err != nil {
			return errf(400, "envx can't use this issuer: %s", providerProblem(next.Issuer, err))
		}
		next.Issuer = prov.Issuer
	}
	return nil
}

// ssoOrg: running the server doesn't open anybody's variables, so letting people into an organization takes one of
// its own admins. Changing only the name or the secret doesn't.
func (a *App) ssoOrg(p *Principal, old, next *ssoConfig, slug string) error {
	o, err := scanOrg(a.db.QueryRow(`SELECT id,name,slug,personal,policy FROM orgs WHERE slug=?`, slug))
	if err == sql.ErrNoRows {
		return errf(400, "there is no organization called %q", clip(slug, 60))
	} else if err != nil {
		return unavailable(err)
	}
	next.OrgID = o.ID
	same := old.Enabled == next.Enabled && old.Issuer == next.Issuer && old.ClientID == next.ClientID && slices.Equal(old.Domains, next.Domains) &&
		old.LinkExisting == next.LinkExisting && old.OrgID == next.OrgID && old.Role == next.Role && old.GroupsClaim == next.GroupsClaim
	if !same {
		_, role, err := a.orgFor(p, slug)
		if err != nil && err != errNotFound {
			return err
		}
		if rank[role] < rank["admin"] {
			return errf(403, "only an admin of %s can let people join it through single sign-on", o.Name)
		}
	}
	if o.Personal {
		return errf(400, "a personal workspace belongs to one person; choose an organization")
	}
	for _, d := range next.Domains {
		if !o.Policy.emailAllowed("x@" + d) {
			return errf(400, "the rules of %s don't allow addresses at %s", o.Name, d)
		}
	}
	return nil
}

func ssoDiff(old, next *ssoConfig, org string) string {
	var out []string
	add := func(changed bool, f string, v ...any) {
		if changed {
			out = append(out, fmt.Sprintf(f, v...))
		}
	}
	add(old.Enabled != next.Enabled, "%s", map[bool]string{true: "turned on", false: "turned off"}[next.Enabled])
	add(old.Issuer != next.Issuer, "issuer %s → %s", orDefault(old.Issuer, "none"), orDefault(next.Issuer, "none"))
	add(old.ClientID != next.ClientID, "client id %s", next.ClientID)
	add(old.ClientSecret != next.ClientSecret, "new client secret")
	add(old.Name != next.Name, "name %s", next.Name)
	add(!slices.Equal(old.Domains, next.Domains), "domains %s", orDefault(strings.Join(next.Domains, ", "), "none"))
	add(old.LinkExisting != next.LinkExisting, "opens existing accounts: %v", next.LinkExisting)
	add(old.OrgID != next.OrgID, "new people join %s", orDefault(org, "no organization"))
	add(old.Role != next.Role, "as %s", next.Role)
	add(old.GroupsClaim != next.GroupsClaim, "groups from %s", orDefault(next.GroupsClaim, "nowhere"))
	return strings.Join(out, "; ")
}

// auditSSO also tells the organizations that single sign-on lets people into.
func (a *App) auditSSO(p *Principal, old, next *ssoConfig, action, detail string) {
	target := orDefault(next.Issuer, old.Issuer)
	a.audit(p, "", "", action, target, detail)
	if old.OrgID != "" {
		a.audit(p, old.OrgID, "", action, target, detail)
	}
	if next.OrgID != "" && next.OrgID != old.OrgID {
		a.audit(p, next.OrgID, "", action, target, detail)
	}
}

func (a *App) handleSSODelete(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if err := a.serverAdmin(p); err != nil {
		return err
	}
	old, source, err := a.ssoSettings()
	if err != nil {
		return err
	}
	switch source {
	case "":
		return errNotFound
	case "environment":
		return errf(409, "single sign-on is set with ENVX_OIDC_ISSUER on the server. Remove the ENVX_OIDC_ settings there to turn it off")
	}
	if _, err := a.db.Exec(`DELETE FROM settings WHERE key='sso'`); err != nil {
		return err
	}
	if err := a.dropSSOGroups(p, old, &ssoConfig{}); err != nil {
		return err
	}
	a.auditSSO(p, old, &ssoConfig{}, "sso.delete", "")
	v, err := a.ssoView(r) // the environment applies again if it has settings
	if err != nil {
		return err
	}
	writeJSON(w, 200, v)
	return nil
}

// POST /api/admin/sso/test {issuer} asks the provider for its addresses and keys, and changes nothing.
func (a *App) handleSSOTest(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if err := a.serverAdmin(p); err != nil {
		return err
	}
	var in struct{ Issuer string }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	if !a.rl.allow("sso-test:"+p.User.ID, 30, 10*time.Minute) {
		return errf(429, "too many attempts, try again in a few minutes")
	}
	in.Issuer = strings.TrimSpace(in.Issuer)
	prov, err := a.idp().Discover(r.Context(), in.Issuer)
	if err == nil && (prov.AuthURL == "" || prov.TokenURL == "") {
		err = errors.New("the provider can sign tokens but has no sign-in page")
	}
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": providerProblem(in.Issuer, err)})
		return nil
	}
	writeJSON(w, 200, map[string]any{"ok": true, "issuer": prov.Issuer, "authorization_endpoint": prov.AuthURL, "token_endpoint": prov.TokenURL,
		"userinfo_endpoint": prov.UserInfoURL, "jwks_uri": prov.KeysURL, "keys": prov.Keys(), "callback_url": a.ssoCallback(r)})
	return nil
}
