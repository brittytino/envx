package server

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/brittytino/envx/internal/oidc"
	"github.com/brittytino/envx/internal/oidc/oidctest"
)

// ssoTeam is a team whose people sign in at a fake provider that signs real tokens.
type ssoTeam struct {
	*team
	idp  *oidctest.Provider
	root string // the server administrator in a browser
}

func newSSO(t *testing.T, set map[string]any) *ssoTeam {
	c := &ssoTeam{team: newTeamWith(t, func(cfg *Config) { cfg.AllowPrivateWebhooks = true }), idp: oidctest.New(t)}
	c.root = asBrowser(c.tc, c.owner)
	c.set(200, set)
	return c
}

// set saves settings, starting from ones that work.
func (c *ssoTeam) set(want int, change map[string]any) map[string]any {
	c.t.Helper()
	m := map[string]any{"enabled": true, "issuer": c.idp.URL, "client_id": c.idp.Client, "client_secret": c.idp.Secret, "name": "Okta",
		"domains": []string{"corp.io"}, "org": "team", "role": "member", "groups_claim": "groups"}
	for k, v := range change {
		m[k] = v
	}
	return c.expect(want, c.root, "PUT", "/api/admin/sso", m)
}

type ssoVisit struct {
	start, code      string
	session          string
	state, nonce     string // overrides
	noCookie         bool
	iss              string
	claims           map[string]any
	raw              string
	authorizeRequest url.Values
}

// visit goes through the whole sign-in like a browser and returns the last answer.
func (c *ssoTeam) visit(v *ssoVisit) *http.Response {
	c.t.Helper()
	hc := newNoRedirect()
	req, _ := http.NewRequest("GET", c.ts.URL+orDefault(v.start, "/api/auth/sso/start"), nil)
	if v.session != "" {
		req.AddCookie(&http.Cookie{Name: cookieName, Value: v.session})
	}
	resp, err := hc.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	q := loc.Query()
	v.authorizeRequest = q
	if !strings.HasPrefix(loc.String(), c.idp.URL+"/authorize?") {
		return resp
	}
	claims := map[string]any{"aud": c.idp.Client, "nonce": orDefault(v.nonce, q.Get("nonce")), "raw": v.raw}
	for k, x := range v.claims {
		claims[k] = x
	}
	if v.raw == "" {
		delete(claims, "raw")
	}
	c.idp.NextSignIn(claims)
	req, _ = http.NewRequest("GET", c.ts.URL+"/api/auth/sso/callback?code="+orDefault(v.code, "good-code")+"&state="+orDefault(v.state, q.Get("state"))+"&iss="+url.QueryEscape(v.iss), nil)
	if !v.noCookie {
		for _, ck := range resp.Cookies() {
			req.AddCookie(ck)
		}
	}
	out, err := hc.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	return out
}

func ada(kv ...any) map[string]any {
	m := map[string]any{"sub": "00u-ada", "email": "ada@corp.io", "email_verified": true, "name": "Ada"}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i].(string)] = kv[i+1]
	}
	return m
}

// in signs in and returns the session token.
func (c *ssoTeam) in(claims map[string]any) string {
	c.t.Helper()
	r := c.visit(&ssoVisit{claims: claims})
	ck := sessionCookie(r)
	if ck == nil || r.Header.Get("Location") != "/#/" {
		c.t.Fatalf("not signed in: %s", r.Header.Get("Location"))
	}
	return ck.Value
}

// out expects a refusal whose text contains want.
func (c *ssoTeam) out(want string, v *ssoVisit) {
	c.t.Helper()
	r := c.visit(v)
	loc, _ := url.QueryUnescape(r.Header.Get("Location"))
	if sessionCookie(r) != nil || !strings.HasPrefix(loc, "/#/login?error=") || !strings.Contains(loc, want) {
		c.t.Fatalf("want a refusal with %q, got %s", want, loc)
	}
}

func (c *ssoTeam) role(email string) string {
	var role string
	appOf(c.tc).db.QueryRow(`SELECT m.role FROM members m JOIN users u ON u.id=m.user_id JOIN orgs o ON o.id=m.org_id WHERE o.slug='team' AND u.email=?`, email).Scan(&role)
	return role
}

func TestSSOSignIn(t *testing.T) {
	c := newSSO(t, nil)
	if m := c.expect(200, "", "GET", "/api/config", nil)["sso"].(map[string]any); m["name"] != "Okta" || len(m) != 1 {
		t.Fatal(m)
	}
	// a new colleague gets an account and joins the organization, although sign-up is invite only
	tok := c.in(ada())
	me := c.expect(200, tok, "GET", "/api/me", nil)
	if me["user"].(map[string]any)["email"] != "ada@corp.io" || me["session"].(map[string]any)["method"] != "sso" || me["server_admin"] == true {
		t.Fatal(me)
	}
	if c.role("ada@corp.io") != "member" {
		t.Fatal("didn't join")
	}
	if l := c.log("action=member.join&actor=ada@corp.io"); len(l) != 1 || !strings.Contains(l[0]["detail"].(string), "single sign-on") {
		t.Fatal(l)
	}
	if l := c.log("action=user.login&actor=ada@corp.io"); len(l) != 1 || !strings.HasPrefix(l[0]["detail"].(string), "sso") {
		t.Fatal(l)
	}
	if got := c.idp.Received(); got.Get("code_verifier") == "" || got.Get("redirect_uri") != c.ts.URL+"/api/auth/sso/callback" {
		t.Fatal("token request", got)
	}
	v := &ssoVisit{claims: ada()}
	c.visit(v)
	if q := v.authorizeRequest; q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43 || q.Get("nonce") == "" || q.Get("scope") != "openid email profile" || q.Get("response_type") != "code" {
		t.Fatal(q)
	}
	// known by id, not by address: a new address is still the same person, and doesn't have to be confirmed
	if again := c.in(ada("email", "ada.new@elsewhere.io", "email_verified", false)); c.expect(200, again, "GET", "/api/me", nil)["user"].(map[string]any)["email"] != "ada@corp.io" {
		t.Fatal("not the same person")
	}
	// somebody who was removed from the organization isn't put back by signing in
	c.expect(200, c.owner, "DELETE", c.org+"/members/"+c.id("ada@corp.io"), nil)
	c.in(ada())
	if c.role("ada@corp.io") != "" {
		t.Fatal("came back after being removed")
	}
	// one slot per address in the organization's rules
	c.policy(map[string]any{"email_domains": []string{"x.io"}})
	c.in(ada("sub", "u-late", "email", "late@corp.io"))
	if c.role("late@corp.io") != "" {
		t.Fatal("joined against the organization's own rules")
	}
}

func TestSSORefusals(t *testing.T) {
	c := newSSO(t, nil)
	now := time.Now().Unix()
	for name, x := range map[string]struct {
		want string
		v    ssoVisit
	}{
		"wrong state":       {"could not be verified", ssoVisit{state: "forged"}},
		"no cookie":         {"cookies are blocked", ssoVisit{noCookie: true}},
		"wrong code":        {"can't accept", ssoVisit{code: "bad"}},
		"wrong nonce":       {"different sign-in", ssoVisit{nonce: "other"}},
		"no nonce":          {"different sign-in", ssoVisit{claims: ada("nonce", nil)}},
		"wrong audience":    {"made for", ssoVisit{claims: ada("aud", "another-app")}},
		"for another app":   {"several services", ssoVisit{claims: ada("aud", []string{"envx-app", "x"}, "azp", "x")}},
		"wrong issuer":      {"comes from", ssoVisit{claims: ada("iss", "https://evil.example")}},
		"mix-up":            {"another provider", ssoVisit{iss: "https://evil.example"}},
		"expired":           {"expired", ssoVisit{claims: ada("exp", now-600)}},
		"no subject":        {"who you are", ssoVisit{claims: ada("sub", nil)}},
		"alg none":          {"signed with", ssoVisit{raw: c.idp.TokenWith("none", "one", ada("aud", "envx-app"))}},
		"public key as MAC": {"signed with", ssoVisit{raw: c.idp.TokenWith("HS256", "one", ada("aud", "envx-app"))}},
		"unknown key":       {"doesn't publish", ssoVisit{raw: c.idp.TokenWith("RS256", "zzz", ada("aud", "envx-app"))}},
		"not confirmed":     {"has not confirmed", ssoVisit{claims: ada("email_verified", false)}},
		"not confirmed, as text": {"has not confirmed",
			ssoVisit{claims: ada("email_verified", "false")}},
		"foreign, unsaid":  {"doesn't say whether", ssoVisit{claims: ada("email", "ada@gmail.com", "email_verified", nil)}},
		"foreign":          {"invite-only", ssoVisit{claims: ada("email", "ada@gmail.com")}},
		"subdomain":        {"invite-only", ssoVisit{claims: ada("email", "ada@evil.corp.io")}},
		"domain at front":  {"invite-only", ssoVisit{claims: ada("email", "corp.io@evil.io")}},
		"two addresses":    {"can't use", ssoVisit{claims: ada("email", "x@evil.io,ada@corp.io")}},
		"address and name": {"can't use", ssoVisit{claims: ada("email", "Ada <ada@corp.io>")}},
		"look-alike":       {"can't use", ssoVisit{claims: ada("email", "adа@corp.io")}},
		"no address":       {"didn't send your e-mail", ssoVisit{claims: ada("email", nil)}},
	} {
		t.Run(name, func(t *testing.T) {
			if x.v.claims == nil {
				x.v.claims = ada()
			}
			d := *c.team
			d.tc = &tc{t, c.ts}
			(&ssoTeam{&d, c.idp, c.root}).out(x.want, &x.v)
		})
	}
	var n int
	appOf(c.tc).db.QueryRow(`SELECT COUNT(*) FROM users WHERE email LIKE '%ada%' OR email LIKE '%corp.io%'`).Scan(&n)
	if n != 0 {
		t.Fatal("a refused sign-in left an account behind")
	}
	// Microsoft Entra leaves email_verified out; a listed domain is enough then
	c.in(ada("email_verified", nil))
	// what the provider writes into the address bar isn't repeated on our page
	r, _ := newNoRedirect().Get(c.ts.URL + "/api/auth/sso/callback?error=access_denied&error_description=Call+555-1234")
	if l := r.Header.Get("Location"); !strings.Contains(l, "error=") || strings.Contains(l, "555") {
		t.Fatal(l)
	}
	c.idp.Close()
	c.in2down(t)
}

// in2down: known keys don't help when the provider can't be asked for a token.
func (c *ssoTeam) in2down(t *testing.T) {
	r := c.visit(&ssoVisit{claims: ada()})
	if l, _ := url.QueryUnescape(r.Header.Get("Location")); !strings.Contains(l, "can't be reached") {
		t.Fatal(l)
	}
}

func TestSSOExistingAccounts(t *testing.T) {
	c := newSSO(t, nil)
	db := appOf(c.tc).db
	alan := c.join("alan@corp.io", "viewer")
	claims := func(kv ...any) map[string]any {
		return ada(append([]any{"sub", "u-alan", "email", "alan@corp.io"}, kv...)...)
	}
	// off by default: an address alone doesn't open an account
	c.out("already exists", &ssoVisit{claims: claims()})
	c.expect(400, c.root, "PUT", "/api/admin/sso", map[string]any{"enabled": true, "issuer": c.idp.URL, "client_id": c.idp.Client, "link_existing": true})

	// connecting it while signed in: only the person who asked, only the same address
	asBrowser(c.tc, alan)
	link := func() string { return c.expect(200, alan, "POST", "/api/me/identities/sso", nil)["url"].(string) }
	c.out("Start again", &ssoVisit{start: link(), claims: claims()})
	c.out("Start again", &ssoVisit{start: link(), session: c.root, claims: claims()})
	c.out("same address", &ssoVisit{start: link(), session: alan, claims: ada()})
	c.out("has not confirmed", &ssoVisit{start: link(), session: alan, claims: claims("email_verified", false)})
	if r := c.visit(&ssoVisit{start: link(), session: alan, claims: claims()}); r.Header.Get("Location") != "/#/account" {
		t.Fatal(r.Header.Get("Location"))
	}
	me := c.expect(200, c.in(claims()), "GET", "/api/me", nil)
	if me["user"].(map[string]any)["email"] != "alan@corp.io" || c.role("alan@corp.io") != "viewer" {
		t.Fatal(me)
	}
	ids := c.expect(200, alan, "GET", "/api/me/identities", nil)
	if l := list(ids, "identities"); len(l) != 1 || l[0]["provider"] != "sso" || ids["sso"].(map[string]any)["name"] != "Okta" {
		t.Fatal(ids)
	}
	c.expect(200, alan, "DELETE", "/api/me/identities/sso", nil)
	c.out("already exists", &ssoVisit{claims: claims()})
	db.Exec(`UPDATE tokens SET created_at=created_at-3600 WHERE hash=?`, hashToken(alan))
	if e := c.expect(403, alan, "POST", "/api/me/identities/sso", nil); e["why"] != "session_old" {
		t.Fatal(e)
	}

	// link_existing: a confirmed address on a listed domain opens the account of the same name, and no other
	c.set(200, map[string]any{"link_existing": true})
	member2 := c.join("grace@other.io", "member")
	c.out("already exists", &ssoVisit{claims: ada("sub", "u-g", "email", "grace@other.io")})
	c.expect(200, member2, "GET", "/api/me", nil)
	c.out("has not confirmed", &ssoVisit{claims: claims("email_verified", false)})
	// a second factor doesn't get in the way of single sign-on, and stays on
	db.Exec(`UPDATE users SET totp_enabled=1 WHERE email='alan@corp.io'`)
	c.in(claims())
	if !appOf(c.tc).has2FA(c.id("alan@corp.io")) {
		t.Fatal("two-factor is gone")
	}
	c.expect(200, alan, "GET", "/api/me", nil) // the organization knows the account, so its password and sessions stay
	if l := c.log("action=user.identity.connect"); len(l) != 2 {
		t.Fatal(l)
	}
	// the address was given to a new colleague: same address, somebody else
	c.out("somebody else", &ssoVisit{claims: claims("sub", "u-new-alan")})
	// disabled stays out, with a known identity or without
	db.Exec(`UPDATE users SET disabled=1 WHERE email='alan@corp.io'`)
	c.out("turned off", &ssoVisit{claims: claims()})
	db.Exec(`DELETE FROM identities`)
	c.out("turned off", &ssoVisit{claims: claims()})
	var n int
	if db.QueryRow(`SELECT COUNT(*) FROM identities`).Scan(&n); n != 0 {
		t.Fatal("connected to a disabled account")
	}

	// an account that a stranger made with somebody's address before they came: they get it, the stranger loses it
	db.Exec(`UPDATE users SET disabled=0`)
	appOf(c.tc).setSetting("signup", []byte("open"))
	squatter := c.signup("ceo@corp.io", "")
	boss := c.in(ada("sub", "u-ceo", "email", "ceo@corp.io"))
	c.expect(200, boss, "GET", "/api/me", nil)
	c.expect(401, squatter, "GET", "/api/me", nil)
	c.expect(401, "", "POST", "/api/auth/login", map[string]any{"email": "ceo@corp.io", "password": "correct-horse-battery"})
	// the one who set up the server keeps their password whatever happens
	c.set(200, map[string]any{"link_existing": true, "domains": []string{"corp.io", "x.io"}})
	c.in(ada("sub", "u-owner", "email", "owner@x.io"))
	c.expect(200, "", "POST", "/api/auth/login", map[string]any{"email": "owner@x.io", "password": "correct-horse-battery"})
}

func TestSSOIssuerSwitch(t *testing.T) {
	c := newSSO(t, nil)
	c.in(ada())
	second := oidctest.New(t)
	first := c.idp
	// the stored secret isn't sent to a new address by itself
	c.expect(400, c.root, "PUT", "/api/admin/sso", map[string]any{"enabled": true, "issuer": second.URL, "client_id": first.Client})
	c.idp = second
	c.set(200, nil)
	// the new provider calls somebody else by the id and even the address that Ada had
	c.out("already exists", &ssoVisit{claims: ada("name", "Mallory")})
	c.out("already exists", &ssoVisit{claims: ada("sub", "other")})
	eve := c.in(ada("email", "eve@corp.io"))
	if c.expect(200, eve, "GET", "/api/me", nil)["user"].(map[string]any)["email"] != "eve@corp.io" {
		t.Fatal("switching providers handed over an account")
	}
	if l := list(c.expect(200, sessionTokenFor(t, c.tc, "ada@corp.io"), "GET", "/api/me/identities", nil), "identities"); len(l) != 0 {
		t.Fatal("an identity of the old provider is still shown as a way in", l)
	}
	// an administrator can decide to trust the new provider with the old accounts
	c.set(200, map[string]any{"link_existing": true})
	c.in(ada("sub", "ada-at-second"))
	// and going back, the old identities work again for the same people
	c.idp = first
	c.set(200, nil)
	if me := c.expect(200, c.in(ada()), "GET", "/api/me", nil); me["user"].(map[string]any)["email"] != "ada@corp.io" {
		t.Fatal(me)
	}
}

func TestSSOGroups(t *testing.T) {
	c := newSSO(t, nil)
	c.expect(200, c.owner, "PUT", c.p+"/access", map[string]any{"restricted": true})
	group := func(name, external string, members ...string) string {
		return c.expect(201, c.owner, "POST", c.org+"/groups", map[string]any{"name": name, "external": external, "members": append([]string{}, members...)})["id"].(string)
	}
	backend := group("Backend", "eng-backend")
	c.expect(200, c.owner, "PUT", c.p+"/access", map[string]any{"kind": "group", "id": backend, "role": "member"})
	group("Ops", "eng-ops")
	tok := c.in(ada("groups", []string{"everyone", "eng-backend", "ENG-OPS"}))
	c.export(200, tok, "dev")
	groups := func() string {
		out := ""
		for _, g := range list(c.expect(200, c.owner, "GET", c.org+"/groups", nil), "groups") {
			for _, m := range g["members"].([]any) {
				if x := m.(map[string]any); x["email"] == "ada@corp.io" {
					out += g["name"].(string) + ":" + x["source"].(string) + " "
				}
			}
		}
		return strings.TrimSpace(out)
	}
	if g := groups(); g != "Backend:sso" {
		t.Fatal(g)
	}
	group("Friends", "eng-friends", c.id("ada@corp.io"))
	tok2 := c.in(ada("groups", []string{"eng-ops", "eng-friends"}))
	if g := groups(); g != "Friends:manual Ops:sso" {
		t.Fatal(g)
	}
	c.export(404, tok2, "dev")
	c.export(404, tok, "dev")          // the older session loses it as well
	c.in(ada("groups", "eng-backend")) // one group as plain text
	if g := groups(); g != "Backend:sso Friends:manual" {
		t.Fatal(g)
	}
	// no groups at all takes away what single sign-on gave, and nothing else
	c.in(ada())
	if g := groups(); g != "Friends:manual" {
		t.Fatal(g)
	}
	if l := c.log("action=group.sync"); len(l) != 4 || l[0]["detail"] != "-Backend" {
		t.Fatal(l)
	}
	// Okta and others only answer when asked
	c.idp.UserInfo(map[string]any{"sub": "00u-ada", "groups": []string{"eng-backend"}, "email": "admin@corp.io", "email_verified": true})
	c.in(ada())
	if g := groups(); g != "Backend:sso Friends:manual" {
		t.Fatal(g)
	}
	c.idp.UserInfo(map[string]any{"sub": "somebody-else", "groups": []string{"eng-ops"}})
	c.in(ada())
	if g := groups(); g != "Friends:manual" {
		t.Fatal("took the groups of somebody else", g)
	}
	c.idp.UserInfo(map[string]any{"sub": "u-thin", "email": "thin@corp.io", "email_verified": false})
	c.out("has not confirmed", &ssoVisit{claims: map[string]any{"sub": "u-thin", "email_verified": true}})
	c.idp.UserInfo(map[string]any{"sub": "u-thin", "email": "thin@corp.io", "email_verified": true})
	c.in(map[string]any{"sub": "u-thin"})
	// once single sign-on stops filling a group, nobody stays in it because of that
	c.idp.UserInfo(nil)
	c.in(ada("groups", "eng-backend"))
	if g := groups(); g != "Backend:sso Friends:manual" {
		t.Fatal(g)
	}
	c.set(200, map[string]any{"name": "Okta 2"}) // a harmless change keeps them
	if g := groups(); g != "Backend:sso Friends:manual" {
		t.Fatal(g)
	}
	c.expect(200, c.root, "DELETE", "/api/admin/sso", nil)
	if g := groups(); g != "Friends:manual" {
		t.Fatal(g)
	}
}

func TestSSOSettings(t *testing.T) {
	c := newSSO(t, nil)
	get := func() map[string]any { return c.expect(200, c.root, "GET", "/api/admin/sso", nil) }
	v := get()
	if v["source"] != "settings" || v["has_secret"] != true || v["org"] != "team" || v["callback_url"] != c.ts.URL+"/api/auth/sso/callback" || v["client_secret"] != nil || v["org_id"] != nil {
		t.Fatal(v)
	}
	asBrowser(c.tc, c.admin)
	for _, x := range [][2]string{{"GET", ""}, {"PUT", ""}, {"DELETE", ""}, {"POST", "/test"}} {
		c.expect(403, c.admin, x[0], "/api/admin/sso"+x[1], map[string]any{})
	}
	for name, bad := range map[string]map[string]any{
		"plain http": {"issuer": "http://login.corp.io", "client_secret": "x"}, "not a url": {"issuer": "corp", "client_secret": "x"},
		"other name": {"issuer": strings.Replace(c.idp.URL, "127.0.0.1", "localhost", 1), "client_secret": "x"},
		"role admin": {"role": "admin"}, "role owner": {"role": "owner"}, "public mail": {"domains": []string{"gmail.com"}}, "bad domain": {"domains": []string{"corp"}},
		"unknown org": {"org": "nope"}, "groups without org": {"org": ""}, "personal": {"org": "owner"}, "link without domain": {"domains": []string{}, "link_existing": true},
		"google without domain": {"issuer": googleIssuer, "client_secret": "x", "domains": []string{}},
	} {
		t.Log(name, c.set(400, bad)["error"])
	}
	if l := c.log("action=sso.update"); len(l) != 1 || !strings.Contains(l[0]["detail"].(string), "turned on") || strings.Contains(l[0]["detail"].(string), c.idp.Secret) {
		t.Fatal(l)
	}
	// the secret is stored encrypted and an empty one keeps it
	var enc []byte
	appOf(c.tc).db.QueryRow(`SELECT value FROM settings WHERE key='sso'`).Scan(&enc)
	if strings.Contains(string(enc), c.idp.Secret) || strings.Contains(string(enc), "corp.io") {
		t.Fatal("settings aren't encrypted")
	}
	c.set(200, map[string]any{"client_secret": "", "name": "Login"})
	c.in(ada())

	// running the server is not the same as running somebody's organization
	other := asBrowser(c.tc, c.member)
	c.expect(201, other, "POST", "/api/orgs", map[string]any{"name": "Private"})
	if e := c.set(403, map[string]any{"org": "private"}); !strings.Contains(e["error"].(string), "admin of Private") {
		t.Fatal(e)
	}
	// while the provider is down, the name can still be changed but nothing new can be turned on
	c.idp.Down(true)
	c.set(200, map[string]any{"name": "Okta", "client_secret": ""})
	c.set(200, map[string]any{"enabled": false})
	c.set(400, nil)
	c.out2off(t)
	c.idp.Down(false)
	c.set(200, nil)

	// a session that was left open isn't enough
	db := appOf(c.tc).db
	db.Exec(`UPDATE tokens SET created_at=created_at-3600 WHERE hash=?`, hashToken(c.root))
	if e := c.set(403, nil); e["why"] != "session_old" {
		t.Fatal(e)
	}
	test := func(issuer string) map[string]any {
		return c.expect(200, c.root, "POST", "/api/admin/sso/test", map[string]any{"issuer": issuer})
	}
	if r := test(c.idp.URL); r["ok"] != true || r["authorization_endpoint"] != c.idp.URL+"/authorize" || r["keys"].(float64) != 2 {
		t.Fatal(r)
	}
	if r := test("https://127.0.0.1:1"); r["ok"] != false || r["error"] == "" {
		t.Fatal(r)
	}
	if r := c.expect(200, c.root, "DELETE", "/api/admin/sso", nil); r["enabled"] != false || r["source"] != "" {
		t.Fatal(r)
	}
	c.expect(404, c.root, "DELETE", "/api/admin/sso", nil)
	if c.expect(200, "", "GET", "/api/config", nil)["sso"] != nil {
		t.Fatal("still offered")
	}
	c.out2off(t)
}

func (c *ssoTeam) out2off(t *testing.T) {
	t.Helper()
	c.expect(404, "", "GET", "/api/auth/sso/start", nil)
	c.expect(404, "", "GET", "/api/auth/sso/callback?code=good-code&state=x", nil)
}

func TestSSOFromEnvironment(t *testing.T) {
	idp := oidctest.New(t)
	c := newTestWith(t, func(cfg *Config) {
		cfg.OIDCIssuer, cfg.OIDCClientID, cfg.OIDCClientSecret, cfg.AllowPrivateWebhooks = idp.URL, idp.Client, idp.Secret, true
		cfg.SetupCode = "abc"
	})
	s := &ssoTeam{&team{tc: c}, idp, ""}
	// the first person needs the setup code, like with a password
	s.out("setup code", &ssoVisit{claims: ada()})
	r := s.visit(&ssoVisit{start: "/api/auth/sso/start?invite=abc", claims: ada()})
	root := sessionCookie(r)
	if root == nil {
		t.Fatal(r.Header.Get("Location"))
	}
	v := c.expect(200, root.Value, "GET", "/api/admin/sso", nil)
	if v["source"] != "environment" || v["enabled"] != true || v["issuer"] != idp.URL || v["has_secret"] != true || len(v["domains"].([]any)) != 0 {
		t.Fatal(v)
	}
	c.expect(409, root.Value, "PUT", "/api/admin/sso", map[string]any{"enabled": false})
	c.expect(409, root.Value, "DELETE", "/api/admin/sso", nil)
	s.out("invite-only", &ssoVisit{claims: ada("sub", "2", "email", "eve@corp.io")})
	// an invite works together with single sign-on
	c.expect(201, root.Value, "POST", "/api/orgs", map[string]any{"name": "Team"})
	l := c.expect(201, root.Value, "POST", "/api/orgs/team/invites", map[string]any{"email": "eve@corp.io", "role": "admin"})["link"].(string)
	inv := "/api/auth/sso/start?invite=" + l[strings.LastIndex(l, "/")+1:]
	s.out("invite", &ssoVisit{start: inv, claims: ada("sub", "3", "email", "mallory@corp.io")})
	if r := s.visit(&ssoVisit{start: inv, claims: ada("sub", "2", "email", "eve@corp.io")}); sessionCookie(r) == nil || s.role("eve@corp.io") != "admin" {
		t.Fatal(r.Header.Get("Location"))
	}
}

func TestSSOPrivateAddresses(t *testing.T) {
	c := newTeam(t) // without AllowPrivateWebhooks
	idp := oidctest.New(t)
	asBrowser(c.tc, c.owner)
	e := c.expect(400, c.owner, "PUT", "/api/admin/sso", map[string]any{"enabled": true, "issuer": idp.URL, "client_id": "x", "client_secret": "y"})["error"].(string)
	if !strings.Contains(e, "ENVX_ALLOW_PRIVATE_WEBHOOKS") || idp.Fetched() != 0 {
		t.Fatal(e)
	}
	if r := c.expect(200, c.owner, "POST", "/api/admin/sso/test", map[string]any{"issuer": idp.URL}); r["ok"] != false || idp.Fetched() != 0 {
		t.Fatal(r)
	}
}

// An organization that insists on single sign-on must stay reachable for an owner when the provider is gone.
func TestSSOOnlyDoesNotLockEverybodyOut(t *testing.T) {
	c := newSSO(t, map[string]any{"enabled": false})
	db := appOf(c.tc).db
	db.Exec(`UPDATE tokens SET mfa=1 WHERE hash=?`, hashToken(c.owner))
	if e := c.expect(400, c.owner, "PUT", c.org+"/policy", map[string]any{"sso_only": true}); !strings.Contains(e["error"].(string), "set up single sign-on") {
		t.Fatal(e)
	}
	c.set(200, nil)
	c.policy(map[string]any{"sso_only": true, "require_2fa": true})
	if v := c.expect(200, c.root, "GET", "/api/admin/sso", nil); len(v["required_by"].([]any)) != 1 {
		t.Fatal(v)
	}
	if e := c.expect(403, c.member, "GET", c.org, nil); e["why"] != "need_sso" {
		t.Fatal(e)
	}
	c.expect(200, c.in(ada()), "GET", c.org, nil) // no second code for single sign-on
	c.expect(200, c.root, "DELETE", "/api/admin/sso", nil)
	// the provider is gone: a new password session of an owner is refused until it has a second factor
	tok := c.expect(200, "", "POST", "/api/auth/login", map[string]any{"email": "owner@x.io", "password": "correct-horse-battery", "client": "cli"})["token"].(string)
	asBrowser(c.tc, tok)
	c.expect(403, tok, "GET", c.org, nil)
	c.expect(200, tok, "POST", "/api/me/2fa/setup", nil)
	var enc []byte
	db.QueryRow(`SELECT totp_secret FROM users WHERE email='owner@x.io'`).Scan(&enc)
	secret, err := appOf(c.tc).v.OpenMaster(enc, "totp|"+c.id("owner@x.io"))
	if err != nil {
		t.Fatal(err)
	}
	c.expect(200, tok, "POST", "/api/me/2fa/enable", map[string]any{"code": totpAt(secret, now()/30)})
	c.expect(200, tok, "PUT", c.org+"/policy", map[string]any{"sso_only": false, "require_2fa": false})
	c.expect(200, c.member, "GET", c.org, nil)
}

// Anybody can get a Google account with any address, so only accounts managed by a Workspace count.
func TestSSOGoogle(t *testing.T) {
	cfg := &ssoConfig{Name: "Google", Domains: []string{"corp.io"}, LinkExisting: true}
	for name, x := range map[string]struct {
		claims oidc.Claims
		ok     bool
	}{
		"managed":  {oidc.Claims{"iss": googleIssuer, "sub": "1", "email": "a@corp.io", "email_verified": true, "hd": "corp.io"}, true},
		"private":  {oidc.Claims{"iss": googleIssuer, "sub": "1", "email": "a@corp.io", "email_verified": true}, false},
		"gmail":    {oidc.Claims{"iss": googleIssuer, "sub": "1", "email": "a@gmail.com", "email_verified": true}, false},
		"other hd": {oidc.Claims{"iss": googleIssuer, "sub": "1", "email": "a@evil.io", "email_verified": true, "hd": "evil.io"}, false},
	} {
		p, noMail, err := cfg.person(x.claims)
		var ae *apiErr
		if (err == nil) != x.ok || (err != nil && !errors.As(err, &ae)) || (x.ok && (noMail != nil || !p.trusted || !p.open)) {
			t.Error(name, err, noMail)
		}
	}
}
