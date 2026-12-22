package server

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"
)

// fakeGitHub implements just enough of GitHub for login and Actions secrets.
type fakeGitHub struct {
	t                       *testing.T
	srv                     *httptest.Server
	pub, prv                *[32]byte
	mu                      sync.Mutex
	repoSecrets, envSecrets map[string]string
	deleted                 []string
	envCreated              []string
	profile                 map[string]any
	emails                  []map[string]any
	fakeKnobs               // failures, limits and latency, see sync_test.go
}

func newFakeGitHub(t *testing.T) *fakeGitHub {
	f := &fakeGitHub{t: t, repoSecrets: map[string]string{}, envSecrets: map[string]string{}}
	f.pub, f.prv, _ = box.GenerateKey(rand.Reader)
	f.profile = map[string]any{"id": 1001, "login": "octo", "name": "Octo Cat"}
	f.emails = []map[string]any{{"email": "octo@example.com", "verified": true, "primary": true}}
	mux := http.NewServeMux()
	key := func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"key_id": "k1", "key": base64.StdEncoding.EncodeToString(f.pub[:])})
	}
	put := func(into map[string]string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			var raw map[string]string
			b, _ := io.ReadAll(r.Body)
			json.Unmarshal(b, &raw)
			ct, _ := base64.StdEncoding.DecodeString(raw["encrypted_value"])
			pt, ok := box.OpenAnonymous(nil, ct, f.pub, f.prv)
			if !ok || raw["key_id"] != "k1" {
				http.Error(w, `{"message":"bad ciphertext"}`, 422)
				return
			}
			f.mu.Lock()
			into[r.PathValue("name")] = string(pt)
			f.mu.Unlock()
			w.WriteHeader(204)
		}
	}
	del := func(into map[string]string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			f.mu.Lock()
			delete(into, r.PathValue("name"))
			f.deleted = append(f.deleted, r.PathValue("name"))
			f.mu.Unlock()
			w.WriteHeader(204)
		}
	}
	authed := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer ghp_test" && r.Header.Get("Authorization") != "Bearer gho_user" {
				http.Error(w, `{"message":"Bad credentials"}`, 401)
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("GET /repos/acme/shop", authed(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"id": 42, "full_name": "acme/shop", "private": true})
	}))
	mux.HandleFunc("GET /repos/acme/shop/actions/secrets/public-key", authed(key))
	mux.HandleFunc("PUT /repos/acme/shop/actions/secrets/{name}", authed(put(f.repoSecrets)))
	mux.HandleFunc("DELETE /repos/acme/shop/actions/secrets/{name}", authed(del(f.repoSecrets)))
	mux.HandleFunc("PUT /repos/acme/shop/environments/{env}", authed(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.envCreated = append(f.envCreated, r.PathValue("env"))
		f.mu.Unlock()
		w.Write([]byte("{}"))
	}))
	mux.HandleFunc("GET /repositories/42/environments/{env}/secrets/public-key", authed(key))
	mux.HandleFunc("PUT /repositories/42/environments/{env}/secrets/{name}", authed(put(f.envSecrets)))
	// OAuth
	mux.HandleFunc("POST /login/oauth/access_token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.Form.Get("client_secret") != "csecret" {
			json.NewEncoder(w).Encode(map[string]string{"error": "incorrect_client_credentials"})
			return
		}
		if r.Form.Get("code") != "good-code" || r.Form.Get("client_secret") != "csecret" {
			json.NewEncoder(w).Encode(map[string]string{"error": "bad_verification_code", "error_description": "The code passed is incorrect or expired."})
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"access_token": "gho_user"})
	})
	mux.HandleFunc("GET /user", authed(func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(f.profile) }))
	mux.HandleFunc("GET /user/emails", authed(func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(f.emails) }))
	f.srv = httptest.NewServer(f.wrap(mux))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeGitHub) get(m map[string]string, k string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := m[k]
	return v, ok
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if cond() {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestGitHubActionsSync(t *testing.T) {
	gh := newFakeGitHub(t)
	c := newTestWith(t, func(cfg *Config) { cfg.GitHubAPI = gh.srv.URL; cfg.SyncDelay = 50 * time.Millisecond })
	startSync(t, appOf(c))
	alice := c.signup("alice@x.io", "")
	c.expect(201, alice, "POST", "/api/orgs", map[string]any{"name": "Acme"})
	c.expect(201, alice, "POST", "/api/orgs/acme/projects", map[string]any{"name": "shop", "services": []map[string]string{{"name": "api", "path": "apps/api"}}})
	base := "/api/orgs/acme/projects/shop"
	c.expect(200, alice, "PUT", base+"/secrets", map[string]any{"env": "production", "set": map[string]string{"SHARED": "s1", "DB": "shared-db", "GITHUB_BAD": "x"}})
	c.expect(200, alice, "PUT", base+"/secrets", map[string]any{"env": "production", "service": "api", "set": map[string]string{"DB": "api-db", "KEEP": "k"}})
	gh.repoSecrets["UNRELATED"] = "never-touch" // something envx did not create

	// connecting with a bad token is refused with GitHub's message; the token never comes back
	c.expect(400, alice, "PUT", base+"/github", map[string]any{"repo": "acme/shop", "token": "nope"})
	c.expect(400, alice, "PUT", base+"/github", map[string]any{"repo": "../../etc", "token": "ghp_test"})
	c.expect(200, alice, "PUT", base+"/github", map[string]any{"repo": "acme/shop", "token": "ghp_test"})
	st := c.expect(200, alice, "GET", base+"/github", nil)
	if b, _ := json.Marshal(st); strings.Contains(string(b), "ghp_test") {
		t.Fatal("token leaked through API")
	}

	// two targets: repo secrets for api, and a GitHub environment for the shared scope
	tgt := c.expect(201, alice, "POST", base+"/github/targets", map[string]any{"env": "production", "service": "api"})["id"].(string)
	c.expect(201, alice, "POST", base+"/github/targets", map[string]any{"env": "production", "github_environment": "production", "prefix": "APP_"})
	c.expect(400, alice, "POST", base+"/github/targets", map[string]any{"env": "production", "prefix": "bad prefix!"})

	if n := c.expect(202, alice, "POST", base+"/github/sync", map[string]any{})["queued"]; n != 2.0 {
		t.Fatalf("queued %v", n)
	}
	waitFor(t, "both targets", func() bool { return statesOf(c, alice, base) == "ok ok" })
	if v, _ := gh.get(gh.repoSecrets, "DB"); v != "api-db" { // service value overrides shared, and GitHub could decrypt it
		t.Fatalf("DB = %q", v)
	}
	if v, _ := gh.get(gh.repoSecrets, "SHARED"); v != "s1" { // inherited shared value
		t.Fatalf("SHARED = %q", v)
	}
	if _, ok := gh.get(gh.repoSecrets, "GITHUB_BAD"); ok {
		t.Fatal("GITHUB_* names are reserved and must be skipped")
	}
	if v, _ := gh.get(gh.envSecrets, "APP_DB"); v != "shared-db" { // env target uses shared scope + prefix
		t.Fatalf("APP_DB = %q", v)
	}
	if len(gh.envCreated) == 0 {
		t.Fatal("GitHub environment was not ensured")
	}

	// auto-sync: update + delete propagate without clicking anything
	c.expect(200, alice, "PUT", base+"/secrets", map[string]any{"env": "production", "service": "api", "set": map[string]string{"DB": "api-db-2"}, "delete": []string{"KEEP"}})
	waitFor(t, "auto sync", func() bool {
		v, _ := gh.get(gh.repoSecrets, "DB")
		_, kept := gh.get(gh.repoSecrets, "KEEP")
		return v == "api-db-2" && !kept
	})
	if v, ok := gh.get(gh.repoSecrets, "UNRELATED"); !ok || v != "never-touch" {
		t.Fatal("envx deleted a secret it did not create")
	}

	// a non-admin member cannot configure or trigger sync
	inv := c.expect(201, alice, "POST", "/api/orgs/acme/invites", map[string]any{"email": "bob@x.io", "role": "member"})["link"].(string)
	bob := c.signup("bob@x.io", inv[strings.LastIndex(inv, "/")+1:])
	c.expect(403, bob, "POST", base+"/github/sync", map[string]any{})
	c.expect(403, bob, "GET", base+"/github", nil)

	// purge on target removal deletes only what envx created
	c.expect(200, alice, "DELETE", base+"/github/targets/"+tgt+"?purge=1", nil)
	if _, ok := gh.get(gh.repoSecrets, "DB"); ok {
		t.Fatal("purge did not remove synced secret")
	}
	if _, ok := gh.get(gh.repoSecrets, "UNRELATED"); !ok {
		t.Fatal("purge removed an unrelated secret")
	}
}

// ---------- login ----------

func newNoRedirect() *http.Client {
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// githubLogin drives start → callback and returns the callback response.
func githubLogin(t *testing.T, c *tc, code, invite string) *http.Response {
	t.Helper()
	return githubVisit(t, c, "/api/auth/github/start?invite="+url.QueryEscape(invite), code)
}

func githubVisit(t *testing.T, c *tc, start, code string, session ...string) *http.Response {
	t.Helper()
	hc := newNoRedirect()
	first, _ := http.NewRequest("GET", c.ts.URL+start, nil)
	for _, s := range session {
		first.AddCookie(&http.Cookie{Name: cookieName, Value: s})
	}
	resp, err := hc.Do(first)
	if err != nil {
		t.Fatal(err)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	state := loc.Query().Get("state")
	if resp.StatusCode != 302 || state == "" || loc.Query().Get("client_id") != "cid" {
		t.Fatalf("bad authorize redirect: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	req, _ := http.NewRequest("GET", c.ts.URL+"/api/auth/github/callback?code="+code+"&state="+state, nil)
	for _, ck := range resp.Cookies() {
		req.AddCookie(ck)
	}
	out, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func sessionCookie(r *http.Response) *http.Cookie {
	for _, c := range r.Cookies() {
		if c.Name == cookieName && c.Value != "" {
			return c
		}
	}
	return nil
}

func meWithCookie(t *testing.T, c *tc, ck *http.Cookie) (int, map[string]any) {
	req, _ := http.NewRequest("GET", c.ts.URL+"/api/me", nil)
	req.AddCookie(ck)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestGitHubLogin(t *testing.T) {
	gh := newFakeGitHub(t)
	c := newTestWith(t, func(cfg *Config) {
		cfg.GitHubURL, cfg.GitHubAPI = gh.srv.URL, gh.srv.URL
		cfg.GitHubClientID, cfg.GitHubClientSecret = "cid", "csecret"
	})
	if cfgOut := c.expect(200, "", "GET", "/api/config", nil); cfgOut["github"] != true {
		t.Fatal("config should advertise github login")
	}

	// first user becomes the admin account
	r := githubLogin(t, c, "good-code", "")
	ck := sessionCookie(r)
	if r.StatusCode != 302 || ck == nil || r.Header.Get("Location") != "/#/" {
		t.Fatalf("login failed: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if code, me := meWithCookie(t, c, ck); code != 200 || me["user"].(map[string]any)["email"] != "octo@example.com" {
		t.Fatalf("me: %d %v", code, me)
	}
	// same GitHub id logs in again, even if the email changed
	gh.emails = []map[string]any{{"email": "new@example.com", "verified": true, "primary": true}}
	if r := githubLogin(t, c, "good-code", ""); sessionCookie(r) == nil {
		t.Fatal("returning user should log in via identity link")
	}

	// bad code, tampered state
	if r := githubLogin(t, c, "bad", ""); sessionCookie(r) != nil || !strings.Contains(r.Header.Get("Location"), "error=") {
		t.Fatal("bad code must not log in")
	}
	hc := newNoRedirect()
	forged, _ := hc.Get(c.ts.URL + "/api/auth/github/callback?code=good-code&state=forged")
	if sessionCookie(forged) != nil {
		t.Fatal("callback without our state cookie must fail")
	}

	// a different GitHub user cannot self-register on an invite-only server
	gh.profile = map[string]any{"id": 2002, "login": "stranger", "name": "S"}
	gh.emails = []map[string]any{{"email": "stranger@example.com", "verified": true, "primary": true}}
	if r := githubLogin(t, c, "good-code", ""); sessionCookie(r) != nil {
		t.Fatal("uninvited GitHub signup must be refused")
	}

	// existing password account is linked ONLY through a verified email
	password := c.signup2(sessionTokenFor(t, c, "octo@example.com"), "carol@example.com")
	gh.profile = map[string]any{"id": 3003, "login": "carol-gh", "name": "Carol"}
	gh.emails = []map[string]any{{"email": "carol@example.com", "verified": false, "primary": true}}
	if r := githubLogin(t, c, "good-code", ""); sessionCookie(r) != nil {
		t.Fatal("an UNVERIFIED matching email must never take over an account")
	}
	gh.emails = []map[string]any{{"email": "carol@example.com", "verified": true, "primary": true}}
	// Even a verified address isn't enough: whoever has the mailbox today may not own this account, and whoever
	// typed the address at sign-up may not own the mailbox. The account's own password decides.
	if r := githubLogin(t, c, "good-code", ""); sessionCookie(r) != nil || !strings.Contains(r.Header.Get("Location"), "already+exists") {
		t.Fatalf("a matching address must not open a password account: %s", r.Header.Get("Location"))
	}
	asBrowser(c, password)
	start := c.expect(200, password, "POST", "/api/me/identities/github", nil)["url"].(string)
	if r, _ := newNoRedirect().Get(c.ts.URL + start); !strings.Contains(r.Header.Get("Location"), "error=") {
		t.Fatal("somebody else could use the link and connect their GitHub account to this one")
	}
	if r := githubVisit(t, c, start, "good-code", password); r.Header.Get("Location") != "/#/account" {
		t.Fatalf("connecting GitHub while signed in: %s", r.Header.Get("Location"))
	}
	if ck := sessionCookie(githubLogin(t, c, "good-code", "")); ck == nil {
		t.Fatal("a connected GitHub account should sign in")
	} else if _, me := meWithCookie(t, c, ck); me["user"].(map[string]any)["email"] != "carol@example.com" {
		t.Fatalf("connected to the wrong account: %v", me)
	}
	c.expect(200, password, "DELETE", "/api/me/identities/github", nil)
	if r := githubLogin(t, c, "good-code", ""); sessionCookie(r) != nil {
		t.Fatal("GitHub still signs in after it was disconnected")
	}

	// invited GitHub user can join
	adminTok := sessionTokenFor(t, c, "octo@example.com")
	c.expect(201, adminTok, "POST", "/api/orgs", map[string]any{"name": "Team"})
	link := c.expect(201, adminTok, "POST", "/api/orgs/team/invites", map[string]any{"email": "dave@example.com"})["link"].(string)
	gh.profile = map[string]any{"id": 4004, "login": "dave", "name": "Dave"}
	gh.emails = []map[string]any{{"email": "dave@example.com", "verified": true, "primary": true}}
	if r := githubLogin(t, c, "good-code", link[strings.LastIndex(link, "/")+1:]); sessionCookie(r) == nil {
		t.Fatal("invited GitHub user should be able to join")
	}
	// GitHub-only accounts can't be password-guessed
	c.expect(401, "", "POST", "/api/auth/login", map[string]any{"email": "dave@example.com", "password": "!"})
}

// sessionTokenFor mints a CLI token for an existing user straight from the DB (test helper).
func sessionTokenFor(t *testing.T, c *tc, email string) string {
	t.Helper()
	// password-less GitHub accounts have no password, so use the DB-free path: reset via direct insert
	app := appOf(c)
	var uid string
	if err := app.db.QueryRow(`SELECT id FROM users WHERE email=?`, email).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	tok := newToken("envxc")
	app.db.Exec(`INSERT INTO tokens(id,hash,kind,name,user_id,created_at,expires_at) VALUES(?,?,?,?,?,?,?)`, newID(), hashToken(tok), "cli", "t", uid, now(), now()+3600)
	return tok
}

func TestCLIBrowserLogin(t *testing.T) {
	c := newTest(t)
	alice := c.signup("alice@x.io", "")
	start := c.expect(200, "", "POST", "/api/auth/cli/start", map[string]any{"device": "laptop"})
	secret, userCode := start["code"].(string), start["user_code"].(string)
	if len(userCode) != 9 || userCode[4] != '-' {
		t.Fatalf("user code format: %q", userCode)
	}
	c.expect(202, "", "POST", "/api/auth/cli/poll", map[string]any{"code": secret})
	c.expect(401, "", "POST", "/api/auth/cli/approve", map[string]any{"user_code": userCode}) // must be signed in
	if strings.Contains(start["url"].(string), userCode) {
		t.Fatal("the code must be typed, not carried by a link somebody else could send")
	}
	c.expect(403, alice, "POST", "/api/auth/cli/approve", map[string]any{"user_code": userCode}) // a terminal can't approve another one
	asBrowser(c, alice)
	c.expect(404, alice, "POST", "/api/auth/cli/approve", map[string]any{"user_code": "ZZZZ-ZZZZ"})
	if i := c.expect(200, alice, "GET", "/api/auth/cli/info?code="+strings.ReplaceAll(userCode, "-", ""), nil); i["device"] != "laptop" || i["ip"] == "" {
		t.Fatal(i)
	}
	c.expect(200, alice, "POST", "/api/auth/cli/approve", map[string]any{"user_code": strings.ToLower(userCode)})
	got := c.expect(200, "", "POST", "/api/auth/cli/poll", map[string]any{"code": secret})
	c.expect(200, got["token"].(string), "GET", "/api/me", nil)
	c.expect(410, "", "POST", "/api/auth/cli/poll", map[string]any{"code": secret}) // one-time
}
