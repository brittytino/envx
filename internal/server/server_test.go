package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

type tc struct {
	t  *testing.T
	ts *httptest.Server
}

func newTest(t *testing.T) *tc { return newTestWith(t, nil) }

func newTestWith(t *testing.T, mut func(*Config)) *tc {
	t.Helper()
	ui := fstest.MapFS{"index.html": {Data: []byte("ok")}}
	cfg := Config{DataDir: t.TempDir(), Signup: "invite"}
	if mut != nil {
		mut(&cfg)
	}
	app, h, err := New(cfg, ui)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	testApps[ts] = app
	return &tc{t, ts}
}

func (c *tc) do(token, method, path string, body any) (int, map[string]any) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.ts.URL+path, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var out map[string]any
	json.Unmarshal(b, &out)
	return resp.StatusCode, out
}

func (c *tc) signup(email, invite string) string {
	code, out := c.do("", "POST", "/api/auth/signup", map[string]any{"email": email, "password": "correct-horse-battery", "client": "cli", "invite": invite})
	if code != 201 {
		c.t.Fatalf("signup %s: %d %v", email, code, out)
	}
	return out["token"].(string)
}

func (c *tc) expect(want int, token, method, path string, body any) map[string]any {
	c.t.Helper()
	code, out := c.do(token, method, path, body)
	if code != want {
		c.t.Fatalf("%s %s = %d, want %d (%v)", method, path, code, want, out)
	}
	return out
}

func TestPermissionsAndTokens(t *testing.T) {
	c := newTest(t)
	alice := c.signup("alice@x.io", "")
	c.expect(403, "", "POST", "/api/auth/signup", map[string]any{"email": "eve@x.io", "password": "correct-horse-battery"}) // invite-only

	c.expect(201, alice, "POST", "/api/orgs", map[string]any{"name": "Acme"})
	inv := c.expect(201, alice, "POST", "/api/orgs/acme/invites", map[string]any{"email": "bob@x.io", "role": "member"})
	link := inv["link"].(string)
	bob := c.signup("bob@x.io", link[strings.LastIndex(link, "/")+1:])

	c.expect(201, alice, "POST", "/api/orgs/acme/projects", map[string]any{"name": "shop", "services": []map[string]string{{"name": "api", "path": "apps/api"}, {"name": "web", "path": "apps/web"}}})
	p := "/api/orgs/acme/projects/shop/secrets"
	c.expect(200, alice, "PUT", p, map[string]any{"env": "production", "service": "api", "set": map[string]string{"DB": "prod-secret"}})
	c.expect(200, alice, "PUT", p, map[string]any{"env": "production", "set": map[string]string{"SHARED": "s", "DB": "shared-db"}})
	c.expect(200, alice, "PUT", p, map[string]any{"env": "development", "service": "api", "set": map[string]string{"DB": "dev"}})

	// service overrides shared; shared still inherited
	got := c.expect(200, alice, "GET", p+"/export?env=production&service=api&format=json", nil)
	if got["DB"] != "prod-secret" || got["SHARED"] != "s" {
		t.Fatalf("resolution wrong: %v", got)
	}
	// unchanged re-push creates no new version
	res := c.expect(200, alice, "PUT", p, map[string]any{"env": "production", "service": "api", "set": map[string]string{"DB": "prod-secret"}})
	if res["unchanged"].(float64) != 1 {
		t.Fatalf("expected unchanged=1, got %v", res)
	}

	// member: dev ok, prod denied for read and write
	c.expect(200, bob, "GET", p+"/export?env=development&service=api&format=json", nil)
	c.expect(403, bob, "GET", p+"/export?env=production&service=api&format=json", nil)
	c.expect(403, bob, "PUT", p, map[string]any{"env": "production", "set": map[string]string{"X": "1"}})
	c.expect(403, bob, "POST", "/api/orgs/acme/projects/shop/tokens", map[string]any{"name": "x"})
	// outsiders get 404, not 403 (no existence leak)
	eve := c.signup2(alice, "eve@x.io")
	c.expect(404, eve, "GET", "/api/orgs/acme/projects/shop", nil)

	// scoped service token
	tok := c.expect(201, alice, "POST", "/api/orgs/acme/projects/shop/tokens", map[string]any{"name": "ci", "env": "production", "service": "api"})["token"].(string)
	c.expect(200, tok, "GET", p+"/export?env=production&service=api&format=json", nil)
	c.expect(403, tok, "GET", p+"/export?env=development&service=api&format=json", nil)
	c.expect(403, tok, "GET", p+"/export?env=production&service=web&format=json", nil)
	c.expect(403, tok, "PUT", p, map[string]any{"env": "production", "service": "api", "set": map[string]string{"A": "b"}})
	c.expect(403, tok, "GET", "/api/orgs/acme/projects/shop", nil)

	// history + rollback
	c.expect(200, alice, "PUT", p, map[string]any{"env": "development", "service": "api", "set": map[string]string{"DB": "dev2"}})
	c.expect(200, alice, "POST", p+"/rollback", map[string]any{"env": "development", "service": "api", "key": "DB", "version": 1})
	got = c.expect(200, alice, "GET", p+"/export?env=development&service=api&format=json", nil)
	if got["DB"] != "dev" {
		t.Fatalf("rollback failed: %v", got)
	}
}

// signup2 creates an unrelated user using an invite to a throwaway org so signup is allowed.
func (c *tc) signup2(adminToken, email string) string {
	c.expect(201, adminToken, "POST", "/api/orgs", map[string]any{"name": "Other"})
	inv := c.expect(201, adminToken, "POST", "/api/orgs/other/invites", map[string]any{"email": email})
	link := inv["link"].(string)
	return c.signup(email, link[strings.LastIndex(link, "/")+1:])
}

func TestCiphertextAtRest(t *testing.T) {
	dir := t.TempDir()
	ui := fstest.MapFS{"index.html": {Data: []byte("ok")}}
	app, h, err := New(Config{DataDir: dir, Signup: "invite"}, ui)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	defer ts.Close()
	c := &tc{t, ts}
	alice := c.signup("a@x.io", "")
	c.expect(201, alice, "POST", "/api/orgs/"+firstOrg(t, c, alice)+"/projects", map[string]any{"name": "p"})
	c.expect(200, alice, "PUT", "/api/orgs/"+firstOrg(t, c, alice)+"/projects/p/secrets", map[string]any{"env": "development", "set": map[string]string{"K": "PLAINTEXT-NEEDLE"}})
	var blob []byte
	if err := app.db.QueryRow(`SELECT value FROM secrets`).Scan(&blob); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, []byte("PLAINTEXT-NEEDLE")) {
		t.Fatal("secret stored in plaintext")
	}
}

func firstOrg(t *testing.T, c *tc, tok string) string {
	_, me := c.do(tok, "GET", "/api/me", nil)
	return me["orgs"].([]any)[0].(map[string]any)["slug"].(string)
}

// appOf returns the App behind a test server (set by newTestWith).
var testApps = map[*httptest.Server]*App{}

func appOf(c *tc) *App { return testApps[c.ts] }
