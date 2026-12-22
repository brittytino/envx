package server

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeHost is Heroku and Render in one, as far as envx needs them.
type fakeHost struct {
	sync.Mutex
	srv     *httptest.Server
	vars    map[string]string
	sets    int
	deploys int
	token   string
	bad     string // a name it refuses
	down    bool
}

func newFakeHost(t *testing.T) *fakeHost {
	f := &fakeHost{vars: map[string]string{}, token: "tok-secret"}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.Lock()
		defer f.Unlock()
		b, _ := io.ReadAll(r.Body)
		if f.down {
			w.WriteHeader(502)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+f.token {
			w.WriteHeader(401)
			return
		}
		key := r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:]
		switch {
		case r.URL.Path == "/apps/shop/config-vars":
			var in map[string]*string
			json.Unmarshal(b, &in)
			if _, ok := in[f.bad]; ok {
				w.WriteHeader(422)
				io.WriteString(w, `{"message":"no good: `+*in[f.bad]+`"}`)
				return
			}
			if len(in) > 0 {
				f.sets++
			}
			for k, v := range in {
				if v == nil {
					delete(f.vars, k)
				} else {
					f.vars[k] = *v
				}
			}
			json.NewEncoder(w).Encode(f.vars)
		case strings.HasSuffix(r.URL.Path, "/deploys"):
			f.deploys++
		case r.Method == "GET" && key == "env-vars":
			l := []any{}
			for k := range f.vars {
				l = append(l, map[string]any{"cursor": k, "envVar": map[string]string{"key": k}})
			}
			json.NewEncoder(w).Encode(l)
		case r.Method == "GET":
			io.WriteString(w, `{"name":"api"}`)
		case r.Method == "PUT":
			var in struct{ Value string }
			json.Unmarshal(b, &in)
			f.vars[key] = in.Value
			f.sets++
		case r.Method == "DELETE":
			delete(f.vars, key)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeHost) has(m map[string]string) func() bool {
	return func() bool { f.Lock(); defer f.Unlock(); return maps.Equal(f.vars, m) }
}

func (f *fakeHost) do(fn func()) { f.Lock(); defer f.Unlock(); fn() }

func hostedShop(t *testing.T) (*tc, *fakeHost, string, string) {
	f := newFakeHost(t)
	mails := make(chan string, 20)
	addr := fakeMail(t, mails)
	c := newTestWith(t, func(cfg *Config) {
		cfg.HostingAPI = map[string]string{"heroku": f.srv.URL, "render": f.srv.URL}
		cfg.SyncDelay = time.Millisecond
		cfg.SMTPURL, cfg.SMTPFrom, cfg.PublicURL = addr, "envx@x.io", "https://env.x.io"
	})
	startSync(t, appOf(c))
	a := appOf(c)
	a.hosting.backoff = time.Millisecond
	done := make(chan struct{})
	go func() { a.hostingLoop(); close(done) }()
	t.Cleanup(func() { a.stop(); <-done })
	alice, p := shop(c)
	return c, f, alice, p
}

func hostRow(c *tc, tok, p string) map[string]any {
	for _, x := range list(c.expect(200, tok, "GET", p+"/hosting", nil), "connections") {
		for _, t := range x["targets"].([]any) {
			return t.(map[string]any)
		}
	}
	return map[string]any{}
}

func TestHostingSync(t *testing.T) {
	c, f, alice, p := hostedShop(t)
	f.vars["DB"] = "theirs"
	add := map[string]any{"provider": "heroku", "token": "wrong", "env": "dev", "service": "api", "place": map[string]string{"app": "shop"}}
	if e := c.expect(400, alice, "POST", p+"/hosting", add); !strings.Contains(e["error"].(string), "refused the token") {
		t.Fatal(e)
	}
	add["token"] = "tok-secret"
	got := c.expect(201, alice, "POST", p+"/hosting", add)
	id := got["id"].(string)
	c.expect(409, alice, "POST", p+"/hosting", map[string]any{"connection": got["connection"], "env": "dev", "service": "api", "place": map[string]string{"app": "shop"}})
	waitFor(t, "first copy", f.has(map[string]string{"DB": "theirs", "LOG": "debug", "KEY": "api-key-value"}))
	waitFor(t, "state", func() bool { return hostRow(c, alice, p)["state"] == "ok" })
	row := hostRow(c, alice, p)
	if s := row["skipped"].([]any); len(s) != 1 || s[0].(map[string]any)["key"] != "DB" || row["synced"] != 2.0 {
		t.Fatal(row)
	}
	if b, _ := json.Marshal(c.expect(200, alice, "GET", p+"/hosting", nil)); strings.Contains(string(b), "tok-secret") {
		t.Fatal("the token came back")
	}

	// a change arrives by itself, and only the change is sent
	f.do(func() { f.sets = 0 })
	c.expect(200, alice, "PUT", p+"/secrets", map[string]any{"env": "dev", "set": map[string]string{"LOG": "warn", "NEW": "${LOG}!"}})
	waitFor(t, "the change", f.has(map[string]string{"DB": "theirs", "LOG": "warn", "NEW": "warn!", "KEY": "api-key-value"}))
	c.expect(200, alice, "PUT", p+"/secrets", map[string]any{"env": "main", "set": map[string]string{"LOG": "never"}}) // another environment
	c.expect(200, alice, "PUT", p+"/secrets", map[string]any{"env": "dev", "delete": []string{"NEW"}})
	waitFor(t, "the deletion", f.has(map[string]string{"DB": "theirs", "LOG": "warn", "KEY": "api-key-value"}))

	// taking over needs a person
	c.expect(400, alice, "POST", p+"/hosting/targets/"+id+"/replace", map[string]any{"names": []string{"LOG"}})
	c.expect(202, alice, "POST", p+"/hosting/targets/"+id+"/replace", map[string]any{"names": []string{"DB"}})
	waitFor(t, "the takeover", f.has(map[string]string{"DB": "dev-db-password", "LOG": "warn", "KEY": "api-key-value"}))

	// something changed there: "send again" repairs it
	f.do(func() { f.vars["LOG"] = "tampered" })
	c.expect(202, alice, "POST", p+"/hosting/targets/"+id+"/sync", nil)
	waitFor(t, "the repair", f.has(map[string]string{"DB": "dev-db-password", "LOG": "warn", "KEY": "api-key-value"}))

	// one name that is refused doesn't hold up the others, and its value doesn't reach the log
	f.do(func() { f.bad = "BAD" })
	c.expect(200, alice, "PUT", p+"/secrets", map[string]any{"env": "dev", "set": map[string]string{"BAD": "sensitive-value", "FINE": "1"}})
	waitFor(t, "the others", f.has(map[string]string{"DB": "dev-db-password", "LOG": "warn", "KEY": "api-key-value", "FINE": "1"}))
	waitFor(t, "the error", func() bool { return hostRow(c, alice, p)["state"] == "error" })
	for _, path := range []string{p + "/hosting", "/api/orgs/acme/audit"} {
		if b, _ := json.Marshal(c.expect(200, alice, "GET", path, nil)); strings.Contains(string(b), "sensitive-value") || !strings.Contains(string(b), "no good") {
			t.Fatalf("%s: %s", path, b)
		}
	}
	f.do(func() { f.bad = "" })
	waitFor(t, "recovery", func() bool { return hostRow(c, alice, p)["state"] == "ok" })

	// the key of the project can be replaced
	c.expect(200, alice, "POST", p+"/rotate-key", nil)
	c.expect(200, alice, "PUT", p+"/secrets", map[string]any{"env": "dev", "set": map[string]string{"LOG": "after"}, "delete": []string{"BAD", "FINE"}})
	want := map[string]string{"DB": "dev-db-password", "LOG": "after", "KEY": "api-key-value"}
	waitFor(t, "sync with a new key", f.has(want))

	// who may do this
	bob := joins(c, alice, "bob@x.io", "member")
	c.expect(403, bob, "GET", p+"/hosting", nil)
	c.expect(403, bob, "POST", p+"/hosting", add)

	// leaving them there, or cleaning up
	c.expect(200, alice, "DELETE", p+"/hosting/targets/"+id, nil)
	if !f.has(want)() || len(list(c.expect(200, alice, "GET", p+"/hosting", nil), "connections")) != 0 {
		t.Fatal("disconnecting must leave the app alone and forget the token")
	}
	f.do(func() { clear(f.vars); f.vars["THEIRS"] = "1" })
	id = c.expect(201, alice, "POST", p+"/hosting", add)["id"].(string)
	waitFor(t, "second connection", func() bool { return hostRow(c, alice, p)["state"] == "ok" })
	c.expect(200, alice, "DELETE", p+"/hosting/targets/"+id+"?purge=1", nil)
	if !f.has(map[string]string{"THEIRS": "1"})() {
		t.Fatal(f.vars)
	}
}

func TestHostingDeploys(t *testing.T) {
	c, f, alice, p := hostedShop(t)
	c.expect(201, alice, "POST", p+"/hosting", map[string]any{"provider": "render", "token": "tok-secret", "env": "dev", "deploy": true, "place": map[string]string{"service": "srv-1"}})
	deploys := func(n int) func() bool { return func() bool { f.Lock(); defer f.Unlock(); return f.deploys == n } }
	waitFor(t, "the first deployment", deploys(1))
	waitFor(t, "state", func() bool { return hostRow(c, alice, p)["state"] == "ok" })
	c.expect(202, alice, "POST", p+"/hosting/targets/"+hostRow(c, alice, p)["id"].(string)+"/sync", nil)
	waitFor(t, "state", func() bool { return hostRow(c, alice, p)["state"] == "ok" })

	// the provider is away: envx says so once, and catches up
	f.do(func() { f.down = true })
	c.expect(200, alice, "PUT", p+"/secrets", map[string]any{"env": "dev", "set": map[string]string{"LOG": "1"}})
	waitFor(t, "the failure", func() bool { return hostRow(c, alice, p)["state"] == "error" })
	c.expect(200, alice, "PUT", p+"/secrets", map[string]any{"env": "dev", "set": map[string]string{"LOG": "2"}})
	f.do(func() { f.down = false })
	waitFor(t, "catching up", f.has(map[string]string{"DB": "dev-db-password", "LOG": "2"}))
	waitFor(t, "recovery", func() bool { return hostRow(c, alice, p)["state"] == "ok" })
	b, _ := json.Marshal(c.expect(200, alice, "GET", "/api/orgs/acme/audit", nil))
	if n := strings.Count(string(b), "hosting.sync.failed"); n != 1 {
		t.Fatal(n)
	}
	for _, path := range []string{"/api/orgs/acme/integrations", "/api/me", "/api/hosting/providers"} {
		c.expect(200, alice, "GET", path, nil)
	}
	// Vercel deploys only with a hook, and hooks must be public https addresses
	c.expect(400, alice, "POST", p+"/hosting", map[string]any{"provider": "vercel", "token": "t", "env": "dev", "deploy": true, "place": map[string]string{"project": "web", "target": "preview"}})
	c.expect(400, alice, "POST", p+"/hosting", map[string]any{"provider": "vercel", "token": "t", "env": "dev", "hook": "http://169.254.169.254/", "place": map[string]string{"project": "web", "target": "preview"}})

	// a project in the trash is left alone
	c.expect(200, alice, "DELETE", p, nil)
	time.Sleep(50 * time.Millisecond)
	if !f.has(map[string]string{"DB": "dev-db-password", "LOG": "2"})() {
		t.Fatal("deleting a project must not empty the running app")
	}
}

// What envx could not create stays free for people, and what can't be sent any more keeps its old value.
func TestHostingLeavesTheirsAlone(t *testing.T) {
	c, f, alice, p := hostedShop(t)
	f.bad = "BAD"
	add := map[string]any{"provider": "heroku", "token": "tok-secret", "env": "dev", "place": map[string]string{"app": "shop"}}
	long := strings.Repeat("0123456789abcdef", 25)
	c.expect(200, alice, "PUT", p+"/secrets", map[string]any{"env": "dev", "set": map[string]string{"BAD": long + "\n\"end\""}})
	id := c.expect(201, alice, "POST", p+"/hosting", add)["id"].(string)
	waitFor(t, "the refusal", func() bool { return hostRow(c, alice, p)["state"] == "error" })
	for _, path := range []string{p + "/hosting", "/api/orgs/acme/audit"} {
		if b, _ := json.Marshal(c.expect(200, alice, "GET", path, nil)); strings.Contains(string(b), "01234567") {
			t.Fatalf("%s shows a part of the value: %s", path, b)
		}
	}
	f.do(func() { f.bad = ""; f.vars["BAD"] = "made by hand" })
	c.expect(202, alice, "POST", p+"/hosting/targets/"+id+"/sync", nil)
	waitFor(t, "the next try", func() bool { return hostRow(c, alice, p)["state"] == "ok" })
	want := map[string]string{"BAD": "made by hand", "DB": "dev-db-password", "LOG": "debug"}
	if !f.has(want)() {
		t.Fatal("envx wrote over it")
	}
	c.expect(200, alice, "PUT", p+"/secrets", map[string]any{"env": "dev", "delete": []string{"BAD"}, "set": map[string]string{"DB": strings.Repeat("x", 33<<10), "LOG": "warn"}})
	want["LOG"] = "warn"
	waitFor(t, "the change", f.has(want))
	waitFor(t, "state", func() bool { return hostRow(c, alice, p)["state"] == "ok" })
	if !f.has(want)() {
		t.Fatal("a value that is too long took the working one away")
	}
	c.expect(200, alice, "DELETE", p+"/hosting/targets/"+id+"?purge=1", nil)
	if !f.has(map[string]string{"BAD": "made by hand"})() {
		t.Fatal("cleaning up took more than envx made")
	}
}
