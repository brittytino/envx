package server

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"
)

func guideOf(c *tc, tok string) (map[string]bool, float64) {
	g := c.expect(200, tok, "GET", "/api/admin/guide", nil)
	out := map[string]bool{}
	for _, s := range list(g, "steps") {
		out[s["id"].(string)] = s["done"].(bool)
	}
	return out, g["left"].(float64)
}

func nextMail(t *testing.T, mails <-chan string) string {
	t.Helper()
	select {
	case m := <-mails:
		return m
	case <-time.After(3 * time.Second):
		t.Fatal("no mail came")
		return ""
	}
}

func TestSetUpInTheWebApp(t *testing.T) {
	mails := make(chan string, 20)
	addr, _ := url.Parse(fakeMail(t, mails))
	gh := newFakeGitHub(t)
	c := newTestWith(t, func(cfg *Config) {
		cfg.PublicURL, cfg.GitHubURL, cfg.GitHubAPI = "https://env.x.io", gh.srv.URL, gh.srv.URL
	})
	admin := asBrowser(c, c.signup("a@x.io", ""))
	if g, left := guideOf(c, admin); !g["https"] || g["mail"] || g["org"] || left != 6 {
		t.Fatal(g, left)
	}
	c.expect(201, admin, "POST", "/api/orgs", map[string]any{"name": "Acme"})

	// e-mail: without it an invitation is a link to copy
	if inv := c.expect(201, admin, "POST", "/api/orgs/acme/invites", map[string]any{"email": "b@x.io", "role": "member"}); inv["link"] == nil {
		t.Fatal(inv)
	}
	port := map[string]any{"host": "127.0.0.1", "port": json.Number(addr.Port()), "from": "envx@x.io"}
	with := func(kv ...any) map[string]any {
		m := map[string]any{}
		for k, v := range port {
			m[k] = v
		}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	for _, bad := range []map[string]any{with("host", ""), with("host", "smtp://x"), with("from", "nobody"), with("from", "a@x.io\r\nBcc: z@x.io"), with("port", 70000), with("user", "u")} {
		c.expect(400, admin, "PUT", "/api/admin/mail", bad)
	}
	c.expect(200, admin, "POST", "/api/admin/mail/test", port)
	if m := nextMail(t, mails); !strings.Contains(m, "To: <a@x.io>") || !strings.Contains(m, "Date: ") {
		t.Fatal(m)
	}
	if c.expect(200, admin, "GET", "/api/admin/mail", nil)["enabled"] != false {
		t.Fatal("a test must not save anything")
	}
	if e := c.expect(400, admin, "POST", "/api/admin/mail/test", with("port", 1)); !strings.Contains(e["error"].(string), "didn't work") {
		t.Fatal(e)
	}
	c.expect(200, admin, "PUT", "/api/admin/mail", port)
	inv := c.expect(201, admin, "POST", "/api/orgs/acme/invites", map[string]any{"email": "b@x.io", "role": "viewer"})
	m := nextMail(t, mails)
	if inv["link"] != nil || inv["emailed"] != true || !strings.Contains(m, "a viewer") || !strings.Contains(m, "https://env.x.io/#/join/") {
		t.Fatal(inv, m)
	}
	tok := strings.Fields(m[strings.Index(m, "#/join/")+7:])[0]
	member := asBrowser(c, c.signup("b@x.io", tok))

	// a stored password never comes back, and never goes to another server
	c.expect(200, admin, "PUT", "/api/admin/mail", map[string]any{"host": "smtp.gmail.com", "user": "a@x.io", "password": "abcd efgh ijkl mnop", "from": "a@x.io"})
	got := c.expect(200, admin, "GET", "/api/admin/mail", nil)
	if b, _ := json.Marshal(got); strings.Contains(string(b), "mnop") || got["has_password"] != true || got["port"] != 587.0 {
		t.Fatal(got)
	}
	if conf, _, _ := appOf(c).mailSettings(); conf.Password != "abcdefghijklmnop" {
		t.Fatal("Google's spaces: ", conf.Password)
	}
	c.expect(200, admin, "PUT", "/api/admin/mail", map[string]any{"host": "smtp.gmail.com", "user": "a@x.io", "from": "other@x.io"})
	c.expect(400, admin, "PUT", "/api/admin/mail", map[string]any{"host": "evil.example", "user": "a@x.io", "from": "a@x.io"})
	c.expect(400, admin, "POST", "/api/admin/mail/test", map[string]any{"host": "evil.example", "user": "a@x.io", "from": "a@x.io"})

	// GitHub sign-in
	g := c.expect(200, admin, "GET", "/api/admin/github", nil)
	if g["callback_url"] != "https://env.x.io/api/auth/github/callback" || g["enabled"] != false {
		t.Fatal(g)
	}
	if e := c.expect(400, admin, "PUT", "/api/admin/github", map[string]any{"client_id": "cid", "client_secret": "typo"}); !strings.Contains(e["error"].(string), "secret") {
		t.Fatal(e)
	}
	if c.expect(200, "", "GET", "/api/config", nil)["github"] == true {
		t.Fatal("a wrong secret was saved")
	}
	c.expect(200, admin, "PUT", "/api/admin/github", map[string]any{"client_id": "cid", "client_secret": "csecret"})
	if b, _ := json.Marshal(c.expect(200, admin, "GET", "/api/admin/github", nil)); strings.Contains(string(b), "csecret") {
		t.Fatalf("%s", b)
	}
	if v := c.expect(200, "", "GET", "/api/config", nil); v["github"] != true {
		t.Fatal(v)
	}
	if done, _ := guideOf(c, admin); !done["mail"] || !done["signin"] || !done["org"] || !done["people"] || done["project"] {
		t.Fatal(done)
	}
	c.expect(200, admin, "POST", "/api/admin/guide/hide", nil)
	if c.expect(200, admin, "GET", "/api/admin/guide", nil)["hidden"] != true {
		t.Fatal("still there")
	}
	c.expect(200, admin, "DELETE", "/api/admin/github", nil)
	c.expect(200, admin, "DELETE", "/api/admin/mail", nil)

	// only whoever runs the server
	for _, x := range [][2]string{{"GET", "guide"}, {"GET", "mail"}, {"PUT", "mail"}, {"DELETE", "mail"}, {"POST", "mail/test"}, {"GET", "github"}, {"PUT", "github"}, {"DELETE", "github"}} {
		c.expect(403, member, x[0], "/api/admin/"+x[1], map[string]any{})
	}
}

func TestEnvironmentWinsOverSettings(t *testing.T) {
	c := newTestWith(t, func(cfg *Config) {
		cfg.PublicURL, cfg.SMTPURL, cfg.SMTPFrom, cfg.GitHubClientID, cfg.GitHubClientSecret = "https://env.x.io", "smtps://u:pw@mail.x.io", "e@x.io", "id", "s"
	})
	a := asBrowser(c, c.signup("a@x.io", ""))
	if m := c.expect(200, a, "GET", "/api/admin/mail", nil); m["source"] != "environment" || m["port"] != 465.0 {
		t.Fatal(m)
	}
	c.expect(409, a, "PUT", "/api/admin/mail", map[string]any{"host": "x.io", "from": "a@x.io"})
	c.expect(409, a, "PUT", "/api/admin/github", map[string]any{"client_id": "x", "client_secret": "y"})
	c.expect(409, a, "DELETE", "/api/admin/github", nil)
}
