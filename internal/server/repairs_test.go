package server

import (
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

// Nobody can lock themselves out of main: the rule needs a second person who can approve.
func TestApprovalNeedsTwo(t *testing.T) {
	c := newTest(t)
	alice, _ := shop(c)
	e := c.expect(400, alice, "PUT", "/api/orgs/acme/policy", map[string]any{"main_approval": true})
	if !strings.Contains(e["error"].(string), "only one admin") {
		t.Fatal(e)
	}
	joins(c, alice, "dev@x.io", "member")
	c.expect(400, alice, "PUT", "/api/orgs/acme/policy", map[string]any{"main_approval": true})
	joins(c, alice, "bob@x.io", "admin")
	c.expect(200, alice, "PUT", "/api/orgs/acme/policy", map[string]any{"main_approval": true})
}

func TestHostingAlert(t *testing.T) {
	for _, act := range []string{"hosting.sync.failed", "hosting.sync.recovered"} {
		if s := alertText(&event{Action: act, Target: "main/api", Detail: "Vercel: no"}); !strings.Contains(s, "main/api") || !strings.Contains(s, "Vercel: no") {
			t.Errorf("%s: %q", act, s)
		}
	}
}

func TestUnknownAddressGetsAPageWithAWayBack(t *testing.T) {
	_, h, err := New(Config{DataDir: t.TempDir()}, fstest.MapFS{"index.html": {Data: []byte("app")}, "lost.html": {Data: []byte("lost")}, "core.js": {Data: []byte("js")}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path, accept, want string
		code               int
	}{
		{"/", "text/html", "app", 200}, {"/core.js", "text/html", "js", 200}, {"/nope", "text/html,*/*", "lost", 404},
		{"/a/b/../../../etc/passwd", "text/html", "", 0}, {"/nope", "*/*", "404 page not found", 404}, {"/api/nope", "text/html", "error", 404},
	} {
		r := httptest.NewRequest("GET", c.path, nil)
		r.Header.Set("Accept", c.accept)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if c.code != 0 && (w.Code != c.code || !strings.Contains(w.Body.String(), c.want)) {
			t.Errorf("%s (%s): %d %q", c.path, c.accept, w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "root:") {
			t.Errorf("%s leaks a file", c.path)
		}
	}
}
