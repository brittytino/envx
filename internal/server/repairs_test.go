package server

import (
	"strings"
	"testing"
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
