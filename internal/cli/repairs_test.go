package cli

import (
	"regexp"
	"strings"
	"testing"
)

// What a member, who can't open main, can still do before a release.
func TestClosedMain(t *testing.T) {
	w := newWorld(t)
	w.ok("set", "A=secret-a", "B=secret-b")
	w.ok("promote", "dev", "stage")
	w.ok("set", "A=live-a", "-e", "main", "--yes")
	owner := w.token()
	m := w.as(w.join(owner, "dev@x.io", "member"))

	r := m.runIn("", "", "diff", "stage", "main")
	if r.code != 0 {
		t.Fatal(r)
	}
	has(t, r.out, "only in stage", "B")
	has(t, r.err, "you can't open main", "names and not the values")
	hasNot(t, r.out+r.err, "secret-", "live-a")

	m.bad("can't tell which values are different", "promote", "stage", "main", "--changed")
	m.bad("", "promote", "stage", "main", "--yes") // nobody approves changes here, so a member can't send one
	w.join(owner, "boss@x.io", "admin")
	w.api(owner, "PUT", "/api/orgs/team/policy", map[string]any{"main_approval": true})
	out := m.ok("promote", "stage", "main", "--yes")
	has(t, out, "propose B")
	hasNot(t, out, "propose A")
	w.bad("needs a terminal", "promote", "dev", "main", "B", "--ask", "--yes")
}

// Listing names isn't reading values, so nobody is written down as having seen them.
func TestListIsNotReading(t *testing.T) {
	w := newWorld(t)
	w.ok("set", "A=secret-a")
	reads := func() int {
		return len(w.api(w.token(), "GET", "/api/orgs/team/audit?action=secrets.view", nil)["events"].([]any))
	}
	before := reads()
	hasNot(t, w.ok("ls"), "secret-a")
	w.ok("meta", "A")
	if n := reads(); n != before {
		t.Fatalf("%d reads became %d", before, n)
	}
	has(t, w.ok("ls", "--reveal"), "secret-a")
	if reads() == before {
		t.Fatal("reading wasn't logged")
	}
}

func TestSetRandom(t *testing.T) {
	w := newWorld(t)
	out := w.ok("set", "JWT_SECRET", "OTHER", "--random")
	a, b := w.ok("get", "JWT_SECRET"), w.ok("get", "OTHER")
	if !regexp.MustCompile(`^[\w-]{43}\n$`).MatchString(a) || a == b {
		t.Fatalf("%q %q", a, b)
	}
	hasNot(t, out, strings.TrimSpace(a))
	w.bad("nothing to do", "set", "A=1", "--random")
}

func TestInitSaysWhatItLeftOut(t *testing.T) {
	w := newWorld(t)
	w.write(".env", "A=1\n")
	w.write(".envrc", "export X=1\n")
	w.write(".env.test", "T=1\n")
	r := w.runIn("", "", "init", "--org", "team", "--project", "shop", "--scan", "--yes")
	has(t, r.out+r.err, ".envrc", ".env.test")
}
