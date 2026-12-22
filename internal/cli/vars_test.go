package cli

import (
	"os"
	"strings"
	"testing"
)

func TestEveryDay(t *testing.T) {
	w := newWorld(t)
	has(t, w.ok("set", "A=1", "DB=postgres://u:p@h/db", "--note", "the shop's", "--rotate", "90"), "2 added", "team/shop · dev · shared")
	has(t, w.ok("ls"), "A", "DB", "the shop's", "••••")
	hasNot(t, w.ok("ls"), "postgres://")
	has(t, w.ok("ls", "--reveal"), "postgres://u:p@h/db")
	hasNot(t, w.ok("ls", "--json"), "postgres://", `"value"`)
	if l := parseJSON[[]map[string]any](t, w.ok("ls", "--json", "--reveal")); len(l) != 2 || l[1]["value"] != "postgres://u:p@h/db" || l[1]["rotate_days"] != 90.0 {
		t.Fatal(l)
	}
	if s := w.ok("get", "DB"); s != "postgres://u:p@h/db\n" {
		t.Fatalf("%q", s)
	}
	has(t, w.ok("meta", "DB"), "the shop's", "every 90 days")
	has(t, w.ok("meta", "DB", "--rotate", "0", "--note", ""), "note      none", "no reminder")
	w.bad("not set", "get", "NOPE")
	w.bad("not set", "meta", "NOPE")

	// a service inherits the shared ones
	has(t, w.okIn("apps/api", "set", "PORT=1", "A=2"), "· api")
	if s := w.okIn("apps/api", "get", "A"); s != "2\n" {
		t.Fatalf("%q", s)
	}
	if s := w.okIn("apps/api", "get", "A", "-s", "shared"); s != "1\n" {
		t.Fatalf("%q", s)
	}
	has(t, w.ok("services"), "api", "apps/api")
	has(t, w.ok("services", "add", "Web App", "apps/web"), "web-app")
	has(t, w.read(".envx.json"), `"web-app": "apps/web"`)
	w.bad("outside", "services", "add", "x", "../y")

	// flags stand anywhere, and mistakes are explained
	w.ok("-h")
	has(t, w.ok("set", "-h"), "envx set KEY[=VALUE]", "--rotate")
	if r := w.bad("unknown flag: -nope", "ls", "--nope"); r.code != 2 {
		t.Fatal(r)
	}
	if r := w.bad("unknown command", "nonsense"); r.code != 2 {
		t.Fatal(r)
	}
	has(t, w.ok("diff", "dev", "stage"), "only in dev", "A", "DB")
	w.ok("promote", "dev", "stage", "A")
	has(t, w.ok("diff", "dev", "stage", "--json"), `"key": "DB"`)
	w.ok("unset", "A", "-e", "stage")
	has(t, w.ok("whoami"), "owner@x.io", "team")
	has(t, w.ok("orgs"), "team", "owner", "your own workspace")
	has(t, w.ok("projects"), "team/shop", "2 services", "4 variables")
}

func TestSetReadsStandardInput(t *testing.T) {
	w := newWorld(t)
	key := "-----BEGIN KEY-----\nabc\"$x\n-----END KEY-----"
	r := w.runIn("", key+"\n", "set", "PEM")
	if r.code != 0 || strings.Contains(r.err, "Value for") {
		t.Fatal(r)
	}
	if s := w.ok("get", "PEM"); s != key+"\n" {
		t.Fatalf("%q", s)
	}
	w.bad("nothing arrived", "set", "EMPTY")
	w.bad("only one value", "set", "A", "B")
	w.ok("set", "EMPTY=")
	// a value typed in the wrong place isn't repeated
	for _, args := range [][]string{{"set", "sk-live-123"}, {"set", "1K=sk-live-123"}, {"unset", "sk-live-123"}, {"get", "sk-live-123"}} {
		r := w.bad("variable name", args...)
		hasNot(t, r.err+r.out, "sk-live-123")
	}
	w.write(".env", "OK=1\nMIIE/secret==\n")
	hasNot(t, w.bad("line 2", "push").err, "MIIE")
}

func TestHistory(t *testing.T) {
	w := newWorld(t)
	w.ok("set", "K=first")
	w.ok("set", "K=second")
	h := w.ok("history", "K")
	has(t, h, "v2", "v1", "owner@x.io", "update", "create")
	hasNot(t, h, "first", "second")
	hasNot(t, w.ok("history", "K", "--json"), "first")
	has(t, w.ok("history", "K", "--reveal"), "first", "second")
	has(t, w.ok("rollback", "K", "v1"), "1 updated")
	if s := w.ok("get", "K"); s != "first\n" {
		t.Fatal(s)
	}
	has(t, w.okIn("apps/api", "history", "K"), "v3", "shared")
	r := w.runIn("apps/api", "", "rollback", "K", "1")
	if r.code != 1 || !strings.Contains(r.err, "-s shared") {
		t.Fatal(r)
	}
	w.ok("unset", "K")
	has(t, w.ok("history", "K"), "v4", "delete")
	w.ok("rollback", "K", "3")
	w.bad("never set", "history", "NOPE")
	w.bad("version not found", "rollback", "K", "99")
	w.bad("a version is a number", "rollback", "K", "x")
}

func TestPushKeepsTheScope(t *testing.T) {
	w := newWorld(t)
	w.ok("set", "SHARED=s", "URL=http://${SHARED}")
	w.okIn("apps/api", "set", "PORT=1", "REF=${SHARED}:${PORT}")
	w.okIn("apps/api", "pull")
	has(t, w.read("apps/api/.env"), "SHARED=s", "PORT=1", "REF=s:1", "URL=http://s")
	// unchanged: neither the shared variables nor expanded references are copied into the service
	r := w.runIn("apps/api", "", "push")
	has(t, r.out, "0 added, 0 updated, 0 deleted, 2 unchanged")
	has(t, r.err, "2 shared variables unchanged")
	w.write("apps/api/.env", w.read("apps/api/.env")+"NEW=1\n")
	has(t, w.okIn("apps/api", "push", "--replace"), "1 added", "0 deleted")
	has(t, w.ok("ls", "-s", "api"), "REF", "shared")
	if l := parseJSON[[]map[string]any](t, w.ok("ls", "-s", "api", "--json", "--reveal")); len(l) != 5 {
		t.Fatal(l)
	}
	if s := w.okIn("apps/api", "ls", "--reveal"); !strings.Contains(s, "${SHARED}:${PORT}") {
		t.Fatal(s)
	}
	w.write("empty.env", "# nothing\n")
	w.bad("would delete everything", "push", "empty.env", "--replace")
	w.bad("no file", "push", "missing.env")
}

func TestApproval(t *testing.T) {
	w := newWorld(t)
	owner := w.token()
	w.ok("set", "K=1", "-e", "main")
	admin := w.as(w.join(owner, "admin@x.io", "admin"))
	member := w.as(w.join(owner, "member@x.io", "member"))
	w.api(owner, "PATCH", "/api/orgs/team/projects/shop/envs/main", map[string]any{"approval": true})

	has(t, admin.ok("set", "K=2", "NEW=x", "-e", "main", "--note", "the new one", "--reason", "leaked"), "Sent for approval")
	id := parseJSON[[]map[string]any](t, w.ok("changes", "--json"))[0]["id"].(string)
	has(t, w.ok("approvals"), id, "set K, NEW", "leaked", "Changes")
	has(t, admin.ok("approvals"), "Nothing waits for you", "Yours", id)
	hasNot(t, w.ok("changes", "show", id), "=", "••••••••2")
	has(t, w.ok("changes", "show", id), "change", "add", "Why: leaked")
	has(t, w.ok("changes", "show", id, "--reveal"), "was 1")
	hasNot(t, w.ok("changes", "show", id, "--json"), `"2"`)
	admin.bad("someone else has to approve", "changes", "approve", id)
	has(t, w.ok("changes", "approve", id), "Approved")
	if s := w.ok("get", "K", "-e", "main"); s != "2\n" {
		t.Fatal(s)
	}
	has(t, w.ok("changes"), "No changes are waiting")
	has(t, w.ok("changes", "list", "--all"), "approved")

	// stale: somebody changed it meanwhile
	member.ok("set", "K=3", "-e", "main")
	admin.ok("set", "K=4", "-e", "main")
	l := parseJSON[[]map[string]any](t, w.ok("changes", "--json"))
	first, second := l[1]["id"].(string), l[0]["id"].(string)
	if l[0]["created_by"] == "member@x.io" {
		first, second = second, first
	}
	w.ok("changes", "approve", second)
	w.bad("--force", "changes", "approve", first)
	has(t, w.ok("changes", "reject", first, "--note", "no longer needed"), "Rejected")

	// a push asks only for what is new
	admin.ok("pull", "-e", "main")
	w.write(".env", w.read(".env")+"MORE=1\n")
	admin.ok("push", "-e", "main")
	if s := parseJSON[[]map[string]any](t, w.ok("changes", "--json"))[0]["summary"]; s != "set MORE" {
		t.Fatal(s)
	}
}

func TestAccess(t *testing.T) {
	w := newWorld(t)
	w.ok("set", "K=1", "-e", "main")
	m := w.as(w.join(w.token(), "member@x.io", "member"))
	m.bad("you don't have access to the main environment", "get", "K", "-e", "main")
	m.bad("--reason", "access", "request")
	has(t, m.ok("access", "request", "--reason", "debugging", "--hours", "2"), "read access to main")
	id := parseJSON[[]map[string]any](t, w.ok("access", "--json"))[0]["id"].(string)
	has(t, w.ok("access"), id, "member@x.io", "shop/main", "debugging", "2h")
	has(t, w.ok("approvals"), "Access", id)
	m.bad("somebody else", "access", "approve", id)
	w.ok("access", "approve", id)
	if s := m.ok("get", "K", "-e", "main"); s != "1\n" {
		t.Fatal(s)
	}
	has(t, m.ok("access"), "active")
	w.ok("access", "revoke", id)
	m.bad("access", "get", "K", "-e", "main")
	has(t, w.ok("access"), "Nobody")
	has(t, w.ok("access", "list", "--all"), "revoked")
	m.bad("doesn't allow emergency", "access", "request", "--reason", "x", "--emergency")
}

func TestTokens(t *testing.T) {
	w := newWorld(t)
	w.ok("set", "K=1", "-e", "main")
	r := w.runIn("apps/api", "", "token", "create", "--name", "ci", "-e", "main", "--expires", "90", "--ips", "127.0.0.1, 10.0.0.0/8")
	tok := strings.TrimSpace(r.out)
	if r.code != 0 || !strings.HasPrefix(tok, "envxt_") || strings.Contains(r.err, tok) {
		t.Fatal(r)
	}
	r = w.runIn("", "", "token", "create", "--name", "ci")
	has(t, r.err, "never expires", "every environment")
	has(t, w.ok("token"), "ci", "main · every service", "10.0.0.0/8", "never expires")
	l := parseJSON[[]map[string]any](t, w.ok("token", "list", "--json"))
	w.bad("2 of them are called", "token", "revoke", "ci")
	for _, x := range l {
		if x["env"] == "" {
			w.ok("token", "revoke", x["id"].(string))
		}
	}
	ci := w.as("")
	ci.env = []string{"ENVX_TOKEN=" + tok, "ENVX_SERVER=" + w.ts.URL, "CI=true"}
	if s := ci.ok("get", "K", "-e", "main"); s != "1\n" {
		t.Fatal(s)
	}
	ci.bad("not a person", "whoami")
	has(t, ci.ok("doctor", "-e", "main"), "ENVX_TOKEN is a project's token", "1 variable")
	w.ok("token", "revoke", "ci")
	hasNot(t, ci.bad("ENVX_TOKEN. It may have been revoked", "get", "K", "-e", "main").err, tok)
	w.bad("no token", "token", "revoke", "ci")
	w.bad("--name", "token", "create")
	w.bad("number of days", "token", "create", "--name", "x", "--expires", "soon")
}

func TestOrganization(t *testing.T) {
	w := newWorld(t)
	has(t, w.ok("invite", "ana@x.io", "--role", "viewer"), w.ts.URL+"/#/join/")
	has(t, w.ok("members"), "owner@x.io", "ana@x.io", "TWO-FACTOR")
	if l := parseJSON[[]map[string]any](t, w.ok("members", "--json")); len(l) != 1 || l[0]["role"] != "owner" {
		t.Fatal(l)
	}
	w.ok("set", "K=1")
	w.ok("set", "K=2")
	a := w.ok("audit", "--since", "7d", "--action", "secrets.update")
	has(t, a, "secrets.update", "owner@x.io", "1 changed: ~K")
	hasNot(t, a, "project.create")
	if l := parseJSON[[]map[string]any](t, w.ok("audit", "--json", "--limit", "2")); len(l) != 2 {
		t.Fatal(l)
	}
	all := parseJSON[[]map[string]any](t, w.ok("audit", "--json", "--limit", "0"))
	if len(all) < 5 || all[len(all)-1]["action"] != "org.create" {
		t.Fatal(all)
	}
	has(t, w.ok("audit", "--actor", "nobody@x.io"), "Nothing matches")
	w.bad("not a time", "audit", "--since", "soon")
	w.bad("in the future", "audit", "--since", "2999-01-01")
	has(t, w.ok("open", "-e", "stage"), w.ts.URL+"/#/o/team/p/shop/stage")
	m := w.as(w.join(w.token(), "member@x.io", "member"))
	m.bad("permission", "audit")
	hasNot(t, m.ok("members"), "TWO-FACTOR")
}

func TestScan(t *testing.T) {
	w := newWorld(t)
	w.ok("set", "KEY=sk_live_9f8e7d6c5b4a", "PEM=-----BEGIN-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END-----")
	has(t, w.ok("scan"), "No leaks found (2 values checked)")
	w.write("config.js", "x = 'sk_live_9f8e7d6c5b4a'\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n")
	r := w.runIn("", "", "scan")
	if r.code != 1 {
		t.Fatal(r)
	}
	has(t, r.out, "config.js:1", "KEY (dev)", "config.js:2", "PEM (dev)", "2 leaks")
	hasNot(t, r.out, "sk_live")
}

func TestInitScanAsMember(t *testing.T) {
	w := newWorld(t)
	owner := w.token()
	m := w.as(w.join(owner, "member@x.io", "member"))
	os.Remove(w.repo + "/.envx.json")
	w.write(".env", "A=1\nNODE_OPTIONS=--inspect\n")
	w.write(".env.production", "A=main\n")
	w.write("apps/api/.env", "PORT=1\n")
	w.write("apps/api/.env.production", "PORT=80\n")
	w.write("apps/web/.env", "URL=x\n")
	w.write("apps/bad/.env", "oops\n")
	r := m.runIn("", "", "init", "--create", "--scan", "--yes", "--server", w.ts.URL, "--org", "team", "--project", "shop")
	if r.code != 1 { // one file is broken
		t.Fatal(r)
	}
	has(t, r.out, "Imported 3 variables", ".env.production: main is closed to you", "apps/api/.env.production: main is closed to you",
		"apps/bad/.env: line 1: expected KEY=VALUE", "An admin can upload those files", "Next steps")
	has(t, r.err, "left out NODE_OPTIONS")
	has(t, w.read(".envx.json"), `"api": "apps/api"`, `"web": "apps/web"`, w.ts.URL)
	if s := w.okIn("apps/api", "get", "PORT"); s != "1\n" {
		t.Fatal(s)
	}
	if s := w.okIn("apps/web", "get", "URL"); s != "x\n" {
		t.Fatal(s)
	}
	// where main needs approval, a member's file becomes a request
	w.api(w.token(), "PATCH", "/api/orgs/team/projects/shop/envs/main", map[string]any{"approval": false})
	w.join(owner, "admin@x.io", "admin")
	w.api(w.token(), "PATCH", "/api/orgs/team/projects/shop/envs/main", map[string]any{"approval": true})
	os.Remove(w.repo + "/apps/bad/.env")
	out := m.ok("init", "--scan", "--yes")
	has(t, out, "needs approval", "Sent 2 variables for approval", ".env.production: sent for approval")

	// somebody new to envx starts from nothing
	os.Remove(w.repo + "/.envx.json")
	has(t, m.ok("init", "--create", "--server", w.ts.URL, "--org", "team", "--project", "new"), "Created project team/new")
	has(t, m.ok("ls"), "team/new")
	os.Remove(w.repo + "/.envx.json")
	m.bad("add --create", "init", "--org", "team", "--project", "other")
	m.bad("Add --org with one of", "init", "--project", "other")
	// without --yes nothing is uploaded, and nobody waits for an answer
	has(t, m.ok("init", "--create", "--scan", "--org", "team", "--project", "third"), "Nothing uploaded")
}
