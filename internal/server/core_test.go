package server

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// team is an organization with one person per role and a project "p".
type team struct {
	*tc
	owner, admin, member, viewer, guest string
	org, p                              string
}

func newTeam(t *testing.T) *team { return newTeamWith(t, nil) }

func newTeamWith(t *testing.T, mut func(*Config)) *team {
	c := &team{tc: newTestWith(t, mut), org: "/api/orgs/team", p: "/api/orgs/team/projects/p"}
	c.owner = c.signup("owner@x.io", "")
	c.expect(201, c.owner, "POST", "/api/orgs", map[string]any{"name": "Team"})
	c.expect(201, c.owner, "POST", c.org+"/projects", map[string]any{"name": "p", "services": []any{map[string]any{"name": "api", "path": "apps/api"}}})
	c.admin, c.member, c.viewer, c.guest = c.join("admin@x.io", "admin"), c.join("member@x.io", "member"), c.join("viewer@x.io", "viewer"), c.join("guest@x.io", "guest")
	return c
}

func (c *team) join(email, role string) string {
	c.t.Helper()
	l := c.expect(201, c.owner, "POST", c.org+"/invites", map[string]any{"email": email, "role": role, "link": true})["link"].(string)
	return c.signup(email, l[strings.LastIndex(l, "/")+1:])
}

func (c *team) id(email string) string {
	var id string
	if err := appOf(c.tc).db.QueryRow(`SELECT id FROM users WHERE email=?`, email).Scan(&id); err != nil {
		c.t.Fatal(err)
	}
	return id
}

func (c *team) put(want int, tok, env string, set map[string]string) map[string]any {
	c.t.Helper()
	return c.expect(want, tok, "PUT", c.p+"/secrets", map[string]any{"env": env, "set": set})
}

func (c *team) export(want int, tok, env string) map[string]any {
	c.t.Helper()
	return c.expect(want, tok, "GET", c.p+"/secrets/export?format=json&env="+env, nil)
}

func (c *team) policy(set map[string]any) {
	c.t.Helper()
	c.expect(200, c.owner, "PUT", c.org+"/policy", set)
}

func (c *team) log(q string) []map[string]any {
	c.t.Helper()
	var out []map[string]any
	for _, e := range c.expect(200, c.owner, "GET", c.org+"/audit?limit=500&"+q, nil)["events"].([]any) {
		out = append(out, e.(map[string]any))
	}
	return out
}

func list(m map[string]any, k string) []map[string]any {
	out := []map[string]any{}
	for _, x := range m[k].([]any) {
		out = append(out, x.(map[string]any))
	}
	return out
}

func TestProjectAccess(t *testing.T) {
	c := newTeam(t)
	c.put(200, c.owner, "dev", map[string]string{"K": "v"})
	names := func(tok string) (out []string) {
		for _, p := range list(c.expect(200, tok, "GET", c.org+"/projects", nil), "projects") {
			out = append(out, p["slug"].(string))
		}
		return
	}
	// a guest belongs to the organization but sees nothing until added
	if len(names(c.guest)) != 0 {
		t.Fatal("guest sees projects")
	}
	c.export(404, c.guest, "dev")
	if m := list(c.expect(200, c.guest, "GET", c.org, nil), "members"); len(m) != 1 {
		t.Fatal("guest sees the staff list", m)
	}
	c.expect(403, c.member, "PUT", c.p+"/access", map[string]any{"kind": "user", "id": c.id("guest@x.io"), "role": "admin"})
	c.expect(200, c.admin, "PUT", c.p+"/access", map[string]any{"kind": "user", "id": c.id("guest@x.io"), "role": "viewer"})
	c.export(200, c.guest, "dev")
	c.export(403, c.guest, "stage")
	c.put(403, c.guest, "dev", map[string]string{"K": "x"})

	// restricted: everybody else in the organization loses it, admins keep it
	c.expect(200, c.admin, "PUT", c.p+"/access", map[string]any{"restricted": true})
	c.export(404, c.member, "dev")
	if len(names(c.member)) != 0 || len(names(c.admin)) != 1 {
		t.Fatal("restricted project list")
	}
	// a group brings it back, with the group's role
	gid := c.expect(201, c.admin, "POST", c.org+"/groups", map[string]any{"name": "Backend", "members": []string{c.id("member@x.io")}})["id"].(string)
	c.expect(409, c.admin, "POST", c.org+"/groups", map[string]any{"name": "backend"})
	c.expect(200, c.admin, "PUT", c.p+"/access", map[string]any{"kind": "group", "id": gid, "role": "admin"})
	c.export(200, c.member, "main")
	c.expect(200, c.member, "GET", c.p+"/tokens", nil)   // project admin
	c.expect(403, c.member, "GET", c.org+"/tokens", nil) // but not organization admin
	report := list(list(c.expect(200, c.admin, "GET", c.org+"/access", nil), "projects")[0], "people")
	found := false
	for _, p := range report {
		if p["email"] == "member@x.io" {
			found = p["via"] == "group Backend" && p["role"] == "admin"
		}
		if p["email"] == "viewer@x.io" {
			t.Fatal("report lists somebody without access")
		}
	}
	if !found {
		t.Fatal("report doesn't explain the group", report)
	}
	c.expect(200, c.admin, "DELETE", c.org+"/groups/"+gid, nil)
	c.export(404, c.member, "dev")

	// people from outside can't be added
	c.expect(404, c.admin, "PUT", c.p+"/access", map[string]any{"kind": "user", "id": "nobody", "role": "viewer"})
	// whoever creates a project can run it
	c.expect(201, c.member, "POST", c.org+"/projects", map[string]any{"name": "mine"})
	c.expect(200, c.member, "GET", c.org+"/projects/mine/tokens", nil)
	c.policy(map[string]any{"project_create": "admin"})
	c.expect(403, c.member, "POST", c.org+"/projects", map[string]any{"name": "more"})
}

func TestTemporaryAccess(t *testing.T) {
	c := newTeam(t)
	c.put(200, c.owner, "main", map[string]string{"K": "v"})
	ask := func(want int, tok string, m map[string]any) map[string]any {
		t.Helper()
		m["env"] = "main"
		return c.expect(want, tok, "POST", c.p+"/grants", m)
	}
	ask(400, c.member, map[string]any{})                                      // why?
	ask(400, c.admin, map[string]any{"reason": "x"})                          // has it already
	ask(400, c.member, map[string]any{"reason": "x", "hours": 1000})          // too long
	ask(403, c.member, map[string]any{"reason": "outage", "emergency": true}) // not allowed here
	id := ask(201, c.member, map[string]any{"reason": "debugging", "hours": 2})["id"].(string)
	c.export(403, c.member, "main")
	c.expect(403, c.member, "POST", c.org+"/grants/"+id+"/approve", nil) // not your own
	c.expect(403, c.viewer, "POST", c.org+"/grants/"+id+"/approve", nil)
	if n := c.expect(200, c.admin, "GET", c.org+"/inbox", nil)["todo"].(float64); n != 1 {
		t.Fatal("inbox", n)
	}
	if n := c.expect(200, c.viewer, "GET", c.org+"/inbox", nil)["todo"].(float64); n != 0 {
		t.Fatal("viewer's inbox", n)
	}
	c.expect(200, c.admin, "POST", c.org+"/grants/"+id+"/approve", nil)
	c.expect(409, c.owner, "POST", c.org+"/grants/"+id+"/approve", nil)
	c.export(200, c.member, "main")
	c.put(403, c.member, "main", map[string]string{"K": "x"}) // read only
	appOf(c.tc).db.Exec(`UPDATE grants SET expires_at=?`, now()-1)
	c.export(403, c.member, "main") // checked at request time, not by a cleanup job

	id = ask(201, c.member, map[string]any{"reason": "fix", "level": "write"})["id"].(string)
	c.expect(200, c.owner, "POST", c.org+"/grants/"+id+"/approve", nil)
	c.put(200, c.member, "main", map[string]string{"K": "x"})
	c.expect(200, c.member, "POST", c.org+"/grants/"+id+"/revoke", nil) // give it back
	c.put(403, c.member, "main", map[string]string{"K": "y"})

	// emergency: allowed by policy, needs two-factor, lasts an hour, skips approval, and everybody hears about it
	c.policy(map[string]any{"emergency": true, "main_approval": true})
	if e := ask(403, c.member, map[string]any{"reason": "outage", "emergency": true, "level": "write"}); e["why"] != "need_2fa" {
		t.Fatal(e)
	}
	appOf(c.tc).db.Exec(`UPDATE tokens SET mfa=1 WHERE hash=?`, hashToken(c.member))
	c.put(202, c.member, "main", map[string]string{"K": "proposal"})
	ask(201, c.member, map[string]any{"reason": "outage", "emergency": true, "level": "write"})
	c.put(200, c.member, "main", map[string]string{"K": "fixed"})
	if len(c.log("action=access.emergency")) != 1 {
		t.Fatal("emergency access isn't in the log")
	}
	// but it is no licence to sign off somebody else's change
	other := c.put(202, c.admin, "main", map[string]string{"Z": "1"})["id"].(string)
	c.expect(403, c.member, "POST", c.p+"/changes/"+other+"/approve", nil)
}

func TestOffboarding(t *testing.T) {
	c := newTeam(t)
	c.put(200, c.owner, "main", map[string]string{"SEEN": "1", "CHANGED": "1"})
	tok := c.expect(201, c.admin, "POST", c.p+"/tokens", map[string]any{"name": "ci"})["token"].(string)
	link := c.expect(201, c.admin, "POST", c.org+"/invites", map[string]any{"email": "alt@evil.io", "role": "admin"})["link"].(string)
	invite := link[strings.LastIndex(link, "/")+1:]
	c.export(200, c.admin, "main")
	appOf(c.tc).db.Exec(`UPDATE secrets SET updated_at=updated_at-10; UPDATE reads SET last_at=last_at-5`)
	c.put(200, c.owner, "main", map[string]string{"CHANGED": "2", "LATER": "3"})

	uid := c.id("admin@x.io")
	seen := map[string]bool{}
	for _, x := range list(c.expect(200, c.owner, "GET", c.org+"/members/"+uid, nil), "seen") {
		seen[x["key"].(string)] = true
	}
	if !seen["SEEN"] || seen["CHANGED"] || seen["LATER"] {
		t.Fatal("exposure report", seen)
	}
	if e := c.expect(409, c.owner, "DELETE", c.org+"/members/"+uid, nil); e["why"] != "tokens" {
		t.Fatal("an admin with tokens left silently", e)
	}
	c.expect(200, c.owner, "DELETE", c.org+"/members/"+uid+"?tokens=revoke&flag=1", nil)
	c.export(401, tok, "main")
	c.expect(404, c.admin, "GET", c.org, nil)
	c.expect(404, "", "GET", "/api/invites/"+invite, nil) // the back door is shut
	if code, _ := c.do("", "POST", "/api/auth/signup", map[string]any{"email": "alt@evil.io", "password": "correct-horse-battery", "invite": invite}); code == 201 {
		t.Fatal("an invite from somebody who left still works")
	}
	for _, s := range list(c.expect(200, c.owner, "GET", c.p+"/secrets?env=main", nil), "secrets") {
		if (s["flagged"] != nil) != (s["key"] == "SEEN") {
			t.Fatal("flags", s)
		}
	}
	c.put(200, c.owner, "main", map[string]string{"SEEN": "new"}) // a new value clears the flag
	for _, s := range list(c.expect(200, c.owner, "GET", c.p+"/secrets?env=main", nil), "secrets") {
		if s["flagged"] != nil {
			t.Fatal("still flagged", s)
		}
	}
	// demoting an admin also cancels the invites they sent
	c.expect(200, c.owner, "PATCH", c.org+"/members/"+c.id("member@x.io"), map[string]any{"role": "admin"})
	l2 := c.expect(201, c.member, "POST", c.org+"/invites", map[string]any{"email": "z@x.io", "role": "admin"})["link"].(string)
	c.expect(200, c.owner, "PATCH", c.org+"/members/"+c.id("member@x.io"), map[string]any{"role": "viewer"})
	c.expect(404, "", "GET", "/api/invites/"+l2[strings.LastIndex(l2, "/")+1:], nil)
	// the last owner can't leave
	c.expect(400, c.owner, "DELETE", c.org+"/members/"+c.id("owner@x.io"), nil)
}

func TestApprovalCannotBeBypassed(t *testing.T) {
	c := newTeam(t)
	c.put(200, c.owner, "main", map[string]string{"DB": "good"})
	c.expect(200, c.admin, "PATCH", c.p+"/envs/main", map[string]any{"approval": true})
	c.put(202, c.admin, "main", map[string]string{"DB": "evil"})
	for _, x := range [][3]any{
		{"PATCH", c.p + "/envs/main", map[string]any{"approval": false}},
		{"PATCH", c.p + "/envs/main", map[string]any{"write_role": "member"}},
		{"DELETE", c.p + "/envs/main", nil}, {"DELETE", c.p + "/services/api", nil}, {"DELETE", c.p, nil},
	} {
		c.expect(403, c.admin, x[0].(string), x[1].(string), x[2])
	}
	c.policy(map[string]any{"main_approval": true, "strict_approval": true})
	c.expect(403, c.admin, "PUT", c.org+"/policy", map[string]any{"main_approval": false})
	c.expect(403, c.admin, "PUT", c.org+"/policy", map[string]any{"strict_approval": false})

	// strict: a second account made up by the requester doesn't count
	id := c.put(202, c.admin, "main", map[string]string{"DB": "evil"})["id"].(string)
	l := c.expect(201, c.admin, "POST", c.org+"/invites", map[string]any{"email": "ghost@x.io", "role": "admin"})["link"].(string)
	ghost := c.signup("ghost@x.io", l[strings.LastIndex(l, "/")+1:])
	c.expect(403, ghost, "POST", c.p+"/changes/"+id+"/approve", nil)
	appOf(c.tc).db.Exec(`UPDATE users SET email_verified=1`)
	c.expect(403, ghost, "POST", c.p+"/changes/"+id+"/approve", nil)
	c.expect(200, c.owner, "POST", c.p+"/changes/"+id+"/reject", map[string]any{"note": "no"})

	// approving an old request must not silently undo newer work
	c.policy(map[string]any{"strict_approval": false})
	id = c.put(202, c.admin, "main", map[string]string{"DB": "old idea"})["id"].(string)
	newer := c.put(202, c.owner, "main", map[string]string{"DB": "newer"})["id"].(string)
	c.expect(200, c.admin, "POST", c.p+"/changes/"+newer+"/approve", nil)
	view := c.expect(200, c.owner, "GET", c.p+"/changes/"+id, nil)
	if view["current"].(map[string]any)["DB"] != "newer" || len(view["stale"].([]any)) != 1 {
		t.Fatal(view)
	}
	if e := c.expect(409, c.owner, "POST", c.p+"/changes/"+id+"/approve", nil); e["why"] != "stale" {
		t.Fatal(e)
	}
	c.expect(200, c.owner, "POST", c.p+"/changes/"+id+"/approve", map[string]any{"force": true})
}

func TestNobodyReachesAboveTheirRole(t *testing.T) {
	c := newTeam(t)
	c.put(200, c.owner, "main", map[string]string{"DB": "top"})
	c.expect(200, c.owner, "PATCH", c.p+"/envs/main", map[string]any{"read_role": "owner", "write_role": "owner"})
	c.expect(403, c.admin, "PATCH", c.p+"/envs/main", map[string]any{"read_role": "viewer"})
	c.expect(403, c.admin, "POST", c.p+"/tokens", map[string]any{"name": "x", "env": "main"})
	c.expect(403, c.admin, "POST", c.p+"/tokens", map[string]any{"name": "x"}) // "any environment" includes main
	c.expect(403, c.admin, "PATCH", c.p+"/envs/dev", map[string]any{"read_role": "owner"})
	c.expect(403, c.admin, "DELETE", c.p, nil)
	c.expect(403, c.admin, "PATCH", c.org+"/members/"+c.id("member@x.io"), map[string]any{"role": "owner"})

	// may write, may not read: rolling back must not reveal the old value
	c.expect(200, c.owner, "PATCH", c.p+"/envs/stage", map[string]any{"read_role": "admin", "write_role": "member"})
	c.put(200, c.owner, "stage", map[string]string{"PIN": "1234"})
	c.expect(403, c.member, "POST", c.p+"/secrets/rollback", map[string]any{"env": "stage", "key": "PIN", "version": 1})
	for guess, body := range map[string]string{"1234": "right", "9999": "wrong"} {
		r := c.expect(200, c.member, "POST", c.p+"/secrets/import", map[string]any{"env": "stage", "content": "PIN=" + guess})
		if r["unchanged"].(float64) != 0 || r["skipped"].(float64) != 1 {
			t.Fatal("a guess was confirmed", body, r)
		}
	}
	// variables that make programs run code are for admins
	c.put(403, c.member, "dev", map[string]string{"NODE_OPTIONS": "--require ./x"})
	c.put(403, c.member, "dev", map[string]string{"bash_env": "$(id)"})
	c.put(200, c.admin, "dev", map[string]string{"NODE_OPTIONS": "--max-old-space-size=4096"})
}

func TestServiceTokenScopes(t *testing.T) {
	c := newTeam(t)
	c.put(200, c.owner, "dev", map[string]string{"SHARED": "1"})
	c.expect(200, c.owner, "PUT", c.p+"/secrets", map[string]any{"env": "dev", "service": "api", "set": map[string]string{"STRIPE": "sk"}})
	tok := func(m map[string]any) string {
		m["name"] = "t"
		return c.expect(201, c.owner, "POST", c.p+"/tokens", m)["token"].(string)
	}
	shared := tok(map[string]any{"env": "dev", "service": "shared"})
	c.expect(403, shared, "GET", c.p+"/secrets/export?env=dev&service=api", nil)
	if m := c.export(200, shared, "dev"); m["SHARED"] != "1" || m["STRIPE"] != nil {
		t.Fatal(m)
	}
	c.export(401, tok(map[string]any{"env": "dev", "allowed_ips": []string{"203.0.113.0/24"}}), "dev")
	c.export(200, tok(map[string]any{"env": "dev", "allowed_ips": []string{"127.0.0.0/8", "::1"}}), "dev")

	c.policy(map[string]any{"token_max_days": 30})
	c.expect(400, c.owner, "POST", c.p+"/tokens", map[string]any{"name": "x"})
	c.expect(400, c.owner, "POST", c.p+"/tokens", map[string]any{"name": "x", "expires_days": 31})
	old := tok(map[string]any{"env": "dev", "expires_days": 30})
	appOf(c.tc).db.Exec(`UPDATE tokens SET expires_at=? WHERE hash=?`, now()-5, hashToken(old))
	if e := c.export(401, old, "dev"); !strings.Contains(e["error"].(string), "expired on") {
		t.Fatal("an expired token should say so", e)
	}
	all := list(c.expect(200, c.admin, "GET", c.org+"/tokens", nil), "tokens")
	if len(all) != 4 {
		t.Fatal(all)
	}
	c.expect(404, c.admin, "DELETE", c.org+"/tokens/nope", nil)
	c.expect(200, c.admin, "DELETE", c.org+"/tokens/"+all[0]["id"].(string), nil)
	if l := c.log("action=token.revoke"); len(l) != 1 || l[0]["target"] != "t" {
		t.Fatal("revoking must be logged by name, once", l)
	}
}

func TestPolicies(t *testing.T) {
	c := newTeam(t)
	if e := c.expect(400, c.owner, "PUT", c.org+"/policy", map[string]any{"require_2fa": true}); !strings.Contains(e["error"].(string), "lock you out") {
		t.Fatal(e)
	}
	c.expect(400, c.owner, "PUT", c.org+"/policy", map[string]any{"allowed_ips": []string{"203.0.113.9"}})
	c.expect(400, c.owner, "PUT", c.org+"/policy", map[string]any{"allowed_ips": []string{"not an ip"}})
	c.expect(403, c.member, "PUT", c.org+"/policy", map[string]any{"cli_days": 1})
	c.policy(map[string]any{"allowed_ips": []string{"127.0.0.1", "::1"}, "email_domains": []string{"X.io"}, "cli_days": 7})
	c.expect(400, c.owner, "POST", c.org+"/invites", map[string]any{"email": "a@gmail.com"})
	db := appOf(c.tc).db
	db.Exec(`UPDATE tokens SET created_at=? WHERE hash=?`, now()-8*86400, hashToken(c.member))
	if e := c.export(403, c.member, "dev"); e["why"] != "session_old" {
		t.Fatal(e)
	}
	db.Exec(`UPDATE tokens SET mfa=1 WHERE hash=?`, hashToken(c.owner))
	c.policy(map[string]any{"require_2fa": true})
	if e := c.expect(403, c.admin, "GET", c.org, nil); e["why"] != "need_2fa" {
		t.Fatal(e)
	}
	c.expect(200, c.admin, "GET", "/api/me", nil) // their own account stays reachable, so they can turn it on
	db.Exec(`UPDATE orgs SET policy='{"allowed_ips":["203.0.113.0/24"]}' WHERE slug='team'`)
	if e := c.export(403, c.owner, "dev"); e["why"] != "ip" {
		t.Fatal(e)
	}
}

func TestAuditLog(t *testing.T) {
	c := newTeam(t)
	a := appOf(c.tc)
	if n := len(c.log("action=member.join")); n != 4 {
		t.Fatal("people who signed up through an invite aren't in the log:", n)
	}
	c.expect(401, "", "POST", "/api/auth/login", map[string]any{"email": "member@x.io", "password": "wrong"})
	if len(c.log("action=user.login.failed")) != 1 {
		t.Fatal("failed sign-ins are invisible")
	}
	// a long name can't push another change out of the log
	c.expect(400, c.member, "PUT", c.p+"/secrets", map[string]any{"env": "dev", "set": map[string]string{strings.Repeat("A", 700): "1"}})
	c.put(200, c.member, "dev", map[string]string{"IBAN": "good"})
	set := map[string]string{"IBAN": "evil"}
	for i := range 100 {
		set[fmt.Sprintf("AAAAAAAAAAAAAAAAAAAAAAAAA_%d", i)] = "x"
	}
	c.put(200, c.member, "dev", set)
	if d := c.log("action=secrets.update")[0]["detail"].(string); !strings.Contains(d, "1 changed") || !strings.Contains(d, "IBAN") || !strings.Contains(d, "100 added") {
		t.Fatal(d)
	}
	c.export(200, c.member, "dev")

	verify := func() bool { return c.expect(200, c.owner, "GET", c.org+"/audit/verify", nil)["ok"].(bool) }
	if !verify() {
		t.Fatal("a fresh log doesn't verify")
	}
	for name, q := range map[string][2]string{
		"edited":           {`UPDATE audit SET detail='nothing' WHERE id=(SELECT MAX(id) FROM audit WHERE action='secrets.update')`, `UPDATE audit SET detail=? WHERE id=(SELECT MAX(id) FROM audit WHERE action='secrets.update')`},
		"read event moved": {`UPDATE audit SET actor='x' WHERE action='secrets.pull'`, `UPDATE audit SET actor=? WHERE action='secrets.pull'`},
	} {
		var was string
		a.db.QueryRow(map[string]string{"edited": `SELECT detail FROM audit WHERE action='secrets.update' ORDER BY id DESC`, "read event moved": `SELECT actor FROM audit WHERE action='secrets.pull'`}[name]).Scan(&was)
		a.db.Exec(q[0])
		if verify() {
			t.Fatal("not noticed:", name)
		}
		a.db.Exec(q[1], was)
		if !verify() {
			t.Fatal("restoring the event should verify again:", name)
		}
	}
	// retention keeps the rest verifiable, one kind at a time
	a.db.Exec(`UPDATE audit SET at=at WHERE 0`)
	var org string
	a.db.QueryRow(`SELECT id FROM orgs WHERE slug='team'`).Scan(&org)
	if err := a.trimAudit(org, true, -1); err != nil { // everything that was only looked at
		t.Fatal(err)
	}
	if len(c.log("action=secrets.pull")) != 0 || len(c.log("action=secrets.update")) == 0 || !verify() {
		t.Fatal("trimming reads")
	}
	// exports
	for _, f := range []string{"csv", "jsonl"} {
		req, _ := http.NewRequest("GET", c.ts.URL+c.org+"/audit?format="+f, nil)
		req.Header.Set("Authorization", "Bearer "+c.owner)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || !strings.Contains(string(b), "member.join") {
			t.Fatal(f, resp.StatusCode, string(b[:min(len(b), 200)]))
		}
	}
	// no log, no variables
	a.db.Exec(`ALTER TABLE audit RENAME TO gone`)
	c.export(503, c.owner, "dev")
	c.put(500, c.owner, "dev", map[string]string{"UNLOGGED": "1"})
	a.db.Exec(`ALTER TABLE gone RENAME TO audit`)
	if c.export(200, c.owner, "dev")["UNLOGGED"] != nil {
		t.Fatal("a change went through without being logged")
	}
}

func TestLimiter(t *testing.T) {
	l := newLimiter()
	for range 10 {
		l.allow("victim", 10, time.Hour)
	}
	for i := range 30000 {
		l.allow(fmt.Sprint("noise", i), 10, time.Hour)
	}
	if l.allow("victim", 10, time.Hour) {
		t.Fatal("flooding the limiter forgave the victim's attacker")
	}
	if len(l.m) > 20001 {
		t.Fatal("unbounded", len(l.m))
	}
	if ipKey("2001:db8:1:2:aaaa::1") != ipKey("2001:db8:1:2:bbbb::9") || ipKey("10.0.0.1") == ipKey("10.0.0.2") {
		t.Fatal("ipKey")
	}
}

func TestOtherWebsitesCannotWrite(t *testing.T) {
	c := newTest(t)
	req, _ := http.NewRequest("POST", c.ts.URL+"/api/auth/login", strings.NewReader(`{"email":"a@x.io","password":"x"}`))
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatal(resp.StatusCode)
	}
}

func TestEnvironmentOrderAndServices(t *testing.T) {
	c := newTeam(t)
	order := func() string {
		out := []string{}
		for _, e := range list(c.expect(200, c.owner, "GET", c.p, nil), "envs") {
			out = append(out, e["slug"].(string))
		}
		return strings.Join(out, " ")
	}
	c.expect(201, c.owner, "POST", c.p+"/envs", map[string]any{"name": "qa"})
	if o := order(); o != "dev stage qa main" {
		t.Fatal(o)
	}
	c.expect(200, c.owner, "PATCH", c.p+"/envs/qa", map[string]any{"move": -1, "name": "QA team"})
	if o := order(); o != "dev qa stage main" {
		t.Fatal(o)
	}
	c.expect(201, c.owner, "POST", c.p+"/envs", map[string]any{"name": "canary", "after": "main"})
	if o := order(); o != "dev qa stage main canary" {
		t.Fatal(o)
	}
	for _, bad := range []string{"../other", "a/../../b", "C:/x", "/../x"} {
		c.expect(400, c.owner, "POST", c.p+"/services", map[string]any{"name": "x", "path": bad})
	}
	c.expect(400, c.owner, "POST", c.org+"/projects", map[string]any{"name": "q", "services": []any{map[string]any{"name": "shared"}}})
	c.expect(409, c.owner, "POST", c.org+"/projects", map[string]any{"name": "q", "services": []any{map[string]any{"name": "a"}, map[string]any{"name": "A"}}})
}

func TestOrganizationLifecycle(t *testing.T) {
	c := newTeam(t)
	c.expect(403, c.member, "PATCH", c.org, map[string]any{"name": "X"})
	c.expect(200, c.admin, "PATCH", c.org, map[string]any{"name": "Team Ltd\r\nBcc: x"})
	if n := c.expect(200, c.owner, "GET", c.org, nil)["org"].(map[string]any)["name"]; n != "Team Ltd  Bcc: x" {
		t.Fatalf("%q", n)
	}
	c.expect(403, c.admin, "DELETE", c.org, map[string]any{"confirm": "team"})
	c.expect(400, c.owner, "DELETE", c.org, map[string]any{"confirm": "x"})
	c.expect(409, c.owner, "DELETE", c.org, map[string]any{"confirm": "team"}) // still has a project
	c.expect(200, c.owner, "DELETE", c.p, nil)
	c.expect(200, c.owner, "DELETE", c.org, map[string]any{"confirm": "team"})
	c.expect(404, c.owner, "GET", c.org, nil)
	var n int
	appOf(c.tc).db.QueryRow(`SELECT (SELECT COUNT(*) FROM projects)+(SELECT COUNT(*) FROM secret_versions)+(SELECT COUNT(*) FROM usage_daily)`).Scan(&n)
	if n != 0 {
		t.Fatal("leftovers", n)
	}
}

func TestInviteBringsAccess(t *testing.T) {
	c := newTeam(t)
	c.expect(409, c.owner, "POST", c.org+"/invites", map[string]any{"email": "member@x.io", "role": "admin"})
	l := c.expect(201, c.owner, "POST", c.org+"/invites", map[string]any{"email": "contractor@y.io", "role": "guest", "projects": map[string]string{"p": "member"}})["link"].(string)
	tok := c.signup("contractor@y.io", l[strings.LastIndex(l, "/")+1:])
	c.put(200, tok, "dev", map[string]string{"A": "1"})
	c.export(403, tok, "main")
	out := c.expect(201, c.owner, "POST", c.org+"/invites", map[string]any{"emails": []string{"a@y.io", "b@y.io", "a@y.io"}})
	if len(list(out, "invites")) != 2 {
		t.Fatal(out)
	}
}
