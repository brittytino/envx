package server

import (
	"fmt"
	"strings"
	"testing"
)

func TestActivityNumbers(t *testing.T) {
	c := newTest(t)
	maya := c.signup("maya@acme.com", "")
	leo := c.signup2(maya, "leo@acme.com")
	c.expect(201, maya, "POST", "/api/orgs", map[string]any{"name": "Acme"})
	app := testApps[c.ts]
	var org, uid string
	app.db.QueryRow(`SELECT id FROM orgs WHERE slug='acme'`).Scan(&org)
	app.db.QueryRow(`SELECT id FROM users WHERE email='maya@acme.com'`).Scan(&uid)
	app.db.Exec(`DELETE FROM audit WHERE org_id=?`, org)
	put := func(daysAgo int, action, actor, id string) {
		t.Helper()
		if _, err := app.db.Exec(`INSERT INTO audit(org_id,project,actor,actor_id,action,target,at,reads) VALUES(?,?,?,?,?,?,?,?)`,
			org, "shop", actor, id, action, "x", now()-int64(daysAgo)*day, readActions[action]); err != nil {
			t.Fatal(err)
		}
	}
	get := func() (map[string]any, map[string][2]int) {
		t.Helper()
		d := c.expect(200, maya, "GET", "/api/orgs/acme/activity?days=7", nil)
		k := map[string][2]int{}
		for _, x := range d["kinds"].([]any) {
			m := x.(map[string]any)
			k[m["kind"].(string)] = [2]int{int(m["now"].(float64)), int(m["before"].(float64))}
		}
		return d, k
	}
	put(9, "secrets.update", "maya@acme.com", uid)
	if d, _ := get(); d["compare"] != false {
		t.Fatal("a comparison needs a full period before this one")
	}
	app.db.Exec(`DELETE FROM audit WHERE org_id=?`, org)
	put(40, "org.create", "maya@acme.com", uid)
	put(9, "secrets.update", "maya@acme.com", uid)
	put(2, "secrets.update", "maya@acme.com", uid)
	put(2, "secrets.pull", "token:ci", "token:1") // reads are counted elsewhere, once
	put(1, "change.approve", "maya@acme.com", uid)
	put(1, "member.invite", "maya@acme.com", uid)
	put(0, "token.create", "maya@acme.com", uid)
	put(0, "hosting.sync", "envx", "")
	put(0, "env.create", "maya@acme.com", uid)
	put(0, "user.login.failed", "leo@acme.com", "u2")
	app.db.Exec(`INSERT INTO usage_daily(org_id,project_id,env_id,day,kind,who,n) VALUES(?,'p','e',?,'pull','machine',5),(?,'p','e',?,'view','human',2),(?,'p','e',?,'change','human',9)`, org, now()/day, org, now()/day-8, org, now()/day)

	d, k := get()
	want := map[string][2]int{"reads": {5, 2}, "changes": {1, 1}, "approvals": {1, 0}, "people": {1, 0}, "signins": {1, 0}, "tokens": {1, 0}, "connections": {1, 0}, "setup": {1, 0}}
	if fmt.Sprint(k) != fmt.Sprint(want) {
		t.Fatalf("kinds: %v\nwant:  %v", k, want)
	}
	if d["compare"] != true || d["failed"] != 1.0 || d["active"] != 1.0 {
		t.Fatalf("totals: %v", d)
	}
	if p := d["people"].([]any); len(p) != 1 || p[0].(map[string]any)["n"] != 5.0 {
		t.Fatalf("a failed sign-in may be somebody else, and envx is no person: %v", p)
	}
	if days := d["daily"].([]any); len(days) != 7 || days[6].(map[string]any)["machine"] != 6.0 || days[6].(map[string]any)["human"] != 3.0 {
		t.Fatalf("daily: %v", days)
	}

	// The log's filter follows the same rule as the numbers.
	for kind, n := range want {
		to := now() - 7*day
		got := c.expect(200, maya, "GET", fmt.Sprintf("/api/orgs/acme/audit?kind=%s&from=%d", kind, to), nil)["events"].([]any)
		if kind == "reads" {
			n[0] = 1
		}
		if len(got) != n[0] {
			t.Errorf("log of %s: %d events, want %d", kind, len(got), n[0])
		}
	}
	c.expect(400, maya, "GET", "/api/orgs/acme/audit?kind=nope", nil)
	if code, _ := c.do(leo, "GET", "/api/orgs/acme/activity", nil); code != 404 && code != 403 {
		t.Fatalf("a stranger sees the numbers: %d", code)
	}
}

func TestTwoFactorReminderGoesOutOnceAWeek(t *testing.T) {
	c := newTest(t)
	maya := c.signup("maya@acme.com", "")
	c.expect(201, maya, "POST", "/api/orgs", map[string]any{"name": "Acme"})
	if d := c.expect(400, maya, "POST", "/api/orgs/acme/remind-2fa", nil); !strings.Contains(d["error"].(string), "e-mail") {
		t.Fatalf("without e-mail: %v", d)
	}
	mails := make(chan string, 4)
	mail := fakeMail(t, mails)
	c = newTestWith(t, func(cfg *Config) { cfg.SMTPURL, cfg.SMTPFrom, cfg.PublicURL = mail, "envx@x.io", "https://env.x.io" })
	maya = c.signup("maya@acme.com", "")
	c.expect(201, maya, "POST", "/api/orgs", map[string]any{"name": "Acme"})
	if n := c.expect(200, maya, "POST", "/api/orgs/acme/remind-2fa", nil)["sent"]; n != 1.0 {
		t.Fatalf("sent %v", n)
	}
	if m := <-mails; !strings.Contains(m, "authenticator") || !strings.Contains(m, "Acme") {
		t.Fatalf("mail: %s", m)
	}
	c.expect(429, maya, "POST", "/api/orgs/acme/remind-2fa", nil)
}
