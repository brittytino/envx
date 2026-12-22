package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// Each test here is a mistake that a review of v0.3 found before it was released.

func TestPolicyListsAreAudited(t *testing.T) {
	c := newTeam(t)
	c.policy(map[string]any{"allowed_ips": []string{"127.0.0.0/8"}, "email_domains": []string{"x.io"}})
	n := len(c.log("action=policy.update"))
	c.expect(200, c.admin, "PUT", c.org+"/policy", map[string]any{"allowed_ips": []string{"0.0.0.0/0"}, "email_domains": []string{"evil.io"}})
	l := c.log("action=policy.update")
	if len(l) != n+1 {
		t.Fatal("the allow-list was opened without a word in the log")
	}
	if d := l[0]["detail"].(string); !strings.Contains(d, "127.0.0.0/8") || !strings.Contains(d, "evil.io") {
		t.Fatal("the log doesn't say what changed:", d)
	}
}

func TestRotateAfterHistoryWasTrimmed(t *testing.T) {
	c := newTeam(t)
	c.policy(map[string]any{"main_approval": true})
	id := c.put(202, c.admin, "main", map[string]string{"K": "v1"})["id"].(string)
	c.expect(200, c.owner, "POST", c.p+"/changes/"+id+"/approve", nil)
	c.policy(map[string]any{"history_days": 1})
	a := appOf(c.tc)
	a.db.Exec(`UPDATE change_requests SET reviewed_at=reviewed_at-200000`)
	if err := a.trimHistory(); err != nil {
		t.Fatal(err)
	}
	c.expect(200, c.owner, "POST", c.p+"/rotate-key", nil)
	if e := c.export(200, c.owner, "main"); e["K"] != "v1" {
		t.Fatal(e)
	}
}

func TestOnlyOwnersLoosenHistoryAndEmergency(t *testing.T) {
	c := newTeam(t)
	put := func(want int, who string, k string, v any) {
		t.Helper()
		c.expect(want, who, "PUT", c.org+"/policy", map[string]any{k: v})
	}
	put(403, c.admin, "history_days", 1)
	put(403, c.admin, "emergency", true)
	put(200, c.owner, "history_days", 90)
	put(200, c.owner, "emergency", true)
	put(403, c.admin, "history_days", 30)
	put(200, c.admin, "rotate_days", 90) // the rest is still theirs
	put(200, c.admin, "history_days", 365)
	put(200, c.admin, "emergency", false)
}

func TestTerminalNeedsAFreshSignIn(t *testing.T) {
	c := newTeam(t)
	c.put(200, c.owner, "dev", map[string]string{"K": "v"})
	web := asBrowser(c.tc, c.member)
	st := c.expect(200, "", "POST", "/api/auth/cli/start", map[string]any{"device": "laptop"})
	ok := map[string]any{"user_code": st["user_code"]}
	age := func(s int64) {
		appOf(c.tc).db.Exec(`UPDATE tokens SET created_at=? WHERE hash=?`, now()-s, hashToken(web))
	}
	age(9 * 3600)
	if e := c.expect(403, web, "POST", "/api/auth/cli/approve", ok); e["why"] != "session_old" {
		t.Fatal(e)
	}
	age(0)
	c.expect(200, web, "POST", "/api/auth/cli/approve", ok) // the refused try didn't use the code up
	tok := c.expect(200, "", "POST", "/api/auth/cli/poll", map[string]any{"code": st["code"]})["token"].(string)
	c.export(200, tok, "dev")
}

// Without ENVX_PUBLIC_URL, a name that somebody else set up a trust under must not count for this team.
func TestAudienceBelongsToTheTrust(t *testing.T) {
	c := newCI(t)
	c.trust(201, map[string]any{"ref": "main"})
	eve := c.signup2(c.owner, "eve@x.io")
	org := "/api/orgs/" + list(c.expect(200, eve, "GET", "/api/me", nil), "orgs")[0]["slug"].(string) + "/projects"
	c.expect(201, eve, "POST", org, map[string]any{"name": "mine"})
	as := func(want int, host, tok, path string, body map[string]any) {
		t.Helper()
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest("POST", c.ts.URL+path, bytes.NewReader(b))
		req.Host = host
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("%s: %d, want %d", host, resp.StatusCode, want)
		}
	}
	mine := map[string]any{"provider": "github", "issuer": c.ci.URL, "repo": "eve/x", "ref": "main", "env": "dev"}
	as(201, "deploy.evil.example", eve, org+"/mine/trusts", mine)
	c.exchange(403, c.ci.Token(c.push("aud", "https://deploy.evil.example")), "main")
	for _, h := range strings.Split("abcdefghijkl", "") {
		as(409, h+".example", eve, org+"/mine/trusts", mine)
	}
	c.exchange(200, c.ci.Token(c.push()), "main") // and nobody can push the real name out
}

func TestOldRequestsCountAsSeen(t *testing.T) {
	c := newTeam(t)
	c.policy(map[string]any{"main_approval": true})
	id := c.put(202, c.owner, "main", map[string]string{"K": "topsecret"})["id"].(string)
	c.expect(200, c.admin, "POST", c.p+"/changes/"+id+"/approve", nil)
	late := c.join("late@x.io", "admin")
	c.expect(200, late, "GET", c.p+"/changes/"+id, nil)
	if m := c.expect(200, c.owner, "GET", c.org+"/members/"+c.id("late@x.io"), nil); len(list(m, "seen")) != 1 {
		t.Fatal("they read the value, but it isn't on their list:", m["seen"])
	}
}

func TestReviewEndsRunningJobs(t *testing.T) {
	c := newCI(t)
	c.trust(201, map[string]any{"ref": "main", "service": "shared"})
	tok := c.exchange(200, c.ci.Token(c.push()), "main")["token"].(string)
	u := c.org + "/reviews/" + c.expect(201, c.owner, "POST", c.org+"/reviews", map[string]any{"name": "Q4"})["id"].(string)
	for _, it := range list(c.expect(200, c.owner, "GET", u, nil), "items") {
		d, who := "keep", c.owner
		if it["kind"] == "trust" {
			d = "remove"
			if s := it["access"].(map[string]any)["service"]; s != "shared" {
				t.Fatal("the review shows more access than there is:", s)
			}
		}
		if it["label"] == "owner@x.io" {
			who = c.admin
		}
		c.expect(200, who, "PATCH", u, map[string]any{"items": []any{it["id"]}, "decision": d})
	}
	c.expect(200, c.owner, "POST", u+"/finish", nil)
	if x := list(c.expect(200, c.owner, "GET", c.p+"/trusts", nil), "trusts"); len(x) != 0 {
		t.Fatal("the trust is still there", x)
	}
	c.expect(401, tok, "GET", c.p+"/secrets/export?format=json&env=main", nil)
}

func TestInsightsSurviveADamagedValue(t *testing.T) {
	c := newTeam(t)
	for _, e := range []string{"dev", "main"} {
		c.put(200, c.owner, e, map[string]string{"API_KEY": "abcdefgh12345"})
	}
	appOf(c.tc).db.Exec(`UPDATE secrets SET value=X'0102030405' WHERE env_id=(SELECT id FROM environments WHERE slug='dev' LIMIT 1)`)
	c.expect(200, c.owner, "GET", c.org+"/insights", nil)
}

func TestADisabledOwnerIsNoOwner(t *testing.T) {
	c := newTeam(t)
	c.expect(200, c.owner, "PATCH", c.org+"/members/"+c.id("admin@x.io"), map[string]any{"role": "owner"})
	c.expect(200, asBrowser(c.tc, c.owner), "PATCH", "/api/admin/users/"+c.id("admin@x.io"), map[string]any{"disabled": true})
	c.expect(400, c.owner, "PATCH", c.org+"/members/"+c.id("owner@x.io"), map[string]any{"role": "member"})
}

// An approval that can't be carried out leaves the request open.
func TestApprovalAndChangeAreOne(t *testing.T) {
	c := newTeam(t)
	c.policy(map[string]any{"main_approval": true})
	id := c.put(202, c.admin, "main", map[string]string{"K": "v"})["id"].(string)
	a := appOf(c.tc)
	if _, err := a.db.Exec(`CREATE TRIGGER broken BEFORE INSERT ON secrets BEGIN SELECT RAISE(ABORT,'disk'); END`); err != nil {
		t.Fatal(err)
	}
	if code, _ := c.do(c.owner, "POST", c.p+"/changes/"+id+"/approve", nil); code < 500 {
		t.Fatal(code)
	}
	var st string
	a.db.QueryRow(`SELECT status FROM change_requests WHERE id=?`, id).Scan(&st)
	if st != "pending" {
		t.Fatal("marked as", st, "but nothing was changed")
	}
	a.db.Exec(`DROP TRIGGER broken`)
	c.expect(200, c.owner, "POST", c.p+"/changes/"+id+"/approve", nil)
	c.expect(409, c.owner, "POST", c.p+"/changes/"+id+"/approve", nil)
	if e := c.export(200, c.owner, "main"); e["K"] != "v" {
		t.Fatal(e)
	}
}

// Somebody who sends their own sign-in link to a colleague gets nothing, even if the colleague says yes.
func TestAClickOnlySignsInTheComputerItHappensOn(t *testing.T) {
	c := newTeam(t)
	web := asBrowser(c.tc, c.member)
	poll := func(want int, st map[string]any, grant string) map[string]any {
		t.Helper()
		return c.expect(want, "", "POST", "/api/auth/cli/poll", map[string]any{"code": st["code"], "grant": grant})
	}
	start := func() map[string]any {
		return c.expect(200, "", "POST", "/api/auth/cli/start", map[string]any{"device": "laptop", "port": 45678})
	}
	st := start()
	if i := c.expect(200, web, "GET", "/api/auth/cli/info?login="+st["login"].(string), nil); i["device"] != "laptop" {
		t.Fatal(i)
	}
	next := c.expect(200, web, "POST", "/api/auth/cli/approve", map[string]any{"login": st["login"]})["next"].(string)
	grant, ok := strings.CutPrefix(next, "http://127.0.0.1:45678/done?grant=")
	if !ok || len(grant) < 40 {
		t.Fatal(next)
	}
	poll(202, st, "") // whoever started it still knows nothing
	poll(202, st, "guess")
	c.expect(404, web, "POST", "/api/auth/cli/approve", map[string]any{"login": st["login"]})
	c.export(200, poll(200, st, grant)["token"].(string), "dev")
	poll(410, st, grant)

	// the code still works for the same terminal, from another computer
	st = start()
	if r := c.expect(200, web, "POST", "/api/auth/cli/approve", map[string]any{"user_code": st["user_code"]}); r["next"] != nil {
		t.Fatal(r)
	}
	poll(200, st, "")

	// without a port there is no link
	for _, port := range []int{0, 80, -1, 70000} {
		st = c.expect(200, "", "POST", "/api/auth/cli/start", map[string]any{"port": port})
		if st["login"] != "" {
			t.Fatal(port, st)
		}
	}
	c.expect(404, web, "POST", "/api/auth/cli/approve", map[string]any{"login": ""})
}
