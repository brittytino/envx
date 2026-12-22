package server

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func (c *team) checks() map[string]map[string]any {
	c.t.Helper()
	out := map[string]map[string]any{}
	for _, x := range list(c.expect(200, c.owner, "GET", c.org+"/insights?days=7", nil), "checks") {
		out[x["id"].(string)] = x
	}
	return out
}

func TestInsights(t *testing.T) {
	c := newTeam(t)
	c.put(200, c.owner, "main", map[string]string{"STRIPE_SECRET": "sk_live_same", "LOG_LEVEL": "warning"})
	c.put(200, c.owner, "stage", map[string]string{"STRIPE_SECRET": "sk_live_same", "LOG_LEVEL": "warning", "ONLY_STAGE": "x"})
	tok := c.expect(201, c.owner, "POST", c.p+"/tokens", map[string]any{"name": "ci"})["token"].(string)
	c.export(200, c.member, "dev")
	c.export(200, tok, "dev")
	c.export(200, tok, "main")

	c.expect(403, c.member, "GET", c.org+"/insights", nil)
	in := c.expect(200, c.admin, "GET", c.org+"/insights?days=7", nil)
	days := list(in, "daily")
	if len(days) != 7 {
		t.Fatal("days without activity must be there too", len(days))
	}
	last := days[6]
	if last["human"].(float64) != 1 || last["machine"].(float64) != 2 || last["changes"].(float64) != 2 {
		t.Fatal(last)
	}
	tot := in["totals"].(map[string]any)
	if tot["variables"].(float64) != 5 || tot["reads"].(float64) != 3 || tot["people"].(float64) != 5 || tot["tokens"].(float64) != 1 {
		t.Fatal(tot)
	}
	if pr := list(in, "projects")[0]; pr["slug"] != "p" || pr["machine"].(float64) != 2 || pr["last_read"].(float64) == 0 {
		t.Fatal(pr)
	}

	ch := c.checks()
	for id, want := range map[string]bool{"two_factor": false, "owners": false, "token_expiry": false, "same_value": false, "missing": false, "main_open": true, "flagged": true, "rotation": true, "delivery": true, "token_owner": true} {
		if ch[id]["ok"] != want {
			t.Errorf("%s: %v", id, ch[id])
		}
	}
	same := ch["same_value"]["items"].([]any)
	if len(same) != 1 || same[0] != "p: STRIPE_SECRET in main, stage" {
		t.Fatal(same)
	}
	if b, _ := json.Marshal(ch); strings.Contains(string(b), "sk_live") {
		t.Fatal("a value is in the checklist")
	}
	if m := ch["missing"]["items"].([]any); len(m) != 1 || m[0] != "p: ONLY_STAGE" {
		t.Fatal(m)
	}
	// opening main to members shows up, and the organization's rule closes it again
	c.expect(200, c.owner, "PATCH", c.p+"/envs/main", map[string]any{"write_role": "member"})
	if c.checks()["main_open"]["ok"] != false {
		t.Fatal("main_open")
	}
	c.policy(map[string]any{"main_approval": true})
	if c.checks()["main_open"]["ok"] != true {
		t.Fatal("main_open with approval")
	}
}

func TestReminders(t *testing.T) {
	c := newTeam(t)
	a := appOf(c.tc)
	c.put(200, c.owner, "main", map[string]string{"OLD": "1", "NEW": "1"})
	c.expect(201, c.owner, "POST", c.p+"/tokens", map[string]any{"name": "soon", "expires_days": 20})
	c.expect(200, c.owner, "PATCH", c.p+"/secrets/meta", map[string]any{"env": "main", "key": "OLD", "rotate_days": 30})
	if len(c.log("action=rotation.due")) != 0 {
		t.Fatal("too early")
	}
	a.remind() // nothing is due yet
	a.db.Exec(`UPDATE secrets SET due_at=? WHERE key='OLD'`, now()-100)
	a.db.Exec(`UPDATE tokens SET expires_at=? WHERE name='soon'`, now()+14*86400-100)
	a.remind()
	if len(c.log("action=rotation.due")) != 0 {
		t.Fatal("ran twice within a day")
	}
	a.setSetting("reminded_at", []byte("1"))
	a.remind()
	if l := c.log("action=rotation.due"); len(l) != 1 || l[0]["actor"] != "envx" || l[0]["target"] != "p/main" || l[0]["detail"] != "OLD" {
		t.Fatal(l)
	}
	if len(c.log("action=token.expiring")) != 1 {
		t.Fatal("token")
	}
	if v := list(c.expect(200, c.admin, "GET", c.org+"/due", nil), "values"); len(v) != 1 || v[0]["key"] != "OLD" {
		t.Fatal(v)
	}
	// the organization's own limit covers values without a rule
	c.policy(map[string]any{"rotate_days": 90})
	a.db.Exec(`UPDATE secrets SET updated_at=? WHERE key='NEW'`, now()-100*86400)
	if v := list(c.expect(200, c.admin, "GET", c.org+"/due", nil), "values"); len(v) != 2 {
		t.Fatal(v)
	}
	// retention
	a.db.Exec(`UPDATE audit SET at=at-400*86400 WHERE action='member.join'`)
	c.policy(map[string]any{"audit_days": 365})
	a.setSetting("reminded_at", []byte("1"))
	a.remind()
	if len(c.log("action=project.create")) == 0 {
		t.Fatal("recent events are gone")
	}
}

func TestAccessReview(t *testing.T) {
	c := newTeam(t)
	ci := c.expect(201, c.admin, "POST", c.p+"/tokens", map[string]any{"name": "old-ci"})["token"].(string)
	c.expect(201, c.owner, "POST", c.org+"/invites", map[string]any{"email": "never@x.io", "role": "admin"})
	c.expect(403, c.member, "POST", c.org+"/reviews", nil)
	id := c.expect(201, c.admin, "POST", c.org+"/reviews", map[string]any{"name": "Q4"})["id"].(string)
	c.expect(409, c.admin, "POST", c.org+"/reviews", nil) // one at a time
	u := c.org + "/reviews/" + id
	items := map[string]string{}
	flags := map[string]any{}
	for _, it := range list(c.expect(200, c.admin, "GET", u, nil), "items") {
		k := it["kind"].(string) + " " + it["label"].(string)
		items[k], flags[k] = it["id"].(string), it["flags"]
	}
	if len(items) != 7 {
		t.Fatal(items)
	}
	decide := func(want int, tok, dec string, keys ...string) {
		t.Helper()
		ids := []string{}
		for _, k := range keys {
			if items[k] == "" {
				t.Fatal("no line for", k)
			}
			ids = append(ids, items[k])
		}
		c.expect(want, tok, "PATCH", u, map[string]any{"items": ids, "decision": dec, "note": "because"})
	}
	decide(403, c.admin, "keep", "member admin@x.io")   // not about yourself
	decide(403, c.admin, "remove", "member owner@x.io") // not above your role
	decide(200, c.admin, "keep", "member owner@x.io", "member member@x.io", "member guest@x.io")
	decide(200, c.admin, "remove", "member viewer@x.io", "invite never@x.io", "token old-ci")
	c.expect(400, c.admin, "POST", u+"/finish", nil) // one line is open
	c.export(200, ci, "dev")                         // nothing happens before the end
	decide(200, c.owner, "keep", "member admin@x.io")
	if r := c.expect(200, c.owner, "POST", u+"/finish", nil); r["removed"].(float64) != 3 || r["failed"].(float64) != 0 {
		t.Fatal(r)
	}
	c.export(401, ci, "dev")
	c.expect(404, c.viewer, "GET", c.org, nil)
	c.expect(200, c.member, "GET", c.org, nil)
	c.expect(409, c.owner, "POST", u+"/finish", nil)
	decide(409, c.owner, "remove", "member member@x.io")
	c.expect(409, c.owner, "DELETE", u, nil)
	for _, it := range list(c.expect(200, c.admin, "GET", u, nil), "items") {
		if want := map[string]string{"keep": "kept", "remove": "removed"}[it["decision"].(string)]; it["outcome"] != want {
			t.Fatal(it)
		}
	}
	if len(c.log("action=review.finish")) != 1 {
		t.Fatal("not logged")
	}
	// somebody else's organization
	c.expect(201, c.member, "POST", "/api/orgs", map[string]any{"name": "Other"})
	c.expect(404, c.member, "GET", "/api/orgs/other/reviews/"+id, nil)
}

func TestEvidence(t *testing.T) {
	c := newTeam(t)
	c.put(200, c.owner, "main", map[string]string{"SECRET": "NEEDLE-value"})
	c.expect(403, c.member, "GET", c.org+"/evidence", nil)
	id := c.expect(201, c.owner, "POST", c.org+"/reviews", map[string]any{"name": "=cmd"})["id"].(string)
	_ = id
	req, _ := http.NewRequest("GET", c.ts.URL+c.org+"/evidence?days=30", nil)
	req.Header.Set("Authorization", "Bearer "+c.owner)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(resp.StatusCode, err)
	}
	files := map[string][]byte{}
	for _, f := range z.File {
		r, _ := f.Open()
		files[f.Name], _ = io.ReadAll(r)
		if bytes.Contains(files[f.Name], []byte("NEEDLE")) {
			t.Fatal("a value is in", f.Name)
		}
	}
	for _, n := range []string{"people.csv", "access.csv", "temporary.csv", "tokens.csv", "changes.csv", "values.csv", "audit.csv", "rules.json", "audit-check.json", "README.txt"} {
		if len(files[n]) == 0 {
			t.Fatal("missing", n)
		}
	}
	if !strings.Contains(string(files["values.csv"]), "SECRET") || !strings.Contains(string(files["audit.csv"]), "member.join") || !strings.Contains(string(files["audit-check.json"]), `"ok": true`) {
		t.Fatal(string(files["values.csv"]), string(files["audit-check.json"]))
	}
	var m struct{ SHA256 map[string]string }
	json.Unmarshal(files["manifest.json"], &m)
	h := sha256.Sum256(files["people.csv"])
	if m.SHA256["people.csv"] != hex.EncodeToString(h[:]) {
		t.Fatal("checksum")
	}
	h = sha256.Sum256(files["manifest.json"])
	if l := c.log("action=evidence.export"); len(l) != 1 || !strings.Contains(l[0]["detail"].(string), hex.EncodeToString(h[:])) {
		t.Fatal("the log doesn't vouch for the export", l)
	}
}
