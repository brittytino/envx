package server

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"strings"
	"testing"

	"github.com/brittytino/envx/internal/dotenv"
)

func (c *team) own(want int, tok, env, svc string, set map[string]string, del ...string) map[string]any {
	c.t.Helper()
	return c.expect(want, tok, "PUT", c.p+"/secrets/personal", map[string]any{"env": env, "service": svc, "set": set, "delete": del})
}

// pull is what `envx pull` gets, with the number of own values the server says are in it.
func (c *team) pull(tok, env, svc, more string) (map[string]string, string) {
	c.t.Helper()
	req, _ := http.NewRequest("GET", c.ts.URL+c.p+"/secrets/export?format=json&env="+env+"&service="+svc+more, nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	out := map[string]string{}
	if resp.StatusCode != 200 || json.Unmarshal(b, &out) != nil {
		c.t.Fatal(resp.StatusCode, string(b))
	}
	return out, resp.Header.Get("X-Envx-Personal")
}

func (c *team) api(set map[string]string) {
	c.t.Helper()
	c.expect(200, c.owner, "PUT", c.p+"/secrets", map[string]any{"env": "dev", "service": "api", "set": set})
}

func TestOwnValuesResolveLikeTheOnesTheyStandInFor(t *testing.T) {
	c := newTeam(t)
	c.put(200, c.owner, "dev", map[string]string{"DB": "team-db", "HOST": "team", "URL": "pg://${HOST}/x", "PORT": "1"})
	c.api(map[string]string{"PORT": "80", "NAME": "api"})
	if m, n := c.pull(c.member, "dev", "", ""); m["DB"] != "team-db" || n != "0" {
		t.Fatal(m, n)
	}
	c.own(200, c.member, "dev", "", map[string]string{"DB": "my-db", "HOST": "localhost", "PORT": "2", "EXTRA": "only me"})

	check := func(what, svc, wantN string, want map[string]string) {
		t.Helper()
		m, n := c.pull(c.member, "dev", svc, "")
		for k, v := range want {
			if m[k] != v {
				t.Errorf("%s: %s is %q, want %q", what, k, m[k], v)
			}
		}
		if n != wantN {
			t.Errorf("%s: header says %s, want %s", what, n, wantN)
		}
	}
	// an own value for a shared variable applies everywhere the shared one would, references included ...
	check("shared", "", "4", map[string]string{"DB": "my-db", "URL": "pg://localhost/x", "PORT": "2", "EXTRA": "only me"})
	// ... but a service with a value of its own keeps it, as it does when the shared value changes
	check("service", "api", "3", map[string]string{"DB": "my-db", "URL": "pg://localhost/x", "PORT": "80", "NAME": "api", "EXTRA": "only me"})
	c.own(200, c.member, "dev", "api", map[string]string{"PORT": "8080", "DB": "my-api-db"})
	check("own on the service", "api", "4", map[string]string{"DB": "my-api-db", "PORT": "8080"})
	check("shared again", "", "4", map[string]string{"DB": "my-db", "PORT": "2"})

	if m, n := c.pull(c.member, "dev", "api", "&personal=0"); m["DB"] != "team-db" || m["EXTRA"] != "" || n != "0" {
		t.Fatal("opting out", m, n)
	}
	// nobody and nothing else sees them
	for _, tok := range []string{c.owner, c.viewer, c.token(map[string]any{"env": "dev"})} {
		if m, _ := c.pull(tok, "dev", "", ""); m["DB"] != "team-db" || m["EXTRA"] != "" {
			t.Fatal(m)
		}
	}
	if s := c.stored("dev", ""); s["DB"] != "team-db" || s["EXTRA"] != "" {
		t.Fatal(s)
	}
	if d := fmt.Sprint(c.expect(200, c.member, "GET", c.p+"/secrets/drift", nil)); strings.Contains(d, "EXTRA") {
		t.Fatal(d)
	}
	if d := fmt.Sprint(c.expect(200, c.member, "GET", c.p+"/secrets?env=dev&resolved=1&service=api", nil)); strings.Contains(d, "my-") {
		t.Fatal(d)
	}

	vals := func(q string) string {
		out := []string{}
		r := c.expect(200, c.member, "GET", c.p+"/secrets/personal?env=dev"+q, nil)
		if r["allowed"] != true {
			t.Fatal(r)
		}
		for _, v := range list(r, "values") {
			if v["updated_at"].(float64) == 0 {
				t.Fatal(v)
			}
			out = append(out, fmt.Sprint(v["key"], "=", v["value"], " ", v["shared"], " ", v["scope"]))
		}
		return strings.Join(out, "; ")
	}
	if s := vals(""); s != "DB=my-db true shared; EXTRA=only me false shared; HOST=localhost true shared; PORT=2 true shared" {
		t.Fatal(s)
	}
	if s := vals("&service=api"); s != "DB=my-api-db true api; PORT=8080 true api" {
		t.Fatal(s)
	}
	if s := vals("&service=api&resolved=1"); s != "DB=my-api-db true api; EXTRA=only me false shared; HOST=localhost true shared; PORT=8080 true api" {
		t.Fatal(s)
	}
	if r := c.own(200, c.member, "dev", "api", nil, "DB", "NOPE"); r["deleted"].(float64) != 1 {
		t.Fatal(r)
	}
	check("after removing", "api", "4", map[string]string{"DB": "my-db"})
	// names are in the log, values are not
	l := fmt.Sprint(c.log("action=secrets.personal"))
	if !strings.Contains(l, "own values only: set DB, EXTRA, HOST, PORT") || strings.Contains(l, "localhost") {
		t.Fatal(l)
	}
	if l := c.log("action=secrets.pull"); !strings.Contains(fmt.Sprint(l), "4 of them their own") {
		t.Fatal(l)
	}
}

func TestOwnValuesAreOnlyForLocalWork(t *testing.T) {
	c := newTeam(t)
	c.put(200, c.owner, "dev", map[string]string{"K": "team"})
	set := map[string]string{"K": "mine"}
	allowed := func(tok, env string) (bool, string) {
		t.Helper()
		r := c.expect(200, tok, "GET", c.p+"/secrets/personal?env="+env, nil)
		return r["allowed"].(bool), r["why"].(string)
	}
	c.own(403, c.owner, "stage", "", set)
	if e := c.own(403, c.owner, "main", "", set); e["why"] != "no_personal" || !strings.Contains(e["error"].(string), "only exist in dev") {
		t.Fatal(e)
	}
	c.own(403, c.token(map[string]any{}), "dev", "", set)
	c.expect(403, c.token(map[string]any{}), "GET", c.p+"/secrets/personal?env=dev", nil)
	c.own(404, c.guest, "dev", "", set)
	c.own(400, c.member, "dev", "", map[string]string{"not a name": "x"})
	c.own(403, c.member, "dev", "", map[string]string{"NODE_OPTIONS": "--require ./x"})
	c.own(200, c.admin, "dev", "", map[string]string{"NODE_OPTIONS": "--max-old-space-size=4096"})
	c.own(200, c.viewer, "dev", "", set) // looking is enough, it only changes what they get themselves
	mine := func(tok string) string { m, _ := c.pull(tok, "dev", "", ""); return m["K"] }
	if mine(c.viewer) != "mine" {
		t.Fatal(mine(c.viewer))
	}

	// the organization can turn them off, and then those that exist don't count
	c.policy(map[string]any{"no_personal": true})
	if ok, why := allowed(c.viewer, "dev"); ok || !strings.Contains(why, "turned off") || mine(c.viewer) != "team" {
		t.Fatal(ok, why, mine(c.viewer))
	}
	if r := c.expect(200, c.viewer, "GET", c.p+"/secrets/personal?env=dev", nil); len(list(r, "values")) != 0 || r["ignored"].(float64) != 1 {
		t.Fatal(r)
	}
	c.own(403, c.viewer, "dev", "", set)
	c.policy(map[string]any{"no_personal": false})
	if mine(c.viewer) != "mine" {
		t.Fatal("back on")
	}
	// approval on dev moves local work to the next open environment
	c.expect(200, c.admin, "PATCH", c.p+"/envs/dev", map[string]any{"approval": true})
	if ok, _ := allowed(c.viewer, "dev"); ok || mine(c.viewer) != "team" {
		t.Fatal("dev needs approval now")
	}
	if ok, why := allowed(c.member, "stage"); !ok {
		t.Fatal(why)
	}
	c.own(200, c.viewer, "dev", "", nil, "K") // cleaning up always works
	c.own(200, c.member, "stage", "", map[string]string{"S": "1"})
	c.expect(200, c.owner, "PATCH", c.p+"/envs/dev", map[string]any{"approval": false})

	// losing access: nothing leaks, and leaving takes them away
	c.own(200, c.member, "dev", "", set)
	c.expect(200, c.owner, "PUT", c.p+"/access", map[string]any{"restricted": true})
	c.export(404, c.member, "dev")
	c.expect(404, c.member, "GET", c.p+"/secrets/personal?env=dev", nil)
	c.own(404, c.member, "dev", "", set)
	c.expect(200, c.owner, "PUT", c.p+"/access", map[string]any{"restricted": false})
	c.expect(200, c.owner, "PATCH", c.p+"/envs/dev", map[string]any{"read_role": "admin"})
	c.export(403, c.member, "dev")
	c.expect(403, c.member, "GET", c.p+"/secrets/personal?env=dev", nil)
	c.own(403, c.member, "dev", "", set)
	if n := c.count(`SELECT COUNT(*) FROM personal_values WHERE user_id=?`, c.id("member@x.io")); n != 2 {
		t.Fatal(n)
	}
	c.expect(200, c.owner, "DELETE", c.org+"/members/"+c.id("member@x.io"), nil)
	if n := c.count(`SELECT COUNT(*) FROM personal_values WHERE user_id=?`, c.id("member@x.io")); n != 0 {
		t.Fatal("still there after leaving", n)
	}
	big := map[string]string{}
	for i := range maxOwn + 1 {
		big[fmt.Sprint("K", i)] = "x"
	}
	c.own(400, c.owner, "dev", "", big)
}

func TestOwnValuesAreBoundToTheirPlace(t *testing.T) {
	c := newTeam(t)
	c.own(200, c.member, "dev", "", map[string]string{"K": "NEEDLE"})
	var blob []byte
	appOf(c.tc).db.QueryRow(`SELECT value FROM personal_values`).Scan(&blob)
	if len(blob) == 0 || strings.Contains(string(blob), "NEEDLE") {
		t.Fatal("not encrypted")
	}
	// somebody who can write to the database file can't turn it into another person's, service's or variable's value
	for _, q := range []string{`UPDATE personal_values SET key='L'`, `UPDATE personal_values SET key='K',user_id='` + c.id("admin@x.io") + `'`,
		`UPDATE personal_values SET user_id='` + c.id("member@x.io") + `',service_id=(SELECT id FROM services)`,
		`UPDATE personal_values SET service_id='',env_id=(SELECT id FROM environments WHERE slug='stage')`} {
		c.sql(q)
		for _, tok := range []string{c.member, c.admin} {
			for _, u := range []string{"/secrets/export?env=dev", "/secrets/export?env=dev&service=api", "/secrets/personal?env=stage", "/secrets/personal?env=dev"} {
				if _, b := c.raw(tok, c.p+u); strings.Contains(b, "NEEDLE") {
					t.Fatal(q, u, b)
				}
			}
		}
	}
}

// What a pull wrote into .env must never reach the team through a push of the same file.
func TestPullThenPushKeepsOwnValuesOut(t *testing.T) {
	c := newTeam(t)
	c.put(200, c.owner, "dev", map[string]string{"DB": "team-db", "HOST": "team", "URL": "pg://${HOST}/x", "FLAG": "1", "SAME": "y"})
	c.put(200, c.owner, "stage", map[string]string{"DB": "stage-db", "FLAG": "0"})
	c.api(map[string]string{"PORT": "80", "REST": "${HOST}:${PORT}"})
	c.own(200, c.member, "dev", "", map[string]string{"DB": "my-db", "HOST": "localhost", "EXTRA": "only me", "SAME": "y"})
	c.own(200, c.member, "dev", "api", map[string]string{"PORT": "8080"})
	shared, api, stage := c.stored("dev", ""), c.stored("dev", "api"), c.stored("stage", "")

	push := func(want int, env, svc, file string, more map[string]any) map[string]any {
		t.Helper()
		kv, err := dotenv.Parse(file)
		if err != nil {
			t.Fatal(err)
		}
		set := map[string]string{}
		for _, x := range kv {
			set[x.Key] = x.Value
		}
		body := map[string]any{"env": env, "service": svc, "set": set}
		maps.Copy(body, more)
		return c.expect(want, c.member, "PUT", c.p+"/secrets", body)
	}
	pulled := func(svc string) string {
		m, _ := c.pull(c.member, "dev", svc, "")
		return dotenv.Format(m)
	}
	file := pulled("")
	if !strings.Contains(file, "pg://localhost/x") {
		t.Fatal(file)
	}
	for _, more := range []map[string]any{{}, {"replace": true}, {"personal": "skip"}, {"personal": "skip", "replace": true}} {
		r := push(200, "dev", "", file, more)
		if len(names(r, "created"))+len(names(r, "updated"))+len(names(r, "deleted")) != 0 || !strings.Contains(fmt.Sprint(r["personal"]), "DB EXTRA HOST") {
			t.Fatal(more, r)
		}
		if got := c.stored("dev", ""); !maps.Equal(got, shared) {
			t.Fatal(more, got)
		}
	}
	// the same file for another environment
	push(200, "stage", "", file, nil)
	if got := c.stored("stage", ""); got["DB"] != stage["DB"] || got["HOST"] != "" || got["URL"] != "" || got["EXTRA"] != "" || got["FLAG"] != "1" {
		t.Fatal(got)
	}
	// a service, with values that came out differently because of an own one
	c.expect(200, c.member, "PUT", c.p+"/secrets", map[string]any{"env": "dev", "service": "api", "set": map[string]string{"PORT": "8080", "REST": "localhost:8080"}})
	if got := c.stored("dev", "api"); !maps.Equal(got, api) {
		t.Fatal(got)
	}
	// pasted into the web app's import
	r := c.expect(200, asBrowser(c.tc, c.signin("member@x.io")), "POST", c.p+"/secrets/import", map[string]any{"env": "dev", "content": file, "overwrite": true})
	if got := c.stored("dev", ""); !maps.Equal(got, shared) || r["skipped"].(float64) < 4 {
		t.Fatal(got, r)
	}
	// into an environment that needs approval
	c.policy(map[string]any{"main_approval": true})
	id := push(202, "main", "", file, nil)["id"].(string)
	if s := c.expect(200, c.owner, "GET", c.p+"/changes/"+id, nil)["set"].(map[string]any); s["DB"] != nil || s["FLAG"] != "1" {
		t.Fatal(s)
	}
	if e := push(400, "main", "", "DB=my-db", nil); !strings.Contains(e["error"].(string), "your own values (DB)") {
		t.Fatal(e)
	}

	// new things in the file do go out, and an edited own value only with "skip" stays home
	push(200, "dev", "", file+"NEWONE=1\n", nil)
	if c.stored("dev", "")["NEWONE"] != "1" {
		t.Fatal("a real change was held back")
	}
	edited := strings.Replace(file, "my-db", "my-db-2", 1)
	push(200, "dev", "", edited, map[string]any{"personal": "skip"})
	if v := c.stored("dev", "")["DB"]; v != "team-db" {
		t.Fatal(v)
	}
	// giving it to the team on purpose: say so, or type it into the web app
	push(200, "dev", "", "DB=my-db", map[string]any{"personal": "write"})
	if v := c.stored("dev", "")["DB"]; v != "my-db" {
		t.Fatal(v)
	}
	c.put(200, c.owner, "dev", map[string]string{"DB": "team-db"})
	c.expect(200, asBrowser(c.tc, c.signin("member@x.io")), "PUT", c.p+"/secrets", map[string]any{"env": "dev", "set": map[string]string{"DB": "my-db"}})
	if v := c.stored("dev", "")["DB"]; v != "my-db" {
		t.Fatal(v)
	}
	push(400, "dev", "", "DB=my-db", map[string]any{"personal": "yes"})
	// promoting a team value isn't stopped by an own one that happens to be the same
	c.expect(200, c.member, "PUT", c.p+"/secrets", map[string]any{"env": "stage", "set": map[string]string{"SAME": "y"}})
	if v := c.stored("stage", "")["SAME"]; v != "y" {
		t.Fatal(v)
	}
}

// An own value must not become a way to find out values one can't see.
func TestOwnValuesConfirmNoGuesses(t *testing.T) {
	c := newTeam(t)
	c.put(200, c.owner, "dev", map[string]string{"HOST": "h", "PIN": "1234", "URL": "${HOST}:${PIN}"})
	c.own(200, c.member, "dev", "", map[string]string{"HOST": "x"})
	c.expect(200, c.owner, "PATCH", c.p+"/envs/dev", map[string]any{"read_role": "admin", "write_role": "member"}) // may write, may not read
	answers := map[string]bool{}
	for _, guess := range []string{"x:1234", "x:9999"} {
		r := c.expect(200, c.member, "PUT", c.p+"/secrets", map[string]any{"env": "stage", "set": map[string]string{"URL": guess}})
		answers[fmt.Sprint(r["personal"], r["skipped"])] = true
	}
	if len(answers) != 1 {
		t.Fatal("a guess was confirmed", answers)
	}
}
