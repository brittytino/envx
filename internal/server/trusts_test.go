package server

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/brittytino/envx/internal/oidc"
	"github.com/brittytino/envx/internal/oidc/oidctest"
)

type ciTeam struct {
	*team
	ci *oidctest.Provider
}

func newCI(t *testing.T) *ciTeam {
	c := &ciTeam{newTeamWith(t, func(cfg *Config) { cfg.AllowPrivateWebhooks = true }), oidctest.New(t)}
	c.put(200, c.owner, "dev", map[string]string{"K": "dev"})
	c.put(200, c.owner, "main", map[string]string{"K": "main"})
	c.expect(200, c.owner, "PUT", c.p+"/secrets", map[string]any{"env": "main", "service": "api", "set": map[string]string{"STRIPE": "sk"}})
	return c
}

func (c *ciTeam) trust(want int, m map[string]any) string {
	c.t.Helper()
	in := map[string]any{"provider": "github", "issuer": c.ci.URL, "repo": "acme/shop", "env": "main"}
	maps.Copy(in, m)
	id, _ := c.expect(want, c.admin, "POST", c.p+"/trusts", in)["id"].(string)
	return id
}

// push is what GitHub says about a push to main.
func (c *ciTeam) push(kv ...any) map[string]any {
	m := map[string]any{"aud": c.ts.URL, "sub": "repo:acme@7/shop@42:ref:refs/heads/main", "repository": "acme/shop", "repository_id": "42", "repository_owner_id": "7",
		"ref": "refs/heads/main", "ref_type": "branch", "event_name": "push", "run_id": "901", "actor": "octo", "sha": "abc"}
	return with(m, kv...)
}

// lab is what GitLab says about a push to main.
func (c *ciTeam) lab(kv ...any) map[string]any {
	m := map[string]any{"aud": c.ts.URL, "sub": "project_path:acme/shop:ref_type:branch:ref:main", "project_path": "acme/shop", "project_id": 42,
		"ref": "main", "ref_type": "branch", "ref_path": "refs/heads/main", "ref_protected": "true", "pipeline_source": "push", "pipeline_id": "77", "user_login": "octo"}
	return with(m, kv...)
}

func with(m map[string]any, kv ...any) map[string]any {
	for i := 0; i < len(kv); i += 2 {
		m[kv[i].(string)] = kv[i+1]
	}
	return m
}

func (c *ciTeam) exchange(want int, raw, env string) map[string]any {
	c.t.Helper()
	return c.expect(want, "", "POST", "/api/auth/oidc", map[string]any{"token": raw, "project": "team/p", "env": env})
}

func (c *ciTeam) no(want int, text, env string, claims map[string]any) {
	c.t.Helper()
	if e := c.exchange(want, c.ci.Token(claims), env)["error"].(string); !strings.Contains(e, text) {
		c.t.Fatalf("want %q, got %q", text, e)
	}
}

func TestKeylessCI(t *testing.T) {
	c := newCI(t)
	id := c.trust(201, map[string]any{"ref": "main", "name": "Deploy"})
	res := c.exchange(200, c.ci.Token(c.push()), "main")
	tok := res["token"].(string)
	if left := res["expires_at"].(float64) - float64(now()); left < 890 || left > 900 || res["env"] != "main" || res["service"] != "" {
		t.Fatal(res)
	}
	if c.export(200, tok, "main")["K"] != "main" {
		t.Fatal("no variables")
	}
	c.export(403, tok, "dev")
	c.put(403, tok, "main", map[string]string{"K": "x"})
	c.expect(403, tok, "GET", c.org, nil)
	c.expect(403, tok, "GET", c.p+"/trusts", nil)
	c.expect(200, "", "POST", "/api/auth/oidc", map[string]any{"token": c.ci.Token(c.push()), "project": "team/p"}) // only one environment to choose from
	c.exchange(200, c.ci.Token(c.push()), "production")                                                             // the name others use for main

	// people see the trust, not the tokens it hands out
	l := c.expect(200, c.admin, "GET", c.p+"/trusts", nil)
	if x := list(l, "trusts"); l["audience"] != c.ts.URL || len(x) != 1 || x[0]["pinned"] != true || x[0]["last_used"].(float64) == 0 || x[0]["repo"] != "acme/shop" || x[0]["provider"] != "github" ||
		x[0]["name"] != "Deploy" || x[0]["ref"] != "main" || x[0]["env"] != "main" || x[0]["created_by"] != "admin@x.io" || x[0]["project"] != nil {
		t.Fatal(l)
	}
	if x := list(c.expect(200, c.admin, "GET", c.org+"/trusts", nil), "trusts"); len(x) != 1 || x[0]["project"] != "p" {
		t.Fatal(x)
	}
	for _, path := range []string{c.p + "/tokens", c.org + "/tokens"} {
		if x := list(c.expect(200, c.admin, "GET", path, nil), "tokens"); len(x) != 0 {
			t.Fatal("job tokens are listed", x)
		}
	}
	if u := c.log("action=trust.use"); len(u) != 3 || u[0]["actor"] != "token:ci:acme/shop@main" || !strings.Contains(u[0]["detail"].(string), "run 901") {
		t.Fatal(u)
	}
	if u := c.log("action=secrets.pull"); len(u) != 1 || u[0]["actor"] != "token:ci:acme/shop@main" {
		t.Fatal(u)
	}

	// expired tokens disappear at once, and so does their trace in the list of readers
	db := appOf(c.tc).db
	count := func(q string) (n int) { db.QueryRow(q).Scan(&n); return }
	db.Exec(`UPDATE tokens SET expires_at=? WHERE hash=?`, now()-5, hashToken(tok))
	c.export(401, tok, "main")
	before := count(`SELECT COUNT(*) FROM reads WHERE subject LIKE 'token:%'`)
	c.exchange(200, c.ci.Token(c.push()), "main")
	if n := count(`SELECT COUNT(*) FROM tokens WHERE method='oidc'`); n != 3 || before != 1 || count(`SELECT COUNT(*) FROM reads WHERE subject LIKE 'token:%'`) != 0 {
		t.Fatal("leftovers", n, before)
	}

	// removing the trust stops jobs that are running
	tok = c.exchange(200, c.ci.Token(c.push()), "main")["token"].(string)
	c.expect(403, c.member, "DELETE", c.p+"/trusts/"+id, nil)
	c.expect(200, c.admin, "DELETE", c.p+"/trusts/"+id, nil)
	c.expect(404, c.admin, "DELETE", c.p+"/trusts/"+id, nil)
	c.export(401, tok, "main")
	c.no(401, "no project on this server", "main", c.push())
	if len(c.log("action=trust.create")) != 1 || len(c.log("action=trust.delete")) != 1 {
		t.Fatal("not in the log")
	}
}

func TestKeylessCIRefusals(t *testing.T) {
	c := newCI(t)
	c.trust(201, map[string]any{"ref": "main"})
	c.trust(201, map[string]any{"ref": "", "env": "dev"})
	n := time.Now().Unix()
	const strange = "no trust in team/p matches"
	for name, x := range map[string]struct {
		code      int
		text, env string
		claims    map[string]any
	}{
		"another service":       {401, "made for https://vault.example", "main", c.push("aud", "https://vault.example")},
		"default audience":      {401, "made for", "main", c.push("aud", "https://github.com/acme")},
		"expired":               {401, "expired", "main", c.push("exp", n-600)},
		"another issuer":        {401, "no project on this server accepts tokens from https://evil.example", "main", c.push("iss", "https://evil.example")},
		"wrong branch":          {403, "acme/shop may read main from branch main; dev from any branch. This job asked for main and runs on branch feature", "main", c.push("ref", "refs/heads/feature")},
		"branch in a folder":    {403, "may read", "main", c.push("ref", "refs/heads/x/main")},
		"tag called main":       {403, "tag main", "main", c.push("ref", "refs/tags/main", "ref_type", "tag")},
		"no ref":                {403, "may read", "main", c.push("ref", nil)},
		"wrong environment":     {403, "asked for stage", "stage", c.push()},
		"unknown environment":   {403, "asked for nope", "nope", c.push()},
		"fork":                  {403, "Pull requests need a trust of their own", "dev", c.push("event_name", "pull_request", "ref", "refs/pull/5/merge")},
		"fork, onto main":       {403, "Pull requests need a trust of their own", "main", c.push("event_name", "pull_request_target")},
		"fork, onto any branch": {403, "Pull requests need a trust of their own", "dev", c.push("event_name", "pull_request_target")},
		"fork, with env":        {403, "Pull requests", "dev", c.push("event_name", "pull_request_target", "environment", "production")},
		"no event":              {403, "doesn't name", "main", c.push("event_name", nil)},
		"no repository number":  {403, "doesn't name", "main", c.push("repository_id", nil)},
		"another repository":    {403, strange, "main", c.push("repository", "evil/shop", "repository_id", "666")},
		"subject says so":       {403, strange, "main", c.push("repository", "evil/shop", "repository_id", "666", "sub", "repo:acme/shop:ref:refs/heads/main")},
	} {
		if e := c.exchange(x.code, c.ci.Token(x.claims), x.env)["error"].(string); !strings.Contains(e, x.text) {
			t.Errorf("%s: want %q, got %q", name, x.text, e)
		}
	}
	for name, raw := range map[string]string{"none": c.ci.TokenWith("none", "one", c.push()), "public key as MAC": c.ci.TokenWith("HS256", "one", c.push()),
		"unknown key": c.ci.TokenWith("RS256", "zzz", c.push())} {
		if e := c.exchange(401, raw, "main")["error"].(string); !strings.Contains(e, "can't accept") {
			t.Error(name, e)
		}
	}
	c.exchange(400, "nonsense", "main")
	if e := c.expect(400, "", "POST", "/api/auth/oidc", map[string]any{"token": c.ci.Token(c.push()), "project": "team/p"})["error"].(string); !strings.Contains(e, "runs on") && !strings.Contains(e, "several environments") {
		t.Fatal(e)
	}
	// strangers can have valid tokens too, and must not find out which projects exist
	answer := func(project string) string {
		raw := c.ci.Token(c.push("repository", "stranger/x", "repository_id", "9"))
		return strings.ReplaceAll(c.expect(403, "", "POST", "/api/auth/oidc", map[string]any{"token": raw, "project": project, "env": "main"})["error"].(string), project, "X")
	}
	if a, b, d := answer("team/p"), answer("team/nope"), answer("nope/nope"); a != b || b != d {
		t.Fatal("the answer tells whether a project exists", a, b)
	}
	var tokens int
	appOf(c.tc).db.QueryRow(`SELECT COUNT(*) FROM tokens WHERE method='oidc'`).Scan(&tokens)
	if tokens != 0 {
		t.Fatal(tokens)
	}
	// nobody but an admin decides whom envx talks to
	other := oidctest.New(t)
	c.exchange(401, other.Token(c.push()), "main")
	if other.Fetched() != 0 {
		t.Fatal("a stranger made the server call an address of his choice")
	}
	// a token that another service received can't be used by pretending that this server has its name
	raw := c.ci.Token(c.push("aud", "https://evil.example"))
	b, _ := json.Marshal(map[string]string{"token": raw, "project": "team/p", "env": "main"})
	req, _ := http.NewRequest("POST", c.ts.URL+"/api/auth/oidc", bytes.NewReader(b))
	req.Host = "evil.example"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatal("the Host header decided about the audience", resp.StatusCode)
	}
	c.ci.Down(true)
	c.exchange(200, c.ci.Token(c.push()), "main") // known keys survive a short outage
}

func TestKeylessCIOnce(t *testing.T) {
	c := newCI(t)
	c.trust(201, nil)
	raw := c.ci.Token(c.push())
	c.exchange(403, raw, "dev") // asking for the wrong thing doesn't use it up
	c.exchange(200, raw, "main")
	if e := c.exchange(401, raw, "main")["error"].(string); !strings.Contains(e, "already used") {
		t.Fatal(e)
	}
	c.exchange(401, c.ci.Token(c.push("jti", oidc.ID(raw)[4:])), "main") // the same number in another envelope
	appOf(c.tc).fed.used = nil                                           // the server restarted
	c.exchange(401, raw, "main")
	c.exchange(200, c.ci.Token(c.push()), "main")
	nameless := c.ci.Token(c.push("jti", nil))
	c.exchange(200, nameless, "main")
	c.exchange(401, nameless, "main")
}

func TestKeylessCIRecreatedRepository(t *testing.T) {
	c := newCI(t)
	id := c.trust(201, nil)
	c.exchange(200, c.ci.Token(c.push("repository", "Acme/Shop")), "main") // GitHub ignores case in names
	c.no(403, "no trust in team/p matches", "main", c.push("repository_id", "4242"))
	c.no(403, "created again", "main", c.push("repository_id", "4242"))
	if l := c.log("action=trust.refused"); len(l) != 1 || !strings.Contains(l[0]["detail"].(string), "4242, expected 42") {
		t.Fatal(l)
	}
	c.exchange(200, c.ci.Token(c.push()), "main")
	c.expect(200, c.admin, "DELETE", c.p+"/trusts/"+id, nil)
	c.trust(201, nil)
	c.exchange(200, c.ci.Token(c.push("repository_id", "4242")), "main")
}

func TestTrustRef(t *testing.T) {
	gh := func(kv ...any) oidc.Claims {
		return oidc.Claims((&ciTeam{team: &team{tc: &tc{ts: nothing}}}).push(kv...))
	}
	gl := func(kv ...any) oidc.Claims {
		m := (&ciTeam{team: &team{tc: &tc{ts: nothing}}}).lab(kv...)
		m["project_id"] = json.Number("42")
		return oidc.Claims(m)
	}
	pr := func(ev, ref string) oidc.Claims { return gh("event_name", ev, "ref", ref) }
	for _, x := range []struct {
		provider, ref string
		claims        oidc.Claims
		want          bool
	}{
		{"github", "", gh(), true},
		{"github", "", gh("ref", "refs/heads/a/b"), true},
		{"github", "", gh("ref", "refs/tags/v1"), false},
		{"github", "", pr("pull_request", "refs/pull/1/merge"), false},
		{"github", "", pr("pull_request_target", "refs/heads/main"), false},
		{"github", "", pr("pull_request_review", "refs/heads/main"), false},
		{"github", "", pr("issue_comment", "refs/pull/1/merge"), false},
		{"github", "pull_request", pr("pull_request", "refs/pull/1/merge"), true},
		{"github", "pull_request", pr("pull_request_target", "refs/heads/main"), true},
		{"github", "pull_request", gh(), false},
		{"github", "release/*", gh("ref", "refs/heads/release/1.2"), true},
		{"github", "release/*", gh("ref", "refs/heads/release/1/x"), false},
		{"github", "release/**", gh("ref", "refs/heads/release/1/x"), true},
		{"github", "release/*", gh("ref", "refs/heads/xrelease/1"), false},
		{"github", "release/*", gh("ref", "refs/heads/release/1\nmain"), true}, // no name in git can hold a line break
		{"github", "v1.2", gh("ref", "refs/heads/v1x2"), false},
		{"github", "tag:v*", gh("ref", "refs/tags/v1.2"), true},
		{"github", "refs/heads/main", gh(), true},
		{"github", "refs/heads/main", gh("ref", "refs/heads/x"), false},
		{"github", "refs/heads/main", gh("ref", "refs/tags/main", "ref_type", "tag"), false},
		{"github", "refs/tags/v*", gh("ref", "refs/tags/v1.2"), true},
		{"github", "refs/heads/protected", gh("ref_protected", "true"), false}, // the branch with that name, not the rule
		{"github", "refs/heads/protected", gh("ref", "refs/heads/protected"), true},
		{"github", "refs/heads/pull_request", pr("pull_request", "refs/pull/1/merge"), false},
		{"github", "tag:v*", gh("ref", "refs/heads/v1.2"), false},
		{"github", "v*", gh("ref", "refs/tags/v1.2"), false},
		{"github", "env:production", gh("environment", "production"), true},
		{"github", "env:production", gh("environment", "production", "ref", "refs/tags/v1"), true},
		{"github", "env:production", gh("environment", "production-2"), false},
		{"github", "env:*", gh(), false},
		{"github", "env:production", gh("environment", "production", "event_name", "pull_request"), false},
		{"github", "protected", gh("ref_protected", "true"), true},
		{"github", "protected", gh("ref_protected", "false"), false},
		{"github", "protected", gh(), false},
		{"gitlab", "", gl(), true},
		{"gitlab", "main", gl(), true},
		{"gitlab", "main", gl("ref", "dev"), false},
		{"gitlab", "tag:v*", gl("ref", "v1", "ref_type", "tag"), true},
		{"gitlab", "main", gl("ref_type", "tag"), false},
		{"gitlab", "protected", gl(), true},
		{"gitlab", "protected", gl("ref_protected", "false"), false},
		{"gitlab", "env:review/*", gl("environment", "review/7"), true},
		// a merge request from a fork whose branch is called main
		{"gitlab", "main", gl("pipeline_source", "merge_request_event", "ref_protected", "false"), false},
		{"gitlab", "", gl("pipeline_source", "merge_request_event"), false},
		{"gitlab", "", gl("pipeline_source", "web", "ref_path", "refs/merge-requests/3/head"), false},
		{"gitlab", "", gl("pipeline_source", "external_pull_request_event"), false},
		{"gitlab", "pull_request", gl("pipeline_source", "merge_request_event"), true},
		{"gitlab", "main", gl("pipeline_source", "parent_pipeline", "ref_protected", "false"), false},
		{"gitlab", "main", gl("pipeline_source", "parent_pipeline"), true},
		{"gitlab", "", gl("pipeline_source", nil), false},
	} {
		tr := &trust{Provider: x.provider, Ref: x.ref, Repo: "acme/shop"}
		j := readJob(x.provider, x.claims)
		if got := tr.isRepo(&j) && tr.allows(&j); got != x.want {
			t.Errorf("%s ref %q with %v: %v", x.provider, x.ref, x.claims, got)
		}
	}
}

func TestKeylessCIGitLabAndCustom(t *testing.T) {
	c := newCI(t)
	c.trust(201, map[string]any{"provider": "gitlab", "repo": c.ci.URL + "/acme/shop.git", "ref": "main"})
	tok := c.exchange(200, c.ci.Token(c.lab()), "main")["token"].(string)
	c.export(200, tok, "main")
	c.no(403, "Pull requests", "main", c.lab("pipeline_source", "merge_request_event"))
	c.no(403, "child pipeline", "main", c.lab("pipeline_source", "parent_pipeline", "ref_protected", "false"))
	c.no(403, "no trust", "main", c.lab("project_id", 43))
	if l := list(c.expect(200, c.admin, "GET", c.p+"/trusts", nil), "trusts"); l[0]["repo"] != "acme/shop" || l[0]["provider"] != "gitlab" {
		t.Fatal(l)
	}
	c.trust(201, map[string]any{"provider": "custom", "repo": "system:serviceaccount:ci:deploy", "env": "dev"})
	c.exchange(200, c.ci.Token(map[string]any{"aud": c.ts.URL + "/", "sub": "system:serviceaccount:ci:deploy"}), "dev")
	c.no(403, "may read dev, not main", "main", map[string]any{"aud": c.ts.URL, "sub": "system:serviceaccount:ci:deploy"})
	c.no(403, "no trust", "dev", map[string]any{"aud": c.ts.URL, "sub": "system:serviceaccount:ci:deploy2"})
}

func TestTrustRights(t *testing.T) {
	c := newCI(t)
	in := map[string]any{"provider": "github", "issuer": c.ci.URL, "repo": "acme/shop", "env": "main"}
	c.expect(403, c.member, "POST", c.p+"/trusts", in)
	c.expect(403, c.viewer, "GET", c.p+"/trusts", nil)
	c.expect(404, c.guest, "GET", c.p+"/trusts", nil)
	c.expect(403, c.member, "GET", c.org+"/trusts", nil)
	c.expect(200, c.owner, "PATCH", c.p+"/envs/main", map[string]any{"read_role": "owner", "write_role": "owner"})
	c.trust(403, nil) // an admin can't open to CI what is closed to them
	c.expect(201, c.owner, "POST", c.p+"/trusts", in)
	c.expect(409, c.owner, "POST", c.p+"/trusts", in)
	c.expect(200, c.owner, "PATCH", c.p+"/envs/main", map[string]any{"read_role": "admin", "write_role": "admin", "approval": true})
	c.trust(201, map[string]any{"ref": "tag:v*"}) // reading doesn't need a second person
	if w := c.expect(201, c.admin, "POST", c.p+"/trusts", with(maps.Clone(in), "repo", "acme/site"))["warning"]; w == nil {
		t.Fatal("any branch may read main, and nobody said so")
	}
	for name, bad := range map[string]map[string]any{
		"no env": {"env": ""}, "unknown env": {"env": "nope"}, "repo": {"repo": "shop"}, "repo url": {"repo": "https://evil.example/a/b"}, "branch": {"ref": "a b"}, "typo": {"ref": "branch:main"},
		"empty tag": {"ref": "tag:"}, "empty env": {"ref": "env:"}, "provider": {"provider": "jenkins"}, "service": {"service": "nope"}, "issuer": {"issuer": "http://ci.example"},
		"custom github": {"provider": "custom", "issuer": githubIssuer, "repo": "repo:acme/shop:ref:refs/heads/main"}, "custom ref": {"provider": "custom", "ref": "main"},
		"custom without issuer": {"provider": "custom", "issuer": ""}, "gitlab": {"provider": "gitlab", "repo": "shop"},
	} {
		m := with(maps.Clone(in), "env", "dev")
		maps.Copy(m, bad)
		code, out := c.do(c.admin, "POST", c.p+"/trusts", m)
		if code != 400 && code != 404 {
			t.Error(name, code, out)
		}
	}
	if list(c.expect(200, c.admin, "GET", c.p+"/trusts", nil), "trusts")[0]["issuer"] != c.ci.URL {
		t.Fatal("issuer")
	}
	// the usual issuers don't have to be typed, and aren't called when a trust is made
	c.expect(201, c.admin, "POST", c.p+"/trusts", map[string]any{"provider": "github", "repo": "https://github.com/acme/shop", "env": "dev"})
	c.expect(201, c.admin, "POST", c.p+"/trusts", map[string]any{"provider": "gitlab", "repo": "https://gitlab.com/acme/team/shop", "env": "dev"})

	// the organization's own network rule counts for CI
	appOf(c.tc).db.Exec(`UPDATE orgs SET policy='{"allowed_ips":["203.0.113.0/24"]}' WHERE slug='team'`)
	c.no(403, "own network", "main", c.push())
}

func TestTrustServices(t *testing.T) {
	c := newCI(t)
	c.trust(201, map[string]any{"service": "api"})
	r := c.exchange(200, c.ci.Token(c.push()), "main")
	if r["service"] != "api" {
		t.Fatal(r)
	}
	tok := r["token"].(string)
	if m := c.expect(200, tok, "GET", c.p+"/secrets/export?format=json&env=main&service=api", nil); m["STRIPE"] != "sk" || m["K"] != "main" {
		t.Fatal(m)
	}
	c.export(403, tok, "main")
	c.trust(201, map[string]any{"service": "shared"})
	c.no(400, "several services", "main", c.push())
	ask := func(want int, svc string) map[string]any {
		return c.expect(want, "", "POST", "/api/auth/oidc", map[string]any{"token": c.ci.Token(c.push()), "project": "team/p", "env": "main", "service": svc})
	}
	if r := ask(200, "shared"); r["service"] != "shared" {
		t.Fatal(r)
	} else {
		c.export(200, r["token"].(string), "main")
		c.expect(403, r["token"].(string), "GET", c.p+"/secrets/export?format=json&env=main&service=api", nil)
	}
	if r := ask(200, "api"); r["service"] != "api" {
		t.Fatal(r)
	}
	ask(403, "web")
	// a trust never outlives what it opens
	c.expect(200, c.owner, "DELETE", c.p+"/services/api", nil)
	if l := list(c.expect(200, c.admin, "GET", c.p+"/trusts", nil), "trusts"); len(l) != 1 || l[0]["service"] != "shared" {
		t.Fatal(l)
	}
	appOf(c.tc).db.Exec(`UPDATE projects SET deleted_at=1`)
	c.no(403, "no trust in team/p", "main", c.push())
}

// nothing stands in for a server where a test only needs claims.
var nothing = &httptest.Server{URL: "https://envx.example"}
