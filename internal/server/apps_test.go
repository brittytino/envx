package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

type mcpApp struct {
	c                       *tc
	client, access, refresh string
}

func post(t *testing.T, addr string, form url.Values) (int, map[string]any) {
	t.Helper()
	r, err := http.PostForm(addr, form)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var out map[string]any
	json.NewDecoder(r.Body).Decode(&out)
	return r.StatusCode, out
}

const verifier = "a-verifier-that-is-long-enough-for-the-rules-of-pkce-1234"

func challenge() string {
	s := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(s[:])
}

// ask starts a connection the way Claude does, and returns the id of the request that the person decides about.
func ask(t *testing.T, c *tc, client, redirect string, more ...string) string {
	t.Helper()
	q := url.Values{"response_type": {"code"}, "client_id": {client}, "redirect_uri": {redirect}, "code_challenge": {challenge()}, "code_challenge_method": {"S256"}, "state": {"st"}, "resource": {c.ts.URL + "/mcp"}}
	for i := 0; i+1 < len(more); i += 2 {
		q.Set(more[i], more[i+1])
	}
	r, err := newNoRedirect().Get(c.ts.URL + "/oauth/authorize?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	return r.Header.Get("Location")
}

func connect(t *testing.T, c *tc, tok string, allow map[string]any) *mcpApp {
	t.Helper()
	reg := c.expect(201, "", "POST", "/oauth/register", map[string]any{"client_name": "Claude", "redirect_uris": []string{"https://claude.ai/api/mcp/auth_callback"}})
	client := reg["client_id"].(string)
	id := strings.TrimPrefix(ask(t, c, client, "https://claude.ai/api/mcp/auth_callback"), "/#/connect?app=")
	allow["allow"] = true
	to := c.expect(200, tok, "POST", "/api/apps/requests/"+id, allow)["redirect"].(string)
	u, _ := url.Parse(to)
	if u.Host != "claude.ai" || u.Query().Get("state") != "st" || u.Query().Get("iss") != c.ts.URL {
		t.Fatal(to)
	}
	code, out := post(t, c.ts.URL+"/oauth/token", url.Values{"grant_type": {"authorization_code"}, "code": {u.Query().Get("code")}, "client_id": {client}, "redirect_uri": {"https://claude.ai/api/mcp/auth_callback"}, "code_verifier": {verifier}})
	if code != 200 {
		t.Fatal(code, out)
	}
	return &mcpApp{c, client, out["access_token"].(string), out["refresh_token"].(string)}
}

func (m *mcpApp) rpc(head map[string]string, msg any) (int, map[string]any, http.Header) {
	b, _ := json.Marshal(msg)
	req, _ := http.NewRequest("POST", m.c.ts.URL+"/mcp", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if m.access != "" {
		req.Header.Set("Authorization", "Bearer "+m.access)
	}
	for k, v := range head {
		req.Header.Set(k, v)
	}
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		m.c.t.Fatal(err)
	}
	defer r.Body.Close()
	raw, _ := io.ReadAll(r.Body)
	var out map[string]any
	json.Unmarshal(raw, &out)
	return r.StatusCode, out, r.Header
}

// call runs a tool and returns its text.
func (m *mcpApp) call(name string, args map[string]any) (string, bool) {
	m.c.t.Helper()
	code, out, _ := m.rpc(map[string]string{"MCP-Protocol-Version": "2025-11-25"}, map[string]any{"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": map[string]any{"name": name, "arguments": args}})
	res, ok := out["result"].(map[string]any)
	if code != 200 || !ok {
		m.c.t.Fatalf("%s: %d %v", name, code, out)
	}
	return res["content"].([]any)[0].(map[string]any)["text"].(string), res["isError"].(bool)
}

func (m *mcpApp) ok(name string, args map[string]any, has ...string) string {
	m.c.t.Helper()
	s, bad := m.call(name, args)
	if bad {
		m.c.t.Fatalf("%s failed: %s", name, s)
	}
	for _, h := range has {
		if !strings.Contains(s, h) {
			m.c.t.Fatalf("%s: %q is missing in %s", name, h, s)
		}
	}
	return s
}

func (m *mcpApp) no(name string, args map[string]any, has string) {
	m.c.t.Helper()
	if s, bad := m.call(name, args); !bad || !strings.Contains(s, has) {
		m.c.t.Fatalf("%s should fail with %q: %v %s", name, has, bad, s)
	}
}

func shop(c *tc) (string, string) {
	alice := c.signup("alice@x.io", "")
	c.expect(201, alice, "POST", "/api/orgs", map[string]any{"name": "Acme"})
	c.expect(201, alice, "POST", "/api/orgs/acme/projects", map[string]any{"name": "shop", "services": []map[string]string{{"name": "api", "path": "apps/api"}}})
	p := "/api/orgs/acme/projects/shop"
	c.expect(200, alice, "PUT", p+"/secrets", map[string]any{"env": "dev", "set": map[string]string{"DB": "dev-db-password", "LOG": "debug"}})
	c.expect(200, alice, "PUT", p+"/secrets", map[string]any{"env": "dev", "service": "api", "set": map[string]string{"KEY": "api-key-value"}})
	asBrowser(c, alice)
	return alice, p
}

func joins(c *tc, admin, email, role string) string {
	c.t.Helper()
	l := c.expect(201, admin, "POST", "/api/orgs/acme/invites", map[string]any{"email": email, "role": role, "link": true})["link"].(string)
	return asBrowser(c, c.signup(email, l[strings.LastIndex(l, "/")+1:]))
}

func TestConnectorTools(t *testing.T) {
	c := newTest(t)
	alice, p := shop(c)
	names := connect(t, c, alice, map[string]any{})
	write := connect(t, c, alice, map[string]any{"write": true})
	all := connect(t, c, alice, map[string]any{"write": true, "values": true})

	names.ok("list_projects", nil, `"slug":"shop"`, `"organization":"acme"`)
	names.ok("get_project", map[string]any{"project": "Shop"}, `"environment":"dev"`, `"name":"api"`)
	s := names.ok("list_variables", map[string]any{"project": "shop", "environment": "dev", "service": "api"}, `"DB"`, `"KEY"`)
	if strings.Contains(s, "password") || strings.Contains(s, "api-key-value") {
		t.Fatal("a value got out: " + s)
	}
	names.ok("compare_environments", map[string]any{"project": "shop"}, `"main":["DB","LOG"]`)
	names.ok("check_names", map[string]any{"project": "shop", "names": []string{"DB", "NEW"}}, `"dev":["NEW"]`, `"stored_but_not_in_your_list":["LOG"]`)
	names.ok("recent_changes", map[string]any{"project": "shop", "environment": "dev"}, "alice@x.io")
	names.no("set_variables", map[string]any{"project": "shop", "environment": "dev", "set": map[string]string{"A": "1"}}, "only allowed you to look")
	names.no("get_values", map[string]any{"project": "shop", "environment": "dev", "names": []string{"DB"}}, "didn't allow")
	write.no("get_values", map[string]any{"project": "shop", "environment": "dev", "names": []string{"DB"}}, "didn't allow")
	names.no("get_project", map[string]any{"project": "nope"}, "no project called")
	names.no("get_project", map[string]any{"project": "shop", "evil": 1}, "don't fit")
	names.no("get_project", map[string]any{"project": "shop", "environment": "dev"}, "no argument")

	// values are read only with their own permission, and the log says what was read and through what
	s = all.ok("get_values", map[string]any{"project": "shop", "environment": "dev", "names": []string{"DB", "GONE"}}, `"DB":"dev-db-password"`, `"not_found":["GONE"]`)
	if strings.Contains(s, "debug") {
		t.Fatal("more than was asked for: " + s)
	}
	log := c.expect(200, alice, "GET", "/api/orgs/acme/audit?q=Claude", nil)
	if b, _ := json.Marshal(log); !strings.Contains(string(b), "1 key: DB (through Claude)") {
		t.Fatalf("%s", b)
	}

	// changing things without seeing them
	write.ok("set_variables", map[string]any{"project": "shop", "environment": "dev", "set": map[string]string{"LOG": "info"}}, `"changed":["LOG"]`)
	s = write.ok("generate_variable", map[string]any{"project": "shop", "environment": "main", "name": "SESSION_SECRET"}, `"created":["SESSION_SECRET"]`)
	write.no("generate_variable", map[string]any{"project": "shop", "environment": "main", "name": "SESSION_SECRET"}, "exists already")
	got := c.expect(200, alice, "GET", p+"/secrets?env=main", nil)["secrets"].([]any)[0].(map[string]any)["value"].(string)
	if len(got) != 43 || strings.Contains(s, got) {
		t.Fatal(got, s)
	}
	s = write.ok("copy_variables", map[string]any{"project": "shop", "from": "dev", "to": "main"}, `"created":["DB","LOG"]`)
	if strings.Contains(s, "password") {
		t.Fatal("copying showed a value: " + s)
	}
	write.ok("copy_variables", map[string]any{"project": "shop", "from": "dev", "to": "main"}, "nothing to copy")
	c.expect(200, alice, "PUT", p+"/secrets", map[string]any{"env": "dev", "set": map[string]string{"DB": "newer"}})
	write.ok("copy_variables", map[string]any{"project": "shop", "from": "dev", "to": "main", "names": []string{"DB"}}, `"kept_existing":["DB"]`)
	write.ok("copy_variables", map[string]any{"project": "shop", "from": "dev", "to": "main", "names": []string{"DB"}, "overwrite": true}, `"changed":["DB"]`)
	write.ok("delete_variables", map[string]any{"project": "shop", "environment": "main", "names": []string{"LOG"}}, `"deleted":["LOG"]`)

	// where a second person has to approve, the app can only ask
	joins(c, alice, "carol@x.io", "admin")
	c.expect(200, alice, "PATCH", p+"/envs/main", map[string]any{"approval": true})
	write.ok("set_variables", map[string]any{"project": "shop", "environment": "main", "set": map[string]string{"DB": "x"}, "reason": "moving house"}, "waiting for approval")
	names.ok("recent_changes", map[string]any{"project": "shop", "environment": "main"}, "moving house", "pending")

	// the organization has the last word, also over connections that exist
	c.expect(200, alice, "PUT", "/api/orgs/acme/policy", map[string]any{"ai_apps": "names"})
	all.no("get_values", map[string]any{"project": "shop", "environment": "dev", "names": []string{"DB"}}, "only names")
	all.ok("copy_variables", map[string]any{"project": "shop", "from": "dev", "to": "stage"}, "created")
	c.expect(200, alice, "PUT", "/api/orgs/acme/policy", map[string]any{"ai_apps": "off"})
	all.no("list_variables", map[string]any{"project": "shop", "environment": "dev"}, "doesn't allow connected apps")
	all.ok("list_projects", nil, "doesn't allow connected apps")
	c.expect(400, alice, "PUT", "/api/orgs/acme/policy", map[string]any{"ai_apps": "maybe"})
	c.expect(200, alice, "GET", p, nil) // people aren't affected
}

func TestConnectorRespectsRoles(t *testing.T) {
	c := newTest(t)
	alice, p := shop(c)
	c.expect(200, alice, "PUT", p+"/secrets", map[string]any{"env": "main", "set": map[string]string{"DB": "production-db"}})
	bob := joins(c, alice, "bob@x.io", "viewer")
	m := connect(t, c, bob, map[string]any{"write": true, "values": true})
	if s, bad := m.call("get_values", map[string]any{"project": "shop", "environment": "main", "names": []string{"DB"}}); !bad || strings.Contains(s, "production-db") {
		t.Fatal(s)
	}
	m.no("set_variables", map[string]any{"project": "shop", "environment": "main", "set": map[string]string{"A": "1"}}, "write access")
	m.no("copy_variables", map[string]any{"project": "shop", "from": "main", "to": "dev"}, "access")
	c.expect(200, alice, "DELETE", "/api/orgs/acme/members/"+c.expect(200, bob, "GET", "/api/me", nil)["user"].(map[string]any)["id"].(string), nil)
	m.no("get_project", map[string]any{"project": "shop"}, "no project called")
}

func TestConnectorProtocol(t *testing.T) {
	c := newTest(t)
	alice, _ := shop(c)
	m := connect(t, c, alice, map[string]any{"write": true})
	msg := func(method string, params any) map[string]any {
		return map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
	}
	// strangers learn where to sign in
	code, _, h := (&mcpApp{c: c}).rpc(nil, msg("tools/list", nil))
	if code != 401 || !strings.Contains(h.Get("WWW-Authenticate"), c.ts.URL+"/.well-known/oauth-protected-resource/mcp") {
		t.Fatal(code, h)
	}
	if d := c.expect(200, "", "GET", "/.well-known/oauth-protected-resource/mcp", nil); d["resource"] != c.ts.URL+"/mcp" {
		t.Fatal(d)
	}
	if d := c.expect(200, "", "GET", "/.well-known/oauth-authorization-server", nil); d["issuer"] != c.ts.URL {
		t.Fatal(d)
	}
	// the older handshake
	for ask, want := range map[string]string{"2025-06-18": "2025-06-18", "2024-01-01": "2025-11-25"} {
		_, out, _ := m.rpc(nil, msg("initialize", map[string]any{"protocolVersion": ask, "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "x", "version": "1"}}))
		if out["result"].(map[string]any)["protocolVersion"] != want {
			t.Fatal(out)
		}
	}
	if code, _, _ := m.rpc(nil, map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); code != 202 {
		t.Fatal(code)
	}
	_, out, _ := m.rpc(map[string]string{"MCP-Protocol-Version": "2025-06-18"}, msg("tools/list", nil))
	tools := out["result"].(map[string]any)["tools"].([]any)
	if b, _ := json.Marshal(tools); strings.Contains(string(b), "get_values") || !strings.Contains(string(b), "generate_variable") {
		t.Fatalf("the list must fit what was allowed: %s", b)
	}
	// the newest one
	meta := func(v string, more map[string]any) map[string]any {
		p := map[string]any{"_meta": map[string]any{"io.modelcontextprotocol/protocolVersion": v}}
		for k, x := range more {
			p[k] = x
		}
		return p
	}
	head := func(method, name string) map[string]string {
		return map[string]string{"MCP-Protocol-Version": mcpNew, "Mcp-Method": method, "Mcp-Name": name}
	}
	code, out, _ = m.rpc(head("server/discover", ""), msg("server/discover", meta(mcpNew, nil)))
	if r := out["result"].(map[string]any); code != 200 || r["resultType"] != "complete" || r["supportedVersions"].([]any)[0] != mcpNew {
		t.Fatal(code, out)
	}
	call := meta(mcpNew, map[string]any{"name": "list_projects", "arguments": map[string]any{}})
	if code, out, _ = m.rpc(head("tools/call", "list_projects"), msg("tools/call", call)); code != 200 || out["result"].(map[string]any)["isError"] != false {
		t.Fatal(code, out)
	}
	if code, _, _ = m.rpc(head("tools/call", "=?base64?"+base64.StdEncoding.EncodeToString([]byte("list_projects"))+"?="), msg("tools/call", call)); code != 200 {
		t.Fatal(code)
	}
	for _, x := range []struct {
		head   map[string]string
		msg    map[string]any
		status int
		code   float64
	}{
		{head("tools/call", "set_variables"), msg("tools/call", call), 400, -32020},
		{head("tools/list", "list_projects"), msg("tools/call", call), 400, -32020},
		{nil, msg("tools/list", meta(mcpNew, nil)), 400, -32020},
		{map[string]string{"MCP-Protocol-Version": "2099-01-01", "Mcp-Method": "tools/list"}, msg("tools/list", meta("2099-01-01", nil)), 400, -32022},
		{head("nope", ""), msg("nope", meta(mcpNew, nil)), 404, -32601},
		{nil, msg("nope", nil), 200, -32601},
	} {
		code, out, _ := m.rpc(x.head, x.msg)
		if e, _ := out["error"].(map[string]any); code != x.status || e["code"] != x.code {
			t.Fatal(x, code, out)
		}
	}
	r, _ := http.Get(c.ts.URL + "/mcp")
	if r.StatusCode != 405 {
		t.Fatal(r.StatusCode)
	}
}

func TestConnectorSignIn(t *testing.T) {
	c := newTestWith(t, func(cfg *Config) { cfg.AppHosts = []string{"agent.acme.dev"} })
	alice, _ := shop(c)
	// envx only answers to known websites and to this computer
	for _, u := range []string{"https://evil.example/cb", "http://claude.ai/cb", "https://claude.ai.evil.example/cb", "https://claude.ai:8443/cb", "https://x@claude.ai/cb", "claude://cb", "https://claude.ai/cb#x", "http://localhost.evil.example/cb"} {
		c.expect(400, "", "POST", "/oauth/register", map[string]any{"client_name": "Claude", "redirect_uris": []string{u}})
	}
	c.expect(201, "", "POST", "/oauth/register", map[string]any{"redirect_uris": []string{"https://agent.acme.dev/cb"}})
	code := c.expect(201, "", "POST", "/oauth/register", map[string]any{"client_name": "Claude Code", "redirect_uris": []string{"http://localhost:1234/callback"}})
	client := code["client_id"].(string)

	bad := func(where string) {
		t.Helper()
		if !strings.HasPrefix(where, "/#/connect?error=") {
			t.Fatal(where)
		}
	}
	bad(ask(t, c, "app_unknown", "http://localhost:1234/callback"))
	bad(ask(t, c, client, "http://localhost:1234/other"))
	bad(ask(t, c, client, "http://127.0.0.1:1234/callback"))
	bad(ask(t, c, client, "https://claude.ai/api/mcp/auth_callback"))
	if l := ask(t, c, client, "http://localhost:9/callback", "code_challenge_method", "plain"); !strings.HasPrefix(l, "http://localhost:9/callback?error=invalid_request") {
		t.Fatal(l)
	}
	if l := ask(t, c, client, "http://localhost:9/callback", "resource", "https://other.example/mcp"); !strings.Contains(l, "error=invalid_target") {
		t.Fatal(l)
	}

	// the person decides, in a browser and shortly after signing in
	id := strings.TrimPrefix(ask(t, c, client, "http://localhost:777/callback"), "/#/connect?app=") // another port is fine
	if d := c.expect(200, alice, "GET", "/api/apps/requests/"+id, nil); d["name"] != "Claude Code" || d["host"] != "" || d["official"] != false {
		t.Fatal(d)
	}
	c.expect(401, "", "POST", "/api/apps/requests/"+id, map[string]any{"allow": true})
	db := appOf(c).db
	db.Exec(`UPDATE tokens SET kind='cli'`)
	c.expect(403, alice, "POST", "/api/apps/requests/"+id, map[string]any{"allow": true})
	db.Exec(`UPDATE tokens SET kind='session',created_at=created_at-3600`)
	if d := c.expect(403, alice, "POST", "/api/apps/requests/"+id, map[string]any{"allow": true}); d["why"] != "session_old" {
		t.Fatal(d)
	}
	db.Exec(`UPDATE tokens SET created_at=created_at+3600`)
	to := c.expect(200, alice, "POST", "/api/apps/requests/"+id, map[string]any{"allow": true, "write": true})["redirect"].(string)
	c.expect(404, alice, "POST", "/api/apps/requests/"+id, map[string]any{"allow": true}) // once
	u, _ := url.Parse(to)
	form := func(more ...string) url.Values {
		f := url.Values{"grant_type": {"authorization_code"}, "code": {u.Query().Get("code")}, "client_id": {client}, "redirect_uri": {"http://localhost:777/callback"}, "code_verifier": {verifier}}
		for i := 0; i+1 < len(more); i += 2 {
			f.Set(more[i], more[i+1])
		}
		return f
	}
	tokens := c.ts.URL + "/oauth/token"
	st, got := post(t, tokens, form())
	if st != 200 || got["token_type"] != "Bearer" {
		t.Fatal(st, got)
	}
	m := &mcpApp{c: c, access: got["access_token"].(string)}
	m.ok("list_projects", nil)
	c.expect(401, m.access, "GET", "/api/me", nil) // the token is good for the connector and nothing else
	if st, _, _ := (&mcpApp{c: c, access: alice}).rpc(nil, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"}); st != 401 {
		t.Fatal("other tokens must not work at /mcp")
	}

	// refreshing replaces both tokens; the one before works a moment longer, and later ends the connection
	refresh := func(tok string) (int, map[string]any) {
		return post(t, tokens, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok}, "client_id": {client}})
	}
	first := got["refresh_token"].(string)
	st, second := refresh(first)
	if st != 200 || second["refresh_token"] == first {
		t.Fatal(st, second)
	}
	if st, _, _ := m.rpc(nil, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"}); st != 200 {
		t.Fatal("a request under way must not fail because of a refresh")
	}
	db.Exec(`UPDATE app_tokens SET replaced_at=replaced_at-600 WHERE replaced_at>0`)
	if st, _, _ := m.rpc(nil, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"}); st != 401 {
		t.Fatal("the old access token still works")
	}
	m.access = second["access_token"].(string)
	m.ok("list_projects", nil)
	if st, e := refresh(first); st != 400 || e["error"] != "invalid_grant" {
		t.Fatal(st, e)
	}
	if st, _ := refresh(second["refresh_token"].(string)); st != 400 {
		t.Fatal("a stolen refresh token must end the connection")
	}

	// a code works once; using it again takes back what it gave
	again := func(f func() url.Values) (int, map[string]any) {
		id := strings.TrimPrefix(ask(t, c, client, "http://localhost:777/callback"), "/#/connect?app=")
		u, _ = url.Parse(c.expect(200, alice, "POST", "/api/apps/requests/"+id, map[string]any{"allow": true})["redirect"].(string))
		return post(t, tokens, f())
	}
	if st, _ := again(func() url.Values { return form("code_verifier", "wrong") }); st != 400 {
		t.Fatal(st)
	}
	if st, _ := again(func() url.Values { return form("redirect_uri", "http://localhost:1/callback") }); st != 400 {
		t.Fatal(st)
	}
	st, got = again(func() url.Values { return form() })
	if st2, _ := post(t, tokens, form()); st != 200 || st2 != 400 {
		t.Fatal(st, st2)
	}
	m.access = got["access_token"].(string)
	if st, _, _ := m.rpc(nil, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"}); st != 401 {
		t.Fatal("still connected after its code was used twice")
	}
	// saying no
	id = strings.TrimPrefix(ask(t, c, client, "http://localhost:777/callback"), "/#/connect?app=")
	if l := c.expect(200, alice, "POST", "/api/apps/requests/"+id, map[string]any{"allow": false})["redirect"].(string); !strings.Contains(l, "error=access_denied") {
		t.Fatal(l)
	}

	// the person can end it, and so does a new password
	st, got = again(func() url.Values { return form() })
	l := c.expect(200, alice, "GET", "/api/me/apps", nil)["apps"].([]any)
	if st != 200 || len(l) != 1 {
		t.Fatal(st, l)
	}
	if b, _ := json.Marshal(c.expect(200, alice, "GET", "/api/orgs/acme/apps", nil)); !strings.Contains(string(b), "alice@x.io") {
		t.Fatalf("%s", b)
	}
	c.expect(200, alice, "DELETE", "/api/me/apps/"+l[0].(map[string]any)["id"].(string), nil)
	if st, _ := refresh(got["refresh_token"].(string)); st != 400 {
		t.Fatal(st)
	}
	again(func() url.Values { return form() })
	c.expect(200, alice, "POST", "/api/me/password", map[string]any{"current": "correct-horse-battery", "new": "another-horse-battery"})
	if l := c.expect(200, alice, "GET", "/api/me/apps", nil)["apps"].([]any); len(l) != 0 {
		t.Fatal("apps survive a new password: ", l)
	}
}

// An app and somebody with a copy of its token can't both go on.
func TestConnectorStolenRefresh(t *testing.T) {
	c := newTest(t)
	db := appOf(c).db
	alice, _ := shop(c)
	refresh := func(tok string) (string, bool) {
		st, d := post(t, c.ts.URL+"/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok}})
		s, _ := d["refresh_token"].(string)
		return s, st == 200
	}
	later := func(s int) { db.Exec(`UPDATE app_tokens SET replaced_at=replaced_at-? WHERE replaced_at>0`, s) }

	// two refreshes at once: both answers work, whichever the app keeps
	m := connect(t, c, alice, map[string]any{})
	r1, ok1 := refresh(m.refresh)
	r2, ok2 := refresh(m.refresh)
	r3, ok3 := refresh(r1)
	if !ok1 || !ok2 || !ok3 {
		t.Fatal("an honest app lost its connection")
	}
	later(600) // the other one comes back much later: somebody else has it
	if _, ok := refresh(r2); ok {
		t.Fatal("two holders")
	}
	if _, ok := refresh(r3); ok {
		t.Fatal("the connection must end for both")
	}

	// using an old one again and again doesn't keep it alive
	m = connect(t, c, alice, map[string]any{})
	refresh(m.refresh)
	later(100)
	if _, ok := refresh(m.refresh); !ok {
		t.Fatal("still within the time")
	}
	later(100)
	if _, ok := refresh(m.refresh); ok {
		t.Fatal("an old token was extended")
	}
}

// An app that may not read values can't find them out by guessing either.
func TestConnectorCannotGuess(t *testing.T) {
	c := newTest(t)
	alice, p := shop(c)
	for _, how := range []string{"scope", "rule"} {
		if how == "rule" {
			c.expect(200, alice, "PUT", "/api/orgs/acme/policy", map[string]any{"ai_apps": "names"})
		}
		m := connect(t, c, alice, map[string]any{"write": true, "values": how == "rule"})
		m.ok("set_variables", map[string]any{"project": "shop", "environment": "dev", "set": map[string]string{"PROBE": "${DB}"}})
		right := m.ok("set_variables", map[string]any{"project": "shop", "environment": "dev", "set": map[string]string{"PROBE": "dev-db-password"}})
		m.ok("set_variables", map[string]any{"project": "shop", "environment": "dev", "set": map[string]string{"PROBE": "${DB}"}})
		wrong := m.ok("set_variables", map[string]any{"project": "shop", "environment": "dev", "set": map[string]string{"PROBE": "a-wrong-guess"}})
		if right != wrong {
			t.Fatalf("%s: a right guess shows\n%s\n%s", how, right, wrong)
		}
	}
	// people still don't get a new version for the same value
	if d := c.expect(200, alice, "PUT", p+"/secrets", map[string]any{"env": "dev", "set": map[string]string{"LOG": "debug"}}); d["unchanged"] != 1.0 {
		t.Fatal(d)
	}
	c.expect(200, alice, "PUT", "/api/orgs/acme/policy", map[string]any{"ai_apps": ""})
	m := connect(t, c, alice, map[string]any{"values": true})
	m.no("get_values", map[string]any{"project": "shop", "environment": "dev", "names": []string{""}}, "not the name")
}
