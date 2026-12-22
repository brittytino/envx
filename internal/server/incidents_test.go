package server

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func itemNames(items []map[string]any) (out []string) {
	for _, i := range items {
		out = append(out, i["env"].(string)+"/"+i["service"].(string)+" "+i["key"].(string)+map[bool]string{true: " " + text(i["state"])}[i["state"] != nil])
	}
	return
}

func text(v any) string { s, _ := v.(string); return s }

func TestIncident(t *testing.T) {
	c, f, alice, p := hostedShop(t)
	inc := "/api/orgs/acme/incidents"
	c.expect(200, alice, "PUT", p+"/secrets", map[string]any{"env": "dev", "service": "api", "set": map[string]string{"LOG": "api-own"}})
	c.expect(201, alice, "POST", p+"/hosting", map[string]any{"provider": "heroku", "token": "tok-secret", "env": "dev", "service": "api", "prefix": "X_", "place": map[string]string{"app": "shop"}})
	waitFor(t, "sent", f.has(map[string]string{"X_DB": "dev-db-password", "X_LOG": "api-own", "X_KEY": "api-key-value"}))
	waitFor(t, "state", func() bool { return hostRow(c, alice, p)["state"] == "ok" })
	c.expect(200, alice, "PUT", p+"/secrets", map[string]any{"env": "stage", "set": map[string]string{"DB": "never-sent-there"}})

	// the preview has the variables behind what was sent: the shared DB, and api's own LOG rather than the shared one
	got := list(c.expect(200, alice, "POST", inc, map[string]any{"provider": "heroku", "preview": true}), "items")
	want := []string{"dev/api KEY", "dev/api LOG", "dev/shared DB"}
	if n := itemNames(got); !slices.Equal(n, want) {
		t.Fatal(n)
	}
	c.expect(400, alice, "POST", inc, map[string]any{"provider": "render"}) // nothing was sent there
	c.expect(400, alice, "POST", inc, map[string]any{"provider": "nonsense"})
	c.expect(400, alice, "POST", inc, map[string]any{})
	if n := itemNames(list(c.expect(200, alice, "POST", inc, map[string]any{"words": "db", "preview": true}), "items")); !slices.Equal(n, []string{"stage/shared DB", "dev/shared DB"}) {
		t.Fatal(n)
	}

	d := c.expect(200, alice, "GET", inc, nil)
	if s := list(d, "sources"); len(s) != 1 || s[0]["id"] != "heroku" || s[0]["variables"] != 3.0 {
		t.Fatal(d)
	}
	id := c.expect(201, alice, "POST", inc, map[string]any{"provider": "heroku", "title": "Heroku, December"})["id"].(string)
	due := list(c.expect(200, alice, "GET", "/api/orgs/acme/due", nil), "values")
	if len(due) != 3 || !strings.Contains(due[0]["why"].(string), "Heroku, December") {
		t.Fatal(due)
	}

	state := func() []string { return itemNames(list(c.expect(200, alice, "GET", inc+"/"+id, nil), "items")) }
	set := func(svc, k, v string) {
		c.expect(200, alice, "PUT", p+"/secrets", map[string]any{"env": "dev", "service": svc, "set": map[string]string{k: v}})
	}
	set("", "DB", "new-password")
	if s := state(); !slices.Equal(s, []string{"dev/api KEY open", "dev/api LOG open", "dev/shared DB done"}) {
		t.Fatal(s)
	}
	set("", "DB", "dev-db-password") // the one that got out is back
	if s := state(); s[2] != "dev/shared DB open" {
		t.Fatal(s)
	}
	c.expect(200, alice, "PUT", p+"/secrets", map[string]any{"env": "dev", "service": "api", "delete": []string{"KEY"}})
	items := list(c.expect(200, alice, "GET", inc+"/"+id, nil), "items")
	c.expect(200, alice, "PATCH", inc+"/"+id, map[string]any{"skip": []any{items[1]["id"]}})
	if s := state(); !slices.Equal(s, []string{"dev/api KEY done", "dev/api LOG skipped", "dev/shared DB open"}) {
		t.Fatal(s)
	}
	if due := list(c.expect(200, alice, "GET", "/api/orgs/acme/due", nil), "values"); len(due) != 0 { // DB got a value, LOG doesn't matter
		t.Fatal(due)
	}
	if r := c.expect(200, alice, "POST", inc+"/"+id+"/close", nil); r["open"] != 1.0 {
		t.Fatal(r)
	}
	c.expect(409, alice, "POST", inc+"/"+id+"/close", nil)

	// members can't, and nobody reaches another organization's lists
	bob := joins(c, alice, "bob@x.io", "member")
	c.expect(403, bob, "GET", inc, nil)
	c.expect(201, bob, "POST", "/api/orgs", map[string]any{"name": "Other"})
	c.expect(404, bob, "GET", "/api/orgs/other/incidents/"+id, nil)
	c.expect(404, bob, "PATCH", "/api/orgs/other/incidents/"+id, map[string]any{"skip": []any{items[1]["id"]}})
}

// Whatever happens in envx, the list has what the provider still has.
func TestIncidentKeepsTrack(t *testing.T) {
	c, f, alice, p := hostedShop(t)
	inc := "/api/orgs/acme/incidents"
	put := func(svc string, set map[string]string, del ...string) {
		c.expect(200, alice, "PUT", p+"/secrets", map[string]any{"env": "dev", "service": svc, "set": set, "delete": del})
	}
	put("api", map[string]string{"URL": "pg://u:dev-db-password@h"})
	c.expect(201, alice, "POST", p+"/hosting", map[string]any{"provider": "heroku", "token": "tok-secret", "env": "dev", "service": "api", "place": map[string]string{"app": "shop"}})
	waitFor(t, "sent", f.has(map[string]string{"DB": "dev-db-password", "KEY": "api-key-value", "LOG": "debug", "URL": "pg://u:dev-db-password@h"}))
	waitFor(t, "state", func() bool { return hostRow(c, alice, p)["state"] == "ok" })
	preview := func() []string {
		return itemNames(list(c.expect(200, alice, "POST", inc, map[string]any{"provider": "heroku", "preview": true}), "items"))
	}
	want := func(what string, w ...string) {
		t.Helper()
		if n := preview(); !slices.Equal(n, w) {
			t.Fatalf("%s: %q", what, n)
		}
	}
	all := []string{"dev/api KEY", "dev/api URL", "dev/shared DB", "dev/shared LOG"}
	want("sent", all...)
	id := c.expect(201, alice, "POST", inc, map[string]any{"provider": "heroku"})["id"].(string)
	state := func() string {
		return strings.Join(itemNames(list(c.expect(200, alice, "GET", inc+"/"+id, nil), "items")), ", ")
	}

	// automatic sending is off from here on, so the provider keeps what it has
	tid := hostRow(c, alice, p)["id"].(string)
	c.expect(200, alice, "PATCH", p+"/hosting/targets/"+tid, map[string]any{"auto": false})
	put("api", map[string]string{"URL": "pg://u:${DB}@h", "LOG": "api-own"})
	want("the shared one was sent, not the new one of the service", all...)
	if s := state(); s != "dev/api KEY open, dev/api URL open, dev/shared DB open, dev/shared LOG open" {
		t.Fatal("the same password in another form is not replaced:", s)
	}
	put("", map[string]string{"DB": "new-password"})
	if s := state(); s != "dev/api KEY open, dev/api URL done, dev/shared DB done, dev/shared LOG open" {
		t.Fatal(s)
	}
	put("api", nil, "KEY")
	want("deleted in envx, but not there", all...)

	c.expect(200, alice, "DELETE", p+"/hosting/targets/"+tid, nil)
	want("disconnected", all...)
	id = c.expect(201, alice, "POST", inc, map[string]any{"provider": "heroku"})["id"].(string)
	const later = "dev/api KEY open, dev/api URL done, dev/shared DB done, dev/shared LOG open"
	if s := state(); s != later {
		t.Fatal(s)
	}
	c.expect(200, alice, "DELETE", p, nil)
	want("in the trash", all...)
	if s := state(); s != later {
		t.Fatal("in the trash:", s)
	}
	appOf(c).db.Exec(`DELETE FROM projects`)
	want("deleted for good", "dev/api DB", "dev/api KEY", "dev/api LOG", "dev/api URL")
	if s := state(); s != later && s != "dev/api KEY open, dev/api URL done, dev/shared DB done, dev/shared LOG open" {
		t.Fatal("deleted for good:", s)
	}
}

func TestIncidentPurged(t *testing.T) {
	c, f, alice, p := hostedShop(t)
	c.expect(201, alice, "POST", p+"/hosting", map[string]any{"provider": "heroku", "token": "tok-secret", "env": "dev", "place": map[string]string{"app": "shop"}})
	waitFor(t, "sent", f.has(map[string]string{"DB": "dev-db-password", "LOG": "debug"}))
	waitFor(t, "state", func() bool { return hostRow(c, alice, p)["state"] == "ok" })
	c.expect(200, alice, "DELETE", p+"/hosting/targets/"+hostRow(c, alice, p)["id"].(string)+"?purge=1", nil)
	if s := list(c.expect(200, alice, "GET", "/api/orgs/acme/incidents", nil), "sources"); len(s) != 0 {
		t.Fatal("envx deleted them there:", s)
	}
}

func TestIncidentHidesNames(t *testing.T) {
	c, _, alice, p := hostedShop(t)
	bob := joins(c, alice, "bob@x.io", "admin")
	c.expect(200, alice, "PUT", p+"/secrets", map[string]any{"env": "main", "set": map[string]string{"STRIPE_KEY": "sk_test_1234567890"}})
	c.expect(200, alice, "PUT", p+"/secrets", map[string]any{"env": "dev", "set": map[string]string{"STRIPE_KEY": "sk_test_0987654321"}})
	appOf(c).db.Exec(`UPDATE environments SET read_role='owner',write_role='owner' WHERE slug='main'`)
	c.expect(200, alice, "PUT", "/api/orgs/acme/policy", map[string]any{"hide_names": true})
	inc, ask := "/api/orgs/acme/incidents", map[string]any{"words": "stripe", "preview": true}
	d := c.expect(200, bob, "POST", inc, ask)
	if n := itemNames(list(d, "items")); !slices.Equal(n, []string{"dev/shared STRIPE_KEY"}) || d["hidden"] != 1.0 {
		t.Fatal(d)
	}
	if d := c.expect(200, alice, "POST", inc, ask); len(list(d, "items")) != 2 {
		t.Fatal(d)
	}
	id := c.expect(201, alice, "POST", inc, map[string]any{"words": "stripe"})["id"].(string)
	d = c.expect(200, bob, "GET", inc+"/"+id, nil)
	if len(list(d, "items")) != 1 || d["hidden"] != 1.0 || d["incident"].(map[string]any)["open"] != 2.0 {
		t.Fatal(d)
	}
}

func TestSpecs(t *testing.T) {
	c := newTest(t)
	alice, p := shop(c)
	bob, eve := joins(c, alice, "bob@x.io", "member"), joins(c, alice, "eve@x.io", "viewer")
	put := func(code int, tok string, svc string, specs ...map[string]any) map[string]any {
		return c.expect(code, tok, "PUT", p+"/specs", map[string]any{"service": svc, "specs": specs})
	}
	put(403, eve, "", map[string]any{"key": "DB", "required": []string{"*"}})
	put(403, bob, "", map[string]any{"key": "DB", "required": []string{"*"}}) // it would hold the deployments of main
	put(403, bob, "", map[string]any{"key": "STRIPE_KEY", "required": []string{"production"}})
	put(200, alice, "", map[string]any{"key": "DB", "required": []string{"*"}}, map[string]any{"key": "STRIPE_KEY", "required": []string{"production"}})
	put(403, bob, "", map[string]any{"key": "STRIPE_KEY"})                                 // or stop holding them
	put(403, bob, "api", map[string]any{"key": "STRIPE_KEY", "about": "without required"}) // also for one service
	put(200, bob, "", map[string]any{"key": "DB", "required": []string{"*"}, "about": "Main database"},
		map[string]any{"key": "PORT", "kind": "number"})
	put(200, bob, "api", map[string]any{"key": "PORT", "kind": "url"})
	put(400, bob, "", map[string]any{"key": "A B"})
	put(400, bob, "", map[string]any{"key": "A", "kind": "date"})
	put(404, bob, "", map[string]any{"key": "A", "required": []string{"moon"}})
	put(400, bob, "", map[string]any{"key": "STRIPE_KEY", "example": "sk_" + "live_4f9aK2mPq8ZxR7vB"})

	s := list(c.expect(200, eve, "GET", p+"/specs?service=api", nil), "specs")
	if len(s) != 3 || s[1]["kind"] != "url" || s[1]["scope"] != "api" || s[2]["required"].([]any)[0] != "main" {
		t.Fatal(s)
	}
	c.expect(200, alice, "PUT", p+"/secrets", map[string]any{"env": "dev", "set": map[string]string{"PORT": "80a"}})
	check := func(code int, tok, env, svc string) string {
		d := c.expect(code, tok, "GET", p+"/secrets/check?env="+env+"&service="+svc, nil)
		return toJSON([]any{d["missing"], d["wrong"], d["values_checked"]})
	}
	if s := check(200, bob, "dev", ""); s != `[[],{"PORT":"is not a number"},true]` {
		t.Fatal(s)
	}
	c.expect(200, alice, "PUT", p+"/secrets", map[string]any{"env": "main", "set": map[string]string{"DB": "", "PORT": "x"}})
	if s := check(200, bob, "main", ""); s != `[["STRIPE_KEY"],{},false]` { // closed: names, nothing about values
		t.Fatal(s)
	}
	if s := check(200, alice, "main", ""); s != `[["DB","STRIPE_KEY"],{"PORT":"is not a number"},true]` {
		t.Fatal(s)
	}
	c.expect(200, alice, "PUT", "/api/orgs/acme/policy", map[string]any{"hide_names": true})
	c.expect(403, bob, "GET", p+"/secrets/check?env=main", nil)
	if s := list(c.expect(200, bob, "GET", p+"/specs", nil), "specs"); len(s) != 2 {
		t.Fatal(s) // STRIPE_KEY only exists where bob may not look
	}

	// what bob can't see survives his edit
	put(200, alice, "", map[string]any{"key": "BOTH", "required": []string{"dev", "main"}})
	b := list(c.expect(200, bob, "GET", p+"/specs", nil), "specs")[0]
	if b["key"] != "BOTH" || toJSON(b["required"]) != `["dev"]` || b["hidden"] != true {
		t.Fatal(b)
	}
	put(200, bob, "", map[string]any{"key": "BOTH", "required": b["required"], "about": "edited"})
	put(200, bob, "", map[string]any{"key": "BOTH"})
	if b := list(c.expect(200, alice, "GET", p+"/specs", nil), "specs")[0]; toJSON(b["required"]) != `["main"]` {
		t.Fatal(b)
	}
	put(200, alice, "", map[string]any{"key": "BOTH"})

	// the export says the same in its headers
	tok := c.expect(201, alice, "POST", p+"/tokens", map[string]any{"name": "ci", "env": "main"})["token"].(string)
	r := vaultCall(t, c, "GET", p+"/secrets/export?env=main", "", tok)
	if r.Header.Get("X-Envx-Missing") != "DB,STRIPE_KEY" || r.Header.Get("X-Envx-Wrong") != "PORT" {
		t.Fatal(r.Header)
	}
	put(200, bob, "", map[string]any{"key": "PORT"}) // empty: gone
	if s := check(200, alice, "main", ""); s != `[["DB","STRIPE_KEY"],{},true]` {
		t.Fatal(s)
	}
}

func TestDeployWaitsForRequired(t *testing.T) {
	c, f, alice, p := hostedShop(t)
	c.expect(200, alice, "PUT", p+"/specs", map[string]any{"specs": []map[string]any{{"key": "STRIPE_KEY", "required": []string{"dev"}}}})
	c.expect(201, alice, "POST", p+"/hosting", map[string]any{"provider": "render", "token": "tok-secret", "env": "dev", "service": "", "deploy": true, "place": map[string]string{"service": "srv-1"}})
	waitFor(t, "held", func() bool {
		return strings.Contains(text(hostRow(c, alice, p)["last_status"]), "STRIPE_KEY is required in dev")
	})
	if v := f.has(map[string]string{"DB": "dev-db-password", "LOG": "debug"}); !v() {
		t.Fatal("the variables themselves should be there")
	}
	if r := hostRow(c, alice, p); r["state"] != "held" || r["retry_at"] != nil {
		t.Fatal(r) // nothing failed, so nothing is tried again and again
	}
	c.expect(200, alice, "PUT", p+"/secrets", map[string]any{"env": "dev", "set": map[string]string{"STRIPE_KEY": "sk_test"}})
	deployed := func() bool { r := hostRow(c, alice, p); return r["state"] == "ok" && r["deployed_at"].(float64) > 0 }
	waitFor(t, "deployed", deployed)

	// taking the rule away starts it as well
	rule := func(in ...string) {
		c.expect(200, alice, "PUT", p+"/specs", map[string]any{"specs": []map[string]any{{"key": "MORE", "required": in}}})
	}
	rule("dev")
	c.expect(200, alice, "PUT", p+"/secrets", map[string]any{"env": "dev", "set": map[string]string{"LOG": "info"}})
	waitFor(t, "held again", func() bool { return hostRow(c, alice, p)["state"] == "held" })
	rule()
	waitFor(t, "deployed again", deployed)
}

func vaultCall(t *testing.T, c *tc, method, path, vaultToken, bearer string) *http.Response {
	t.Helper()
	r, _ := http.NewRequest(method, c.ts.URL+path, nil)
	if vaultToken != "" {
		r.Header.Set("X-Vault-Token", vaultToken)
	}
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { res.Body.Close() })
	return res
}

func TestVaultFormat(t *testing.T) {
	c := newTest(t)
	alice, p := shop(c)
	c.expect(200, alice, "PUT", p+"/secrets", map[string]any{"env": "dev", "service": "api", "set": map[string]string{"URL": "db://${DB}"}})
	mk := func(body map[string]any) string {
		return c.expect(201, alice, "POST", p+"/tokens", body)["token"].(string)
	}
	dev, api := mk(map[string]any{"name": "a", "env": "dev"}), mk(map[string]any{"name": "b", "env": "dev", "service": "api"})
	get := func(method, path, tok string) (int, string) {
		r := vaultCall(t, c, method, path, tok, "")
		b, _ := io.ReadAll(r.Body)
		var d struct {
			Data   map[string]any
			Errors []string
		}
		json.Unmarshal(b, &d)
		if len(d.Errors) > 0 {
			return r.StatusCode, d.Errors[0]
		}
		if x, ok := d.Data["data"]; ok {
			return r.StatusCode, toJSON(x)
		}
		return r.StatusCode, toJSON(d.Data["keys"])
	}
	for _, x := range []struct {
		method, path, tok string
		code              int
		want              string
	}{
		{"GET", "/v1/secret/data/acme/shop/dev", dev, 200, `{"DB":"dev-db-password","LOG":"debug"}`},
		{"GET", "/v1/kv/data/acme/shop/dev/api", dev, 200, `{"DB":"dev-db-password","KEY":"api-key-value","LOG":"debug","URL":"db://dev-db-password"}`},
		{"GET", "/v1/kv/data/acme/shop/dev/api", api, 200, `{"DB":"dev-db-password","KEY":"api-key-value","LOG":"debug","URL":"db://dev-db-password"}`},
		{"GET", "/v1/kv/data/acme/shop/dev", api, 403, "permission denied"},
		{"GET", "/v1/kv/data/acme/shop/main", dev, 403, "permission denied"},
		{"GET", "/v1/kv/data/acme/other/dev", dev, 404, "not found"},
		{"GET", "/v1/kv/data/acme/shop", dev, 404, "the path is"},
		{"GET", "/v1/kv/data/acme/shop/dev", alice, 403, "permission denied"}, // a person's sign-in is no access token
		{"GET", "/v1/kv/data/acme/shop/dev", "envxt_wrong", 403, "permission denied"},
		{"GET", "/v1/kv/data/acme/shop/dev", "", 403, "permission denied"},
		{"LIST", "/v1/kv/metadata/", dev, 200, `["acme/"]`},
		{"GET", "/v1/kv/metadata/acme/shop?list=true", dev, 200, `["dev","dev/"]`},
		{"GET", "/v1/kv/metadata/acme/shop?list=true", api, 200, `["dev/"]`},
		{"GET", "/v1/kv/metadata/acme/shop/dev/?list=true", api, 200, `["api"]`},
		{"LIST", "/v1/kv/metadata/other/", dev, 404, "not found"},
		{"POST", "/v1/kv/data/acme/shop/dev", dev, 404, "only answers"},
	} {
		code, got := get(x.method, x.path, x.tok)
		if code != x.code || !strings.Contains(got, x.want) || (code == 200 && got != x.want) {
			t.Errorf("%s %s: %d %s", x.method, x.path, code, got)
		}
	}
	if n := c.expect(200, alice, "GET", "/api/orgs/acme/audit?action=secrets.pull", nil); len(list(n, "events")) != 3 {
		t.Fatal(n)
	}
	if r := vaultCall(t, c, "GET", "/v1/auth/token/lookup-self", dev, ""); r.StatusCode != 200 {
		t.Fatal(r.Status)
	}
}

func TestFind(t *testing.T) {
	c := newTest(t)
	alice, p := shop(c)
	bob := joins(c, alice, "bob@x.io", "member")
	c.expect(200, alice, "PUT", p+"/secrets", map[string]any{"env": "main", "set": map[string]string{"DB": "main-secret-9x7Qz2"}})
	body := map[string]any{"lines": []string{"x = 1", "k = 'api-key-value'", "m = main-secret-9x7Qz2", "debug"}}
	d := c.expect(200, bob, "POST", p+"/secrets/find", body)
	if h := list(d, "hits"); len(h) != 1 || h[0]["line"] != 1.0 || h[0]["key"] != "KEY" || toJSON(d["closed"]) != `["main"]` {
		t.Fatal(d) // bob can't use this to test guesses about main
	}
	if h := list(c.expect(200, alice, "POST", p+"/secrets/find", body), "hits"); len(h) != 2 {
		t.Fatal(h)
	}
	// a person's own value, and an address that is put together from others
	c.expect(200, alice, "PUT", p+"/secrets", map[string]any{"env": "dev", "set": map[string]string{"PW": "s3cr3t-x", "URL": "postgres://app:${PW}@db.x.io/shop"}})
	c.expect(200, bob, "PUT", p+"/secrets/personal", map[string]any{"env": "dev", "service": "", "set": map[string]string{"DB": "bobs-own-Zx81kQ"}})
	d = c.expect(200, bob, "POST", p+"/secrets/find", map[string]any{"lines": []string{"postgres://app:s3cr3t-x@db.x.io/shop", "bobs-own-Zx81kQ"}})
	if h := list(d, "hits"); len(h) != 2 {
		t.Fatal(d)
	}
	tok := c.expect(201, alice, "POST", p+"/tokens", map[string]any{"name": "a", "env": "dev"})["token"].(string)
	c.expect(403, tok, "POST", p+"/secrets/find", body)
}
