package hosting

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// cloud pretends to be every provider. Each one keeps its variables in vars.
type cloud struct {
	plain   bool   // Vercel: refuses sensitive variables
	kind    string // Vercel: type of the last one
	mu      sync.Mutex
	vars    map[string]string
	others  map[string][]string // Vercel: more targets of a variable
	deploys int
	auth    string // expected
	header  string
	log     []string
	t       *testing.T
}

func answer(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func (c *cloud) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	b, _ := io.ReadAll(r.Body)
	c.log = append(c.log, r.Method+" "+r.URL.RequestURI())
	if got := r.Header.Get(c.header); c.auth != "" && got != c.auth && r.URL.Path != "/token" {
		c.t.Logf("auth %q, want %q", got, c.auth)
		answer(w, 401, map[string]any{"message": "bad token"})
		return
	}
	var in map[string]any
	json.Unmarshal(b, &in)
	last := r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:]
	set := func(m map[string]any) { // null deletes
		for k, v := range m {
			switch v := v.(type) {
			case nil:
				delete(c.vars, k)
			case string:
				c.vars[k] = v
			case map[string]any:
				if v["name"] != k || v["type"] != "secret_text" {
					c.t.Error("odd secret", v)
				}
				c.vars[k] = v["text"].(string)
			}
		}
	}
	names := func(f func(string) any) (out []any) {
		for _, k := range slices.Sorted(maps.Keys(c.vars)) {
			out = append(out, f(k))
		}
		return
	}
	switch p := r.Method + " " + r.URL.Path; {
	// Vercel
	case p == "GET /v9/projects/web":
		answer(w, 200, map[string]any{"name": "web"})
	case p == "GET /v10/projects/web/env":
		if r.URL.Query().Get("teamId") != "team_1" {
			answer(w, 403, map[string]any{"error": map[string]any{"message": "Not authorized", "code": "forbidden"}})
			return
		}
		l := names(func(k string) any {
			return map[string]any{"id": "id-" + k, "key": k, "target": append([]string{"production"}, c.others[k]...)}
		})
		answer(w, 200, map[string]any{"envs": append(l, map[string]any{"id": "x", "key": "BRANCH", "target": "preview", "gitBranch": "x"}, map[string]any{"id": "y", "key": "PREVIEW", "target": "preview"})})
	case p == "POST /v10/projects/web/env" && r.URL.Query().Get("upsert") == "true":
		var l []map[string]any
		json.Unmarshal(b, &l)
		for _, e := range l {
			if e["target"].([]any)[0] != "production" {
				c.t.Error(e)
			}
			if c.plain && e["type"] == "sensitive" {
				answer(w, 400, map[string]any{"error": map[string]any{"message": "sensitive is not available"}})
				return
			}
			c.kind, _ = e["type"].(string)
			if e["key"] == "BAD" {
				answer(w, 201, map[string]any{"failed": []any{map[string]any{"error": map[string]any{"message": "BAD is reserved"}}}})
				return
			}
			c.vars[e["key"].(string)] = e["value"].(string)
		}
		answer(w, 201, map[string]any{"created": []any{}, "failed": []any{}})
	case strings.HasPrefix(p, "DELETE /v9/projects/web/env/id-"):
		delete(c.vars, strings.TrimPrefix(last, "id-"))
		answer(w, 200, []any{})
	case strings.HasPrefix(p, "PATCH /v9/projects/web/env/id-"):
		c.others[strings.TrimPrefix(last, "id-")] = []string{"kept:" + in["target"].([]any)[0].(string)}
		answer(w, 200, map[string]any{})
	// Netlify
	case p == "GET /sites/shop.netlify.app":
		answer(w, 200, map[string]any{"id": "site1", "name": "shop", "account_id": "acc1"})
	case p == "POST /sites/shop.netlify.app/builds", p == "POST /services/srv-1/deploys":
		c.deploys++
		answer(w, 201, map[string]any{})
	case strings.HasPrefix(r.URL.Path, "/accounts/acc1/env"):
		if r.URL.Query().Get("site_id") != "site1" {
			answer(w, 400, map[string]any{"message": "no site"})
			return
		}
		switch r.Method {
		case "GET":
			answer(w, 200, names(func(k string) any {
				return map[string]any{"key": k, "values": []any{map[string]any{"id": "v1", "context": "production"}, map[string]any{"id": "v2", "context": "dev"}}}
			}))
		case "POST":
			var l []struct {
				Key    string
				Values []struct{ Value, Context string }
			}
			json.Unmarshal(b, &l)
			for _, e := range l {
				if _, ok := c.vars[e.Key]; ok || e.Values[0].Context != "production" {
					c.t.Error("created twice", e)
				}
				c.vars[e.Key] = e.Values[0].Value
			}
			answer(w, 201, l)
		case "PATCH":
			c.vars[last] = in["value"].(string)
			answer(w, 200, map[string]any{})
		case "DELETE":
			if !strings.HasSuffix(r.URL.Path, "/value/v1") {
				c.t.Error("deleted the other contexts too: " + r.URL.Path)
			}
			delete(c.vars, strings.Split(r.URL.Path, "/")[4])
			w.WriteHeader(204)
		}
	// Render
	case p == "GET /services/srv-1":
		answer(w, 200, map[string]any{"name": "api"})
	case p == "GET /services/srv-1/env-vars":
		all := names(func(k string) any {
			return map[string]any{"cursor": k, "envVar": map[string]any{"key": k, "value": c.vars[k]}}
		})
		i := 0
		if cur := r.URL.Query().Get("cursor"); cur != "" {
			for i < len(all) && all[i].(map[string]any)["cursor"].(string) <= cur {
				i++
			}
		}
		answer(w, 200, all[i:min(len(all), i+100)])
	case strings.HasPrefix(p, "PUT /services/srv-1/env-vars/"):
		c.vars[last] = in["value"].(string)
		answer(w, 200, map[string]any{})
	case strings.HasPrefix(p, "DELETE /services/srv-1/env-vars/"):
		if _, ok := c.vars[last]; !ok {
			answer(w, 404, map[string]any{"message": "not found"})
			return
		}
		delete(c.vars, last)
		w.WriteHeader(204)
	// Railway
	case p == "POST /graphql":
		q, v := in["query"].(string), in["variables"].(map[string]any)
		in, _ := v["input"].(map[string]any)
		switch {
		case strings.Contains(q, "variableCollectionUpsert"):
			if in["replace"] != false || in["serviceId"] != uuid || in["skipDeploys"] != false {
				c.t.Error(in)
			}
			set(in["variables"].(map[string]any))
		case strings.Contains(q, "variableDelete"):
			delete(c.vars, in["name"].(string))
		case v["projectId"] != uuid:
			answer(w, 200, map[string]any{"data": nil, "errors": []any{map[string]any{"message": "Not Authorized"}}})
			return
		default:
			answer(w, 200, map[string]any{"data": map[string]any{"variables": c.vars}})
			return
		}
		answer(w, 200, map[string]any{"data": map[string]any{}})
	// Cloudflare
	case p == "GET /accounts/0123456789abcdef0123456789abcdef/workers/scripts/shop/secrets":
		answer(w, 200, map[string]any{"success": true, "result": names(func(k string) any { return map[string]any{"name": k, "type": "secret_text"} })})
	case p == "PATCH /accounts/0123456789abcdef0123456789abcdef/workers/scripts/shop/secrets-bulk":
		if r.Header.Get("Content-Type") != "application/merge-patch+json" {
			c.t.Error(r.Header)
		}
		set(in["secrets"].(map[string]any))
		answer(w, 200, map[string]any{"success": true})
	// Fly.io
	case p == "GET /apps/shop/secrets":
		answer(w, 200, map[string]any{"secrets": names(func(k string) any { return map[string]any{"name": k} })})
	case p == "POST /apps/shop/secrets":
		set(in["values"].(map[string]any))
		answer(w, 200, map[string]any{})
	// Heroku
	case r.URL.Path == "/apps/shop/config-vars":
		if r.Header.Get("Accept") != "application/vnd.heroku+json; version=3" {
			c.t.Error(r.Header)
		}
		set(in)
		answer(w, 200, c.vars)
	// AWS
	case p == "POST /":
		switch strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "AmazonSSM.") {
		case "PutParameter":
			if in["Type"] != "SecureString" || in["Overwrite"] != true {
				c.t.Error(in)
			}
			c.vars[strings.TrimPrefix(in["Name"].(string), "/shop/main/")] = in["Value"].(string)
			answer(w, 200, map[string]any{})
		case "DeleteParameters":
			if len(in["Names"].([]any)) > 10 {
				c.t.Error("more than ten")
			}
			for _, n := range in["Names"].([]any) {
				delete(c.vars, strings.TrimPrefix(n.(string), "/shop/main/"))
			}
			answer(w, 200, map[string]any{})
		case "GetParametersByPath":
			l := names(func(k string) any { return map[string]any{"Name": "/shop/main/" + k} })
			if in["NextToken"] == nil && len(l) > 1 {
				answer(w, 200, map[string]any{"Parameters": l[:1], "NextToken": "2"})
				return
			}
			answer(w, 200, map[string]any{"Parameters": l[min(len(l), 1):]})
		}
	// Google
	case p == "POST /token":
		answer(w, 200, map[string]any{"access_token": "ya29"})
	case p == "GET /v1/projects/acme-prod/secrets":
		answer(w, 200, map[string]any{"secrets": names(func(k string) any { return map[string]any{"name": "projects/1/secrets/" + k} })})
	case p == "POST /v1/projects/acme-prod/secrets":
		if in["replication"] == nil {
			c.t.Error(in)
		}
		c.vars[r.URL.Query().Get("secretId")] = ""
		answer(w, 200, map[string]any{})
	case strings.HasSuffix(p, ":addVersion"):
		k := strings.TrimSuffix(last, ":addVersion")
		if _, ok := c.vars[k]; !ok {
			answer(w, 404, map[string]any{"error": map[string]any{"message": "Secret not found", "status": "NOT_FOUND"}})
			return
		}
		v, _ := base64.StdEncoding.DecodeString(in["payload"].(map[string]any)["data"].(string))
		c.vars[k] = string(v)
		answer(w, 200, map[string]any{})
	case strings.HasPrefix(p, "DELETE /v1/projects/acme-prod/secrets/"):
		delete(c.vars, last)
		answer(w, 200, map[string]any{})
	default:
		answer(w, 404, map[string]any{"message": "unknown " + p})
	}
}

const uuid = "8f3e0000-0000-4000-8000-000000000001"

func serviceAccount(t *testing.T) string {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	b, _ := json.Marshal(map[string]string{"type": "service_account", "client_email": "envx@acme-prod.iam", "private_key_id": "1", "private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), "token_uri": "https://evil.example/token"})
	return string(b)
}

func TestProviders(t *testing.T) {
	for _, x := range []struct {
		id, token, header, auth, path string
		account, place                map[string]string
	}{
		{"vercel", "tok", "Authorization", "Bearer tok", "", map[string]string{"team": "team_1"}, map[string]string{"project": "web", "target": "production"}},
		{"netlify", "tok", "Authorization", "Bearer tok", "", nil, map[string]string{"site": "shop.netlify.app", "context": "production"}},
		{"render", "tok", "Authorization", "Bearer tok", "", nil, map[string]string{"service": "srv-1"}},
		{"railway", "tok", "Project-Access-Token", "tok", "/graphql", map[string]string{"kind": "project"}, map[string]string{"project": uuid, "environment": uuid, "service": uuid}},
		{"railway", "tok", "Authorization", "Bearer tok", "/graphql", map[string]string{"kind": "account or workspace"}, map[string]string{"project": uuid, "environment": uuid, "service": uuid}},
		{"cloudflare", "tok", "Authorization", "Bearer tok", "", map[string]string{"account": "0123456789abcdef0123456789abcdef"}, map[string]string{"script": "shop"}},
		{"fly", "FlyV1 fm2_abc,fm2_def", "Authorization", "FlyV1 fm2_abc,fm2_def", "", nil, map[string]string{"app": "shop"}},
		{"fly", "old", "Authorization", "Bearer old", "", nil, map[string]string{"app": "shop"}},
		{"heroku", "tok", "Authorization", "Bearer tok", "", nil, map[string]string{"app": "shop"}},
		{"aws", "sec", "", "", "", map[string]string{"region": "ap-south-1", "key_id": "AKIAEXAMPLEEXAMPLE00"}, map[string]string{"path": "/shop/main"}},
		{"gcp", serviceAccount(t), "Authorization", "Bearer ya29", "", nil, map[string]string{"project": "acme-prod"}},
	} {
		t.Run(x.id, func(t *testing.T) {
			c := &cloud{vars: map[string]string{"THEIRS": "t"}, others: map[string][]string{}, auth: x.auth, header: x.header, t: t}
			srv := httptest.NewServer(c)
			defer srv.Close()
			p := Find(x.id)
			acc, err := Clean(p.Account, x.account)
			if err != nil {
				t.Fatal(err)
			}
			place, err := Clean(p.Place, x.place)
			if err != nil {
				t.Fatal(err)
			}
			at := p.Open(http.DefaultClient, srv.URL+x.path, x.token, acc, place, true)
			ctx := context.Background()
			if l, err := at.Check(ctx); err != nil || l == "" {
				t.Fatal(l, err)
			}
			if err := at.Set(ctx, map[string]string{"A": "1", "B": "two\n\"lines\""}); err != nil {
				t.Fatal(err)
			}
			if err := at.Set(ctx, map[string]string{"A": "changed", "C": "3"}); err != nil {
				t.Fatal(err)
			}
			n, err := at.Names(ctx)
			if err != nil || !maps.Equal(n, map[string]bool{"A": true, "B": true, "C": true, "THEIRS": true}) {
				t.Fatal(n, err)
			}
			if err := at.Delete(ctx, []string{"C", "GONE"}); err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(c.vars, map[string]string{"A": "changed", "B": "two\n\"lines\"", "THEIRS": "t"}) {
				t.Fatal(c.vars, c.log)
			}
			if d, ok := at.(Deployer); ok != (p.Deploy == "api") {
				t.Fatal("Deploy doesn't fit the description")
			} else if ok {
				if err := d.Deploy(ctx); err != nil || c.deploys != 1 {
					t.Fatal(err, c.deploys)
				}
			}
			if x.auth != "" {
				c.auth = "other"
				if _, err := at.Check(ctx); err == nil || !strings.Contains(err.Error(), "refused the token") {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestVercelKeepsOtherEnvironments(t *testing.T) {
	c := &cloud{vars: map[string]string{"A": "1"}, others: map[string][]string{"A": {"preview"}}, auth: "Bearer t", header: "Authorization", t: t}
	srv := httptest.NewServer(c)
	defer srv.Close()
	at := vercel.Open(http.DefaultClient, srv.URL, "t", map[string]string{"team": "team_1"}, map[string]string{"project": "web", "target": "production"}, false)
	if err := at.Delete(context.Background(), []string{"A"}); err != nil || c.vars["A"] != "1" || c.others["A"][0] != "kept:preview" {
		t.Fatal(err, c.vars, c.others)
	}
	if err := at.Set(context.Background(), map[string]string{"BAD": "x"}); err == nil || err.Error() != "Vercel said: BAD is reserved" {
		t.Fatal(err)
	}
}

// Values go to Vercel so that nobody can read them back there, unless Vercel doesn't allow it.
func TestVercelSensitive(t *testing.T) {
	c := &cloud{vars: map[string]string{}, auth: "Bearer t", header: "Authorization", t: t}
	srv := httptest.NewServer(c)
	defer srv.Close()
	at := vercel.Open(http.DefaultClient, srv.URL, "t", map[string]string{"team": "team_1"}, map[string]string{"project": "web", "target": "production"}, false)
	for _, want := range []string{"sensitive", "encrypted"} {
		c.plain = want == "encrypted"
		if err := at.Set(context.Background(), map[string]string{"A": want}); err != nil || c.kind != want || c.vars["A"] != want {
			t.Fatal(want, err, c.kind, c.vars)
		}
	}
}

func TestRenderPages(t *testing.T) {
	c := &cloud{vars: map[string]string{}, auth: "Bearer t", header: "Authorization", t: t}
	for i := range 230 {
		c.vars["K"+string(rune('A'+i/26))+string(rune('A'+i%26))] = "x"
	}
	srv := httptest.NewServer(c)
	defer srv.Close()
	n, err := render.Open(http.DefaultClient, srv.URL, "t", nil, map[string]string{"service": "srv-1"}, false).Names(context.Background())
	if err != nil || len(n) != 230 {
		t.Fatal(len(n), err)
	}
}

func TestErrors(t *testing.T) {
	code, head, body := 429, "7", `{"message":"slow"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if head != "" {
			w.Header().Set("Retry-After", head)
		}
		w.WriteHeader(code)
		io.WriteString(w, body)
	}))
	defer srv.Close()
	at := heroku.Open(http.DefaultClient, srv.URL, "t", nil, map[string]string{"app": "shop"}, false)
	_, err := at.Names(context.Background())
	if e, ok := err.(*Error); !ok || e.Wait != 7*time.Second {
		t.Fatal(err)
	}
	code, head, body = 404, "", "<html>"
	if _, err = at.Names(context.Background()); !strings.Contains(err.Error(), "can't find this") {
		t.Fatal(err)
	}
	code, body = 200, "<html>"
	if _, err = at.Names(context.Background()); err == nil {
		t.Fatal("nonsense was accepted")
	}
	srv.Close()
	if _, err = at.Names(context.Background()); err == nil || strings.Contains(err.Error(), "/apps/shop") {
		t.Fatal(err)
	}
}

func TestClean(t *testing.T) {
	ok := map[string]string{"project": "web", "target": "preview", "evil": "1"}
	if m, err := Clean(vercel.Place, ok); err != nil || len(m) != 2 {
		t.Fatal(m, err)
	}
	for _, bad := range []map[string]string{{"project": "web"}, {"project": "../../v1/teams", "target": "preview"}, {"project": "web", "target": "prod"}, {"project": "a\nb", "target": "preview"}} {
		if _, err := Clean(vercel.Place, bad); err == nil {
			t.Fatal(bad)
		}
	}
	if _, err := Clean(awsParams.Account, map[string]string{"region": "evil.com/", "key_id": "AKIAEXAMPLEEXAMPLE00"}); err == nil {
		t.Fatal("a region decides the address, so it must be checked")
	}
}

// The signature comes from Amazon's own library (botocore) for the same request.
func TestAWSSignature(t *testing.T) {
	body := []byte(`{"Name":"/shop/A"}`)
	r, _ := http.NewRequest("POST", "https://ssm.ap-south-1.amazonaws.com/", nil)
	r.Header.Set("Content-Type", "application/x-amz-json-1.1")
	r.Header.Set("X-Amz-Target", "AmazonSSM.PutParameter")
	signAWS(r, body, "AKIAEXAMPLEEXAMPLE00", "secret/key+example", "ap-south-1", "ssm", time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC))
	if s := r.Header.Get("Authorization"); !strings.HasSuffix(s, "SignedHeaders=content-type;host;x-amz-date;x-amz-target, Signature=c116f47a19b40eb3e8950bc076004f93c8c8a1d829780552a31b891ee934a661") {
		t.Fatal(s)
	}
}

func TestHide(t *testing.T) {
	v := "line one of a secret\nand \"two\""
	for in, want := range map[string]string{
		"bad value: " + v: "bad value: …",
		`bad value: line one of a secret\nand \"two\"`:         "bad value: …",
		"bad value: " + v[:15] + "...":                         "bad value: ….",
		"bad: " + base64.StdEncoding.EncodeToString([]byte(v)): "bad: …",
		"nothing of it": "nothing of it",
	} {
		e := &Error{Message: in}
		if e.Hide([]string{v, "x"}); e.Message != want && e.Message != want+".." {
			t.Errorf("%q became %q", in, e.Message)
		}
	}
}

func TestVercelPages(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		one := func(k string, next any) {
			answer(w, 200, map[string]any{"envs": []any{map[string]any{"id": k, "key": k, "target": []string{"production"}}}, "pagination": map[string]any{"next": next}})
		}
		switch r.URL.Query().Get("until") {
		case "":
			one("A", 1700)
		case "1700":
			one("B", nil)
		}
	}))
	defer srv.Close()
	v := &vercelPlace{&conn{p: vercel, http: srv.Client(), base: srv.URL, f: map[string]string{"project": "shop", "target": "production"}}}
	if n, err := v.Names(context.Background()); err != nil || len(n) != 2 {
		t.Fatal(n, err)
	}
}
