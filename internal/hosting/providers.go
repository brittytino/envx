package hosting

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

var (
	slugRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}$`)
	esc    = url.PathEscape
)

// ---------- Vercel ----------

var vercel = &Provider{ID: "vercel", Name: "Vercel", Token: "Access token", TokenURL: "https://vercel.com/account/settings/tokens",
	TokenHelp: "Create one in Vercel under Account settings, Tokens. Give it the scope of the team that owns the project.",
	Account:   []Field{{Key: "team", Label: "Team", Help: "The team's ID or the name in its address. Leave it empty for a personal account.", Example: "acme", Optional: true, re: slugRe}},
	Place: []Field{{Key: "project", Label: "Project", Help: "Its name or ID.", Example: "shop-web", re: slugRe},
		{Key: "target", Label: "Vercel environment", Options: []string{"production", "preview", "development"}}},
	Applies: "Vercel uses new values from the next deployment on.", Deploy: "hook", MaxValue: 64 << 10, Batch: 20,
	base: "https://api.vercel.com", open: func(c *conn) Place { return &vercelPlace{c} }}

type vercelPlace struct{ *conn }

func (v *vercelPlace) url(path string, q url.Values) string {
	if q == nil {
		q = url.Values{}
	}
	if t := v.f["team"]; strings.HasPrefix(t, "team_") {
		q.Set("teamId", t)
	} else if t != "" {
		q.Set("slug", t)
	}
	if len(q) == 0 {
		return path
	}
	return path + "?" + q.Encode()
}

func (v *vercelPlace) Check(ctx context.Context) (string, error) {
	var p struct{ Name string }
	err := v.do(ctx, "GET", v.url("/v9/projects/"+esc(v.f["project"]), nil), bearer(v.conn), nil, &p)
	return orElse(p.Name, v.f["project"]) + " · " + v.f["target"], err
}

type vercelVar struct {
	ID        string   `json:"id"`
	Key       string   `json:"key"`
	Target    oneOrAll `json:"target"`
	GitBranch string   `json:"gitBranch"`
}

// oneOrAll reads "production" as well as ["production","preview"].
type oneOrAll []string

func (o *oneOrAll) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		if one != "" {
			*o = []string{one}
		}
		return nil
	}
	return json.Unmarshal(b, (*[]string)(o))
}

func (v *vercelPlace) list(ctx context.Context) ([]vercelVar, error) {
	var all []vercelVar
	for q, page := (url.Values{}), 0; ; page++ {
		var d struct {
			Envs       []vercelVar
			Pagination struct{ Next json.Number }
		}
		if err := v.do(ctx, "GET", v.url("/v10/projects/"+esc(v.f["project"])+"/env", q), bearer(v.conn), nil, &d); err != nil {
			return nil, err
		}
		all = append(all, d.Envs...)
		next := d.Pagination.Next.String()
		if next == "" || next == "0" {
			break
		}
		if page > 100 || next == q.Get("until") { // a list that isn't complete would make envx write over somebody's variables
			return nil, fmt.Errorf("the list of variables from Vercel doesn't end")
		}
		q = url.Values{"until": {next}}
	}
	return slices.DeleteFunc(all, func(x vercelVar) bool { return x.GitBranch != "" || !slices.Contains(x.Target, v.f["target"]) }), nil
}

func (v *vercelPlace) Names(ctx context.Context) (map[string]bool, error) {
	l, err := v.list(ctx)
	out := map[string]bool{}
	for _, x := range l {
		out[x.Key] = true
	}
	return out, err
}

func (v *vercelPlace) Set(ctx context.Context, vals map[string]string) error {
	if v.f["target"] == "development" { // Vercel has no sensitive variables there
		return v.set(ctx, vals, "encrypted")
	}
	err := v.set(ctx, vals, "sensitive") // can't be read back at Vercel, by anybody
	if status(err, 400) {                // a team or a variable that doesn't allow it
		return v.set(ctx, vals, "encrypted")
	}
	return err
}

func (v *vercelPlace) set(ctx context.Context, vals map[string]string, kind string) error {
	type entry struct {
		Key    string   `json:"key"`
		Value  string   `json:"value"`
		Type   string   `json:"type"`
		Target []string `json:"target"`
	}
	var in []entry
	for _, k := range sortedKeys(vals) {
		in = append(in, entry{k, vals[k], kind, []string{v.f["target"]}})
	}
	var out struct {
		Failed []struct {
			Error struct {
				Message string `json:"message"`
				Code    string `json:"code"`
			} `json:"error"`
		} `json:"failed"`
	}
	if err := v.do(ctx, "POST", v.url("/v10/projects/"+esc(v.f["project"])+"/env", url.Values{"upsert": {"true"}}), bearer(v.conn), in, &out); err != nil {
		return err
	}
	if len(out.Failed) > 0 {
		return v.fail(400, orElse(out.Failed[0].Error.Message, out.Failed[0].Error.Code))
	}
	return nil
}

func (v *vercelPlace) Delete(ctx context.Context, names []string) error {
	l, err := v.list(ctx)
	if err != nil {
		return err
	}
	for _, x := range l {
		if !slices.Contains(names, x.Key) {
			continue
		}
		path := v.url("/v9/projects/"+esc(v.f["project"])+"/env/"+esc(x.ID), nil)
		if len(x.Target) > 1 { // somebody uses it for other environments as well: take only ours away
			rest := slices.DeleteFunc(slices.Clone(x.Target), func(s string) bool { return s == v.f["target"] })
			err = v.do(ctx, "PATCH", path, bearer(v.conn), map[string]any{"target": rest}, nil)
		} else {
			err = v.do(ctx, "DELETE", path, bearer(v.conn), nil, nil)
		}
		if err != nil && !status(err, 404) {
			return err
		}
	}
	return nil
}

// ---------- Netlify ----------

var netlify = &Provider{ID: "netlify", Name: "Netlify", Token: "Personal access token", TokenURL: "https://app.netlify.com/user/applications#personal-access-tokens",
	TokenHelp: "Create one in Netlify under User settings, Applications, Personal access tokens.",
	Account:   []Field{},
	Place: []Field{{Key: "site", Label: "Site", Help: "The project ID from its settings, or its netlify.app address.", Example: "acme-shop.netlify.app", re: slugRe},
		{Key: "context", Label: "Deploy context", Options: []string{"production", "deploy-preview", "branch-deploy", "dev", "all"}}},
	Applies: "Netlify uses new values from the next deploy on.", Deploy: "api", Batch: 20,
	base: "https://api.netlify.com/api/v1", open: func(c *conn) Place { return &netlifyPlace{conn: c} }}

type netlifyPlace struct {
	*conn
	account, id string
}

func (n *netlifyPlace) Check(ctx context.Context) (string, error) {
	var s struct {
		ID, Name  string
		AccountID string `json:"account_id"`
	}
	if err := n.do(ctx, "GET", "/sites/"+esc(n.f["site"]), bearer(n.conn), nil, &s); err != nil {
		return "", err
	}
	if s.AccountID == "" {
		return "", n.fail(404, "")
	}
	n.account, n.id = s.AccountID, orElse(s.ID, n.f["site"])
	return orElse(s.Name, n.f["site"]) + " · " + n.f["context"], nil
}

type netlifyVar struct {
	Key    string
	Values []struct{ ID, Context string }
}

func (n *netlifyPlace) url(rest string) string {
	return "/accounts/" + esc(n.account) + "/env" + rest + "?site_id=" + url.QueryEscape(n.id)
}

func (n *netlifyPlace) list(ctx context.Context) ([]netlifyVar, error) {
	if n.account == "" {
		if _, err := n.Check(ctx); err != nil {
			return nil, err
		}
	}
	var l []netlifyVar
	return l, n.do(ctx, "GET", n.url(""), bearer(n.conn), nil, &l)
}

func (n *netlifyPlace) Names(ctx context.Context) (map[string]bool, error) {
	l, err := n.list(ctx)
	out := map[string]bool{}
	for _, x := range l {
		for _, v := range x.Values {
			if v.Context == n.f["context"] || v.Context == "all" || n.f["context"] == "all" {
				out[x.Key] = true
			}
		}
	}
	return out, err
}

func (n *netlifyPlace) Set(ctx context.Context, vals map[string]string) error {
	l, err := n.list(ctx)
	if err != nil {
		return err
	}
	has := map[string]bool{}
	for _, x := range l {
		has[x.Key] = true
	}
	var fresh []map[string]any
	for _, k := range sortedKeys(vals) {
		v := map[string]string{"context": n.f["context"], "value": vals[k]}
		if !has[k] {
			fresh = append(fresh, map[string]any{"key": k, "values": []any{v}})
		} else if err := n.do(ctx, "PATCH", n.url("/"+esc(k)), bearer(n.conn), v, nil); err != nil {
			return err
		}
	}
	if len(fresh) == 0 {
		return nil
	}
	return n.do(ctx, "POST", n.url(""), bearer(n.conn), fresh, nil)
}

func (n *netlifyPlace) Delete(ctx context.Context, names []string) error {
	l, err := n.list(ctx)
	if err != nil {
		return err
	}
	for _, x := range l {
		if !slices.Contains(names, x.Key) {
			continue
		}
		for _, v := range x.Values {
			if v.Context != n.f["context"] {
				continue
			}
			rest := "/" + esc(x.Key)
			if len(x.Values) > 1 {
				rest += "/value/" + esc(v.ID)
			}
			if err := n.do(ctx, "DELETE", n.url(rest), bearer(n.conn), nil, nil); err != nil && !status(err, 404) {
				return err
			}
		}
	}
	return nil
}

func (n *netlifyPlace) Deploy(ctx context.Context) error {
	return n.do(ctx, "POST", "/sites/"+esc(n.f["site"])+"/builds", bearer(n.conn), map[string]any{}, nil)
}

// ---------- Render ----------

var render = &Provider{ID: "render", Name: "Render", Token: "API key", TokenURL: "https://dashboard.render.com/u/settings#api-keys",
	TokenHelp: "Create one in Render under Account settings, API keys.",
	Account:   []Field{},
	Place:     []Field{{Key: "service", Label: "Service ID", Help: "It is in the address of the service's page.", Example: "srv-abc123", re: regexp.MustCompile(`^[a-z]{3}-[A-Za-z0-9-]+$`)}},
	Applies:   "Render uses new values from the next deploy on.", Deploy: "api", Batch: 1,
	base: "https://api.render.com/v1", open: func(c *conn) Place { return &renderPlace{c} }}

type renderPlace struct{ *conn }

func (r *renderPlace) path(rest string) string { return "/services/" + esc(r.f["service"]) + rest }

func (r *renderPlace) Check(ctx context.Context) (string, error) {
	var s struct{ Name string }
	err := r.do(ctx, "GET", r.path(""), bearer(r.conn), nil, &s)
	return orElse(s.Name, r.f["service"]), err
}

func (r *renderPlace) Names(ctx context.Context) (map[string]bool, error) {
	out, cursor := map[string]bool{}, ""
	for range 50 {
		var l []struct {
			Cursor string
			EnvVar struct{ Key string }
		}
		q := url.Values{"limit": {"100"}}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		if err := r.do(ctx, "GET", r.path("/env-vars?"+q.Encode()), bearer(r.conn), nil, &l); err != nil {
			return nil, err
		}
		for _, x := range l {
			out[x.EnvVar.Key], cursor = true, x.Cursor
		}
		if len(l) < 100 || cursor == "" {
			break
		}
	}
	return out, nil
}

func (r *renderPlace) Set(ctx context.Context, vals map[string]string) error {
	for _, k := range sortedKeys(vals) {
		if err := r.do(ctx, "PUT", r.path("/env-vars/"+esc(k)), bearer(r.conn), map[string]string{"value": vals[k]}, nil); err != nil {
			return err
		}
	}
	return nil
}

func (r *renderPlace) Delete(ctx context.Context, names []string) error {
	for _, k := range names {
		if err := r.do(ctx, "DELETE", r.path("/env-vars/"+esc(k)), bearer(r.conn), nil, nil); err != nil && !status(err, 404) {
			return err
		}
	}
	return nil
}

func (r *renderPlace) Deploy(ctx context.Context) error {
	return r.do(ctx, "POST", r.path("/deploys"), bearer(r.conn), map[string]any{}, nil)
}

// ---------- Railway ----------

var railway = &Provider{ID: "railway", Name: "Railway", Token: "Token", TokenURL: "https://railway.com/account/tokens",
	TokenHelp: "A project token (in the project's settings, Tokens) is enough and can do the least. Tokens of an account or a workspace work too.",
	Account:   []Field{{Key: "kind", Label: "Kind of token", Options: []string{"project", "account or workspace"}}},
	Place: []Field{{Key: "project", Label: "Project ID", Help: "All three IDs are in the address of the service's page.", Example: "8f3e…", re: uuidRe},
		{Key: "environment", Label: "Environment ID", Example: "1b0c…", re: uuidRe},
		{Key: "service", Label: "Service ID", Help: "Leave it empty for variables that all services share.", Example: "c21d…", Optional: true, re: uuidRe}},
	Applies: "Railway deploys again by itself when variables change.", Deploy: "self", Batch: 100,
	base: "https://backboard.railway.com/graphql/v2", open: func(c *conn) Place { return &railwayPlace{c} }}

type railwayPlace struct{ *conn }

func (r *railwayPlace) ask(ctx context.Context, query string, vars map[string]any, out any) error {
	head := bearer(r.conn)
	if r.f["kind"] == "project" {
		head = map[string]string{"Project-Access-Token": r.token}
	}
	var d struct {
		Data   json.RawMessage
		Errors []struct{ Message string }
	}
	if err := r.do(ctx, "POST", "", head, map[string]any{"query": query, "variables": vars}, &d); err != nil {
		return err
	}
	if len(d.Errors) > 0 { // GraphQL says 200 to everything
		code, msg := 400, d.Errors[0].Message
		if m := strings.ToLower(msg); strings.Contains(m, "not authorized") || strings.Contains(m, "unauthorized") {
			code = 403
		} else if strings.Contains(m, "not found") {
			code = 404
		} else if strings.Contains(m, "problem processing") {
			code = 500
		}
		return r.fail(code, msg)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(d.Data, out)
}

func (r *railwayPlace) where(more map[string]any) map[string]any {
	m := map[string]any{"projectId": r.f["project"], "environmentId": r.f["environment"]}
	if r.f["service"] != "" {
		m["serviceId"] = r.f["service"]
	}
	for k, v := range more {
		m[k] = v
	}
	return m
}

func (r *railwayPlace) Check(ctx context.Context) (string, error) {
	if _, err := r.Names(ctx); err != nil {
		return "", err
	}
	if s := r.f["service"]; s != "" {
		return "service " + s[:8], nil
	}
	return "shared variables of " + r.f["project"][:8], nil
}

func (r *railwayPlace) Names(ctx context.Context) (map[string]bool, error) {
	var d struct{ Variables map[string]json.RawMessage }
	err := r.ask(ctx, `query($projectId:String!,$environmentId:String!,$serviceId:String){variables(projectId:$projectId,environmentId:$environmentId,serviceId:$serviceId,unrendered:true)}`, r.where(nil), &d)
	out := map[string]bool{}
	for k := range d.Variables {
		out[k] = true
	}
	return out, err
}

func (r *railwayPlace) Set(ctx context.Context, vals map[string]string) error {
	return r.ask(ctx, `mutation($input:VariableCollectionUpsertInput!){variableCollectionUpsert(input:$input)}`,
		map[string]any{"input": r.where(map[string]any{"variables": vals, "replace": false, "skipDeploys": !r.deploy})}, nil)
}

func (r *railwayPlace) Delete(ctx context.Context, names []string) error {
	for _, k := range names {
		err := r.ask(ctx, `mutation($input:VariableDeleteInput!){variableDelete(input:$input)}`, map[string]any{"input": r.where(map[string]any{"name": k})}, nil)
		if err != nil && !status(err, 404) {
			return err
		}
	}
	return nil
}

// ---------- Cloudflare Workers ----------

var cloudflare = &Provider{ID: "cloudflare", Name: "Cloudflare Workers", Token: "API token", TokenURL: "https://dash.cloudflare.com/profile/api-tokens",
	TokenHelp: "Create one in Cloudflare under My profile, API tokens, with the permission “Workers Scripts: Edit” for this account only.",
	Account:   []Field{{Key: "account", Label: "Account ID", Help: "On the overview page of Workers.", Example: "32 letters and digits", re: regexp.MustCompile(`^[0-9a-f]{32}$`)}},
	Place:     []Field{{Key: "script", Label: "Worker", Help: "The Worker's name. Wrangler adds the environment to it, for example shop-production.", Example: "shop-production", re: slugRe}},
	Applies:   "The Worker uses new values right away.", MaxValue: 5 << 10, Batch: 50,
	base: "https://api.cloudflare.com/client/v4", open: func(c *conn) Place { return &cloudflarePlace{c} }}

type cloudflarePlace struct{ *conn }

func (w *cloudflarePlace) path(rest string) string {
	return "/accounts/" + esc(w.f["account"]) + "/workers/scripts/" + esc(w.f["script"]) + rest
}

func (w *cloudflarePlace) Check(ctx context.Context) (string, error) {
	_, err := w.Names(ctx)
	return w.f["script"], err
}

func (w *cloudflarePlace) Names(ctx context.Context) (map[string]bool, error) {
	var d struct{ Result []struct{ Name string } }
	err := w.do(ctx, "GET", w.path("/secrets"), bearer(w.conn), nil, &d)
	out := map[string]bool{}
	for _, x := range d.Result {
		out[x.Name] = true
	}
	return out, err
}

func (w *cloudflarePlace) patch(ctx context.Context, m map[string]any) error {
	head := bearer(w.conn)
	head["Content-Type"] = "application/merge-patch+json"
	return w.do(ctx, "PATCH", w.path("/secrets-bulk"), head, map[string]any{"secrets": m}, nil)
}

func (w *cloudflarePlace) Set(ctx context.Context, vals map[string]string) error {
	m := map[string]any{}
	for k, v := range vals {
		m[k] = map[string]string{"name": k, "type": "secret_text", "text": v}
	}
	return w.patch(ctx, m)
}

func (w *cloudflarePlace) Delete(ctx context.Context, names []string) error {
	m := map[string]any{}
	for _, k := range names {
		m[k] = nil
	}
	return w.patch(ctx, m)
}

// ---------- Fly.io ----------

var fly = &Provider{ID: "fly", Name: "Fly.io", Token: "Deploy token", TokenURL: "https://fly.io/docs/security/tokens/",
	TokenHelp: "Run: fly tokens create deploy -a your-app. It works for this one app only.",
	Account:   []Field{},
	Place:     []Field{{Key: "app", Label: "App", Example: "acme-shop", re: slugRe}},
	Applies:   "Machines get new values with the next deployment, or right away with: fly secrets deploy", Batch: 50,
	base: "https://api.machines.dev/v1", open: func(c *conn) Place { return &flyPlace{c} }}

type flyPlace struct{ *conn }

func (f *flyPlace) head() map[string]string {
	t := f.token
	for _, s := range []string{"FlyV1 ", "Bearer "} {
		t = strings.TrimPrefix(t, s)
	}
	if strings.HasPrefix(t, "fm1") || strings.HasPrefix(t, "fm2") {
		return map[string]string{"Authorization": "FlyV1 " + t}
	}
	return map[string]string{"Authorization": "Bearer " + t}
}

func (f *flyPlace) path() string { return "/apps/" + esc(f.f["app"]) + "/secrets" }

func (f *flyPlace) Check(ctx context.Context) (string, error) {
	_, err := f.Names(ctx)
	return f.f["app"], err
}

func (f *flyPlace) Names(ctx context.Context) (map[string]bool, error) {
	var d struct{ Secrets []struct{ Name string } }
	err := f.do(ctx, "GET", f.path(), f.head(), nil, &d)
	out := map[string]bool{}
	for _, x := range d.Secrets {
		out[x.Name] = true
	}
	return out, err
}

func (f *flyPlace) Set(ctx context.Context, vals map[string]string) error {
	return f.do(ctx, "POST", f.path(), f.head(), map[string]any{"values": vals}, nil)
}

func (f *flyPlace) Delete(ctx context.Context, names []string) error {
	m := map[string]any{}
	for _, k := range names {
		m[k] = nil
	}
	return f.do(ctx, "POST", f.path(), f.head(), map[string]any{"values": m}, nil)
}

// ---------- Heroku ----------

var heroku = &Provider{ID: "heroku", Name: "Heroku", Token: "API token", TokenURL: "https://devcenter.heroku.com/articles/authentication",
	TokenHelp: "Run: heroku authorizations:create -s write-protected -d envx",
	Account:   []Field{},
	Place:     []Field{{Key: "app", Label: "App", Example: "acme-shop", re: slugRe}},
	Applies:   "Heroku restarts the app by itself when variables change.", MaxValue: 32 << 10, Batch: 50,
	base: "https://api.heroku.com", open: func(c *conn) Place { return &herokuPlace{c} }}

type herokuPlace struct{ *conn }

func (h *herokuPlace) call(ctx context.Context, method string, in, out any) error {
	head := bearer(h.conn)
	head["Accept"] = "application/vnd.heroku+json; version=3"
	return h.do(ctx, method, "/apps/"+esc(h.f["app"])+"/config-vars", head, in, out)
}

func (h *herokuPlace) Check(ctx context.Context) (string, error) {
	_, err := h.Names(ctx)
	return h.f["app"], err
}

func (h *herokuPlace) Names(ctx context.Context) (map[string]bool, error) {
	var d map[string]json.RawMessage
	err := h.call(ctx, "GET", nil, &d)
	out := map[string]bool{}
	for k := range d {
		out[k] = true
	}
	return out, err
}

func (h *herokuPlace) Set(ctx context.Context, vals map[string]string) error {
	return h.call(ctx, "PATCH", vals, nil)
}

func (h *herokuPlace) Delete(ctx context.Context, names []string) error {
	m := map[string]any{}
	for _, k := range names {
		m[k] = nil
	}
	return h.call(ctx, "PATCH", m, nil)
}
