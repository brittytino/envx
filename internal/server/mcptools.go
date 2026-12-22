package server

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/brittytino/envx/internal/dotenv"
	"log"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
)

// What an app like Claude can do. Each tool needs one of three permissions, which the person gives when they connect:
// read (names), write, and values.

type toolArgs struct {
	Organization string            `json:"organization"`
	Project      string            `json:"project"`
	Environment  string            `json:"environment"`
	Service      string            `json:"service"`
	From         string            `json:"from"`
	To           string            `json:"to"`
	Name         string            `json:"name"`
	Names        []string          `json:"names"`
	Set          map[string]string `json:"set"`
	Overwrite    bool              `json:"overwrite"`
	Bytes        int               `json:"bytes"`
	Format       string            `json:"format"`
	Reason       string            `json:"reason"`
}

type toolCall struct {
	a    *App
	r    *http.Request
	p    *Principal
	in   toolArgs
	org  string
	proj string
}

type mcpTool struct {
	name, title, scope, about string
	danger                    bool // changes or removes something that is there
	props                     map[string]any
	needs                     []string
	run                       func(*toolCall) (any, error)
}

func (t *mcpTool) allowed(scopes string) bool {
	return slices.Contains(strings.Fields(scopes), t.scope)
}

func (t *mcpTool) describe() map[string]any {
	schema := map[string]any{"type": "object", "properties": t.props, "additionalProperties": false}
	if len(t.needs) > 0 {
		schema["required"] = t.needs
	}
	return map[string]any{"name": t.name, "title": t.title, "description": t.about, "inputSchema": schema,
		"annotations": map[string]any{"title": t.title, "readOnlyHint": t.scope != "write", "destructiveHint": t.danger, "idempotentHint": t.scope != "write", "openWorldHint": false}}
}

func str(about string) map[string]any { return map[string]any{"type": "string", "description": about} }

// props describes the arguments; every tool that works on a project takes organization and project.
func props(kv ...any) map[string]any {
	m := map[string]any{"project": str("The project, by its short name or title."), "organization": str("The organization. Only needed when two of them have a project with this name.")}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i].(string)] = kv[i+1]
	}
	return m
}

var (
	argEnv     = str("The environment, for example dev, stage or main.")
	argService = str("A service of the project. Leave it out for the shared variables.")
	argReason  = str("One sentence on why. The person who approves the change reads it.")
	argNames   = map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "minItems": 1, "maxItems": 500, "description": "Names of variables."}
)

var mcpTools []mcpTool

func init() { // not a composite literal at the top: the functions refer to the list themselves
	mcpTools = []mcpTool{
		{name: "list_projects", title: "List projects", scope: "read", about: "Lists the projects the person can open, in all their organizations, with the number of variables and services.",
			props: map[string]any{}, run: toolProjects},
		{name: "get_project", title: "Show a project", scope: "read", about: "Shows a project's environments and services, and what the person may do in each environment (read, write, propose, needs approval).",
			props: props(), needs: []string{"project"}, run: toolProject},
		{name: "list_variables", title: "List variable names", scope: "read", about: "Lists the names of the variables in one environment, with who changed them last, notes, and which are due for replacement. Never returns values.",
			props: props("environment", argEnv, "service", argService), needs: []string{"project", "environment"}, run: toolVariables},
		{name: "compare_environments", title: "Compare environments", scope: "read", about: "Shows which variables are missing in which environments of a project. Never returns values.",
			props: props("service", argService), needs: []string{"project"}, run: toolCompare},
		{name: "check_names", title: "Find missing variables", scope: "read", about: "Checks names that a program needs (for example found in its source code) against every environment, and returns what is missing where and what is stored but not in the list.",
			props: props("service", argService, "names", argNames), needs: []string{"project", "names"}, run: toolCheck},
		{name: "recent_changes", title: "Show recent changes", scope: "read", about: "Shows when variables of an environment were changed and by whom, and the project's change requests with their state. Never returns values.",
			props: props("environment", argEnv, "service", argService), needs: []string{"project", "environment"}, run: toolRecent},
		{name: "get_values", title: "Read values", scope: "values", about: "Returns the secret values of the variables you name. The person's organization sees in its log that they were read. Use it only when the names are not enough, and don't repeat the values in your answer.",
			props: props("environment", argEnv, "service", argService, "names", argNames), needs: []string{"project", "environment", "names"}, run: toolValues},
		{name: "set_variables", title: "Set variables", scope: "write", danger: true, about: "Adds variables or changes their values in one environment. Where approval is needed it files a change request instead. Don't make up secrets: use generate_variable for random ones, and the web app for secrets that the person has.",
			props: props("environment", argEnv, "service", argService, "set", map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "minProperties": 1, "description": "Names and their new values."}, "reason", argReason),
			needs: []string{"project", "environment", "set"}, run: toolSet},
		{name: "generate_variable", title: "Generate a secret", scope: "write", danger: true, about: "Stores a new random secret under a name, without showing it to anybody. Good for session keys and signing secrets. It keeps an existing value unless overwrite is true.",
			props: props("environment", argEnv, "service", argService, "name", str("The variable's name."), "bytes", map[string]any{"type": "integer", "minimum": 16, "maximum": 128, "description": "Random bytes, 32 if left out."},
				"format", map[string]any{"type": "string", "enum": []string{"base64url", "hex"}, "description": "How the bytes are written, base64url if left out."}, "overwrite", map[string]any{"type": "boolean", "description": "Replace the value if there is one."}, "reason", argReason),
			needs: []string{"project", "environment", "name"}, run: toolGenerate},
		{name: "copy_variables", title: "Copy between environments", scope: "write", danger: true, about: "Copies variables from one environment to another without showing the values. Without names it copies everything that is missing in the other environment. Existing values are kept unless overwrite is true. Production should have secrets of its own, so say which ones the person should replace afterwards.",
			props: props("from", str("The environment to copy from."), "to", str("The environment to copy to."), "service", argService, "names", argNames, "overwrite", map[string]any{"type": "boolean", "description": "Replace values that are there already. Needs names."}, "reason", argReason),
			needs: []string{"project", "from", "to"}, run: toolCopy},
		{name: "delete_variables", title: "Delete variables", scope: "write", danger: true, about: "Deletes variables from one environment. Where approval is needed it files a change request instead. The history keeps the old values, so a person can bring them back in the web app.",
			props: props("environment", argEnv, "service", argService, "names", argNames, "reason", argReason), needs: []string{"project", "environment", "names"}, run: toolDelete},
	}
}

func (a *App) runTool(r *http.Request, p *Principal, scopes string, t *mcpTool, raw json.RawMessage) (text string, bad bool) {
	fail := func(err error) (string, bool) {
		var ae *apiErr
		if !errors.As(err, &ae) {
			log.Printf("mcp: %s: %v", t.name, err)
			return "envx had a problem of its own. Try again, and tell the person if it stays.", true
		}
		return ae.msg, true
	}
	if !t.allowed(scopes) {
		return map[string]string{"write": "The person only allowed you to look, not to change anything.", "values": "The person didn't allow you to read values."}[t.scope] +
			" They can change that by connecting envx again.", true
	}
	c := &toolCall{a: a, r: r, p: p}
	if len(raw) > 0 && string(raw) != "null" {
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if err := d.Decode(&c.in); err != nil {
			return fail(errf(400, "the arguments don't fit: %s", clip(err.Error(), 200)))
		}
		var given map[string]any
		json.Unmarshal(raw, &given)
		for k := range given {
			if _, ok := t.props[k]; !ok {
				return fail(errf(400, "%s has no argument called %s", t.name, clip(k, 60)))
			}
		}
	}
	if _, ok := t.props["project"]; ok {
		if err := c.locate(); err != nil {
			return fail(err)
		}
	}
	out, err := t.run(c)
	if err != nil {
		return fail(err)
	}
	b, err := json.Marshal(out)
	if err != nil {
		return fail(err)
	}
	return string(b), false
}

type toolProjectRow struct {
	Organization string `json:"organization"`
	Slug         string `json:"slug"`
	Name         string `json:"name"`
	Repo         string `json:"repo_url,omitempty"`
	Role         string `json:"role"`
	Services     int    `json:"services"`
	Variables    int    `json:"variables"`
}

// projects lists what the person can open. blocked says which organizations keep apps out, and why.
func (c *toolCall) projects() (out []toolProjectRow, blocked map[string]string, err error) {
	var me struct {
		Orgs []struct{ Slug, Name string }
	}
	out, blocked = []toolProjectRow{}, map[string]string{}
	rows, err := c.a.db.Query(`SELECT o.slug FROM members m JOIN orgs o ON o.id=m.org_id WHERE m.user_id=? ORDER BY o.personal,o.name`, c.p.User.ID)
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			rows.Close()
			return nil, nil, err
		}
		me.Orgs = append(me.Orgs, struct{ Slug, Name string }{Slug: s})
	}
	rows.Close()
	for _, o := range me.Orgs {
		var l struct {
			Projects []struct {
				Slug, Name, Role    string
				RepoURL             string `json:"repo_url"`
				Services, Variables int
			}
		}
		if err := c.a.inside(c.r, c.p, "GET", "/api/orgs/"+url.PathEscape(o.Slug)+"/projects", nil, &l); err != nil {
			var ae *apiErr
			if !errors.As(err, &ae) || ae.code >= 500 {
				return nil, nil, err
			}
			blocked[o.Slug] = ae.msg
			continue
		}
		for _, x := range l.Projects {
			out = append(out, toolProjectRow{o.Slug, x.Slug, x.Name, x.RepoURL, x.Role, x.Services, x.Variables})
		}
	}
	return out, blocked, nil
}

// locate finds the project that was meant. People and apps rarely know which organization it is in.
func (c *toolCall) locate() error {
	if strings.TrimSpace(c.in.Project) == "" {
		return errf(400, "say which project")
	}
	all, blocked, err := c.projects()
	if err != nil {
		return err
	}
	var hit []toolProjectRow
	for _, exact := range []bool{true, false} {
		for _, x := range all {
			if c.in.Organization != "" && !strings.EqualFold(x.Organization, c.in.Organization) {
				continue
			}
			if x.Slug == c.in.Project || (!exact && (strings.EqualFold(x.Slug, c.in.Project) || strings.EqualFold(x.Name, c.in.Project))) {
				hit = append(hit, x)
			}
		}
		if len(hit) > 0 {
			break
		}
	}
	switch len(hit) {
	case 1:
		c.org, c.proj = hit[0].Organization, hit[0].Slug
		return nil
	case 0:
		msg := fmt.Sprintf("there is no project called %q that this person can open. list_projects shows all of them", clip(c.in.Project, 60))
		for _, why := range blocked {
			msg += ". " + why
		}
		return errf(404, "%s", msg)
	}
	var where []string
	for _, x := range hit {
		where = append(where, x.Organization)
	}
	return errf(400, "several organizations have a project called %s: %s. Say which one", hit[0].Slug, strings.Join(where, ", "))
}

func (c *toolCall) path(rest string, q ...string) string {
	s := "/api/orgs/" + url.PathEscape(c.org) + "/projects/" + url.PathEscape(c.proj) + rest
	v := url.Values{}
	for i := 0; i+1 < len(q); i += 2 {
		v.Set(q[i], q[i+1])
	}
	if len(v) > 0 {
		s += "?" + v.Encode()
	}
	return s
}

func (c *toolCall) link() string {
	return c.a.baseURL(c.r) + "/#/o/" + url.PathEscape(c.org) + "/p/" + url.PathEscape(c.proj)
}

func toolProjects(c *toolCall) (any, error) {
	all, blocked, err := c.projects()
	if err != nil {
		return nil, err
	}
	out := map[string]any{"projects": all}
	if len(blocked) > 0 {
		out["not_available"] = blocked
	}
	return out, nil
}

func toolProject(c *toolCall) (any, error) {
	var d struct {
		Project struct {
			Name    string
			RepoURL string `json:"repo_url"`
		}
		Role     string
		Services []struct {
			Name string `json:"name"`
			Path string `json:"path"`
		}
		Envs []struct {
			Slug       string `json:"environment"`
			S          string `json:"slug"`
			CanRead    bool   `json:"can_read"`
			CanWrite   bool   `json:"can_write"`
			CanPropose bool   `json:"can_propose"`
			Approval   bool   `json:"approval"`
		}
	}
	if err := c.a.inside(c.r, c.p, "GET", c.path(""), nil, &d); err != nil {
		return nil, err
	}
	envs := []map[string]any{}
	for _, e := range d.Envs {
		envs = append(envs, map[string]any{"environment": e.S, "can_read": e.CanRead, "can_write": e.CanWrite, "can_propose": e.CanPropose, "needs_approval": e.Approval})
	}
	return map[string]any{"organization": c.org, "project": c.proj, "name": d.Project.Name, "repo_url": d.Project.RepoURL, "role": d.Role, "environments": envs, "services": d.Services, "link": c.link()}, nil
}

type toolVar struct {
	Key       string `json:"name"`
	Scope     string `json:"from"`
	UpdatedBy string `json:"changed_by"`
	UpdatedAt string `json:"changed_at"`
	Note      string `json:"note,omitempty"`
	Due       string `json:"replace_by,omitempty"`
	Flagged   string `json:"replace_because,omitempty"`
}

func (c *toolCall) names(env string, resolved bool) ([]item, error) {
	var d struct{ Secrets []item }
	res := "0"
	if resolved {
		res = "1"
	}
	err := c.a.inside(c.r, c.p, "GET", c.path("/secrets", "env", env, "service", c.in.Service, "names", "1", "resolved", res), nil, &d)
	return d.Secrets, err
}

func toolVariables(c *toolCall) (any, error) {
	items, err := c.names(c.in.Environment, true)
	if err != nil {
		return nil, err
	}
	out := []toolVar{}
	for _, it := range items {
		v := toolVar{Key: it.Key, Scope: it.Scope, UpdatedBy: it.UpdatedBy, UpdatedAt: moment(it.UpdatedAt), Note: it.Note, Flagged: it.Flagged}
		if it.DueAt > 0 {
			v.Due = moment(it.DueAt)
		}
		out = append(out, v)
	}
	return map[string]any{"variables": out, "link": c.link()}, nil
}

type driftReply struct {
	Envs []string
	Keys []struct {
		Key     string
		Present map[string]bool
	}
}

func (c *toolCall) drift() (*driftReply, error) {
	var d driftReply
	return &d, c.a.inside(c.r, c.p, "GET", c.path("/secrets/drift", "service", c.in.Service), nil, &d)
}

func toolCompare(c *toolCall) (any, error) {
	d, err := c.drift()
	if err != nil {
		return nil, err
	}
	missing, same := map[string][]string{}, 0
	for _, k := range d.Keys {
		full := true
		for _, e := range d.Envs {
			if !k.Present[e] {
				missing[e], full = append(missing[e], k.Key), false
			}
		}
		if full {
			same++
		}
	}
	return map[string]any{"environments": d.Envs, "missing": missing, "in_all_environments": same, "link": c.link()}, nil
}

func toolCheck(c *toolCall) (any, error) {
	d, err := c.drift()
	if err != nil {
		return nil, err
	}
	has := map[string]map[string]bool{}
	for _, k := range d.Keys {
		has[k.Key] = k.Present
	}
	missing, unused, asked := map[string][]string{}, []string{}, map[string]bool{}
	for _, n := range c.in.Names {
		if asked[n] {
			continue
		}
		asked[n] = true
		for _, e := range d.Envs {
			if !has[n][e] {
				missing[e] = append(missing[e], n)
			}
		}
	}
	for _, k := range d.Keys {
		if !asked[k.Key] {
			unused = append(unused, k.Key)
		}
	}
	return map[string]any{"environments": d.Envs, "missing": missing, "stored_but_not_in_your_list": unused, "link": c.link()}, nil
}

func toolRecent(c *toolCall) (any, error) {
	var t struct {
		Moments []struct {
			At      int64
			By      string
			Changes int
		}
	}
	if err := c.a.inside(c.r, c.p, "GET", c.path("/secrets/timeline", "env", c.in.Environment, "service", c.in.Service), nil, &t); err != nil {
		return nil, err
	}
	var q struct {
		Changes []struct {
			Env, Service, Summary, Status, Note string
			CreatedBy                           string `json:"created_by"`
			CreatedAt                           int64  `json:"created_at"`
			ReviewedBy                          string `json:"reviewed_by"`
		}
	}
	if err := c.a.inside(c.r, c.p, "GET", c.path("/changes"), nil, &q); err != nil {
		return nil, err
	}
	changes, requests := []map[string]any{}, []map[string]any{}
	for _, m := range t.Moments[:min(len(t.Moments), 30)] {
		changes = append(changes, map[string]any{"at": moment(m.At), "by": m.By, "variables": m.Changes})
	}
	for _, x := range q.Changes[:min(len(q.Changes), 30)] {
		requests = append(requests, map[string]any{"environment": x.Env, "service": orDefault(x.Service, "shared"), "summary": x.Summary, "status": x.Status, "note": x.Note, "by": x.CreatedBy, "at": moment(x.CreatedAt), "reviewed_by": x.ReviewedBy})
	}
	return map[string]any{"changes": changes, "change_requests": requests, "link": c.link()}, nil
}

func toolValues(c *toolCall) (any, error) {
	o, _, err := c.a.orgFor(c.p, c.org)
	if err != nil {
		return nil, err
	}
	if o.Policy.AIApps != "" {
		return nil, errf(403, "%s doesn't let apps read values, only names", o.Name)
	}
	if len(c.in.Names) == 0 {
		return nil, errf(400, "say which variables")
	}
	for _, n := range c.in.Names {
		if !dotenv.KeyRe.MatchString(n) {
			return nil, errf(400, "%q is not the name of a variable", clip(n, 60))
		}
	}
	var d struct{ Secrets []item }
	if err := c.a.inside(c.r, c.p, "GET", c.path("/secrets", "env", c.in.Environment, "service", c.in.Service, "resolved", "1", "only", strings.Join(c.in.Names, ",")), nil, &d); err != nil {
		return nil, err
	}
	vals, missing := map[string]string{}, []string{}
	for _, it := range d.Secrets {
		vals[it.Key] = it.Value
	}
	for _, n := range c.in.Names {
		if _, ok := vals[n]; !ok {
			missing = append(missing, n)
		}
	}
	return map[string]any{"values": vals, "not_found": missing}, nil
}

// put sends a change and says in words what became of it.
func (c *toolCall) put(env string, set map[string]string, del []string) (any, error) {
	var res struct {
		changeResult
		Pending bool   `json:"pending"`
		ID      string `json:"id"`
		Change  any    `json:"change"`
	}
	note := clip(c.in.Reason, 400)
	if err := c.a.inside(c.r, c.p, "PUT", c.path("/secrets"), changeSet{Env: env, Service: c.in.Service, Set: set, Delete: del, Note: note}, &res); err != nil {
		return nil, err
	}
	out := map[string]any{"environment": env, "link": c.link()}
	if res.Pending {
		out["result"] = "waiting for approval: nothing has changed yet. Somebody else has to approve it in envx"
		out["variables"] = append(sorted(set), del...)
		return out, nil
	}
	out["result"] = "done"
	for k, v := range map[string][]string{"created": res.Created, "changed": res.Updated, "deleted": res.Deleted, "left_alone_because_personal": res.Personal} {
		if len(v) > 0 {
			out[k] = v
		}
	}
	if res.Unchanged > 0 {
		out["already_right"] = res.Unchanged
	}
	if !changed(&res.changeResult) {
		out["result"] = "nothing changed"
	}
	return out, nil
}

func toolSet(c *toolCall) (any, error) {
	if len(c.in.Set) == 0 {
		return nil, errf(400, "say which variables to set")
	}
	return c.put(c.in.Environment, c.in.Set, nil)
}

func toolDelete(c *toolCall) (any, error) {
	if len(c.in.Names) == 0 {
		return nil, errf(400, "say which variables to delete")
	}
	return c.put(c.in.Environment, nil, c.in.Names)
}

// there returns the names that exist in a scope. Somebody who may only propose changes can't open the environment;
// for them the comparison between environments has to do.
func (c *toolCall) there(env string) (map[string]bool, error) {
	out := map[string]bool{}
	items, err := c.names(env, false)
	if err == nil {
		for _, it := range items {
			out[it.Key] = true
		}
		return out, nil
	}
	d, err2 := c.drift()
	if err2 != nil || !slices.Contains(d.Envs, env) {
		return nil, err
	}
	for _, k := range d.Keys {
		if k.Present[env] {
			out[k.Key] = true
		}
	}
	return out, nil
}

func toolGenerate(c *toolCall) (any, error) {
	n := c.in.Bytes
	if n == 0 {
		n = 32
	}
	if n < 16 || n > 128 {
		return nil, errf(400, "bytes must be between 16 and 128")
	}
	if !c.in.Overwrite {
		has, err := c.there(c.in.Environment)
		if err != nil {
			return nil, err
		}
		if has[c.in.Name] {
			return nil, errf(409, "%s exists already in %s. Set overwrite to true to replace it, after asking the person", clip(c.in.Name, 60), c.in.Environment)
		}
	}
	b := make([]byte, n)
	rand.Read(b)
	v := base64.RawURLEncoding.EncodeToString(b)
	if c.in.Format == "hex" {
		v = hex.EncodeToString(b)
	} else if c.in.Format != "" && c.in.Format != "base64url" {
		return nil, errf(400, "format must be base64url or hex")
	}
	return c.put(c.in.Environment, map[string]string{c.in.Name: v}, nil)
}

func toolCopy(c *toolCall) (any, error) {
	if c.in.Overwrite && len(c.in.Names) == 0 {
		return nil, errf(400, "to replace existing values, say which variables")
	}
	if strings.EqualFold(c.in.From, c.in.To) {
		return nil, errf(400, "from and to are the same environment")
	}
	// What is missing is worked out from names, so values are only opened when there is something to copy.
	src, err := c.names(c.in.From, false)
	if err != nil {
		return nil, err
	}
	has, err := c.there(c.in.To)
	if err != nil {
		return nil, err
	}
	known, take, kept, unknown := map[string]bool{}, []string{}, []string{}, []string{}
	for _, it := range src {
		known[it.Key] = true
	}
	want := c.in.Names
	if len(want) == 0 {
		want = sorted(known)
	}
	for _, n := range want {
		switch {
		case !known[n]:
			unknown = append(unknown, n)
		case has[n] && !c.in.Overwrite:
			if len(c.in.Names) > 0 {
				kept = append(kept, n)
			}
		default:
			take = append(take, n)
		}
	}
	extra := func(m map[string]any) map[string]any {
		if len(kept) > 0 {
			m["kept_existing"] = kept
		}
		if len(unknown) > 0 {
			m["not_found_in_"+c.in.From] = unknown
		}
		return m
	}
	if len(take) == 0 {
		return extra(map[string]any{"result": "nothing to copy", "link": c.link()}), nil
	}
	sort.Strings(take)
	var d struct{ Secrets []item }
	if err := c.a.inside(c.r, c.p, "GET", c.path("/secrets", "env", c.in.From, "service", c.in.Service, "only", strings.Join(take, ",")), nil, &d); err != nil {
		return nil, err
	}
	set := map[string]string{}
	for _, it := range d.Secrets {
		if slices.Contains(take, it.Key) {
			set[it.Key] = it.Value
		}
	}
	res, err := c.put(c.in.To, set, nil)
	if err != nil {
		return nil, err
	}
	return extra(res.(map[string]any)), nil
}
