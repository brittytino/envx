package server

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/brittytino/envx/internal/dotenv"
)

// A spec says what the code expects of a variable: which environments need it, what kind of value it is, what it is
// for. It belongs to the name, not to a value, so it holds nothing secret. envx warns when an environment doesn't
// meet it, and waits with starting a deployment.

func (a *App) routesSpecs(mux *http.ServeMux) {
	const pp = "/api/orgs/{org}/projects/{proj}"
	mux.HandleFunc("GET "+pp+"/specs", a.api(true, a.handleSpecList))
	mux.HandleFunc("PUT "+pp+"/specs", a.api(true, a.handleSpecPut))
	mux.HandleFunc("GET "+pp+"/secrets/check", a.api(true, a.handleSecretsCheck))
	mux.HandleFunc("POST "+pp+"/secrets/find", a.api(true, a.handleSecretsFind))
}

var specKinds = []string{"", "url", "number", "bool", "json"}

type spec struct {
	Key      string   `json:"key"`
	Scope    string   `json:"scope"` // "shared" or the service's name
	About    string   `json:"about"`
	Kind     string   `json:"kind"`
	Example  string   `json:"example"`
	Required []string `json:"required"`         // environments by name, or ["*"]
	Hidden   bool     `json:"hidden,omitempty"` // also required where this person can't look
	By       string   `json:"updated_by"`
	At       int64    `json:"updated_at"`

	svcID string
	in    []string // environment ids, or ["*"]
}

func (s *spec) needs(e *Env) bool { return slices.Contains(s.in, "*") || slices.Contains(s.in, e.ID) }

// specs returns the rules for a service: its own, and the shared ones it doesn't replace.
func (a *App) specs(projID, svcID string) ([]*spec, error) {
	rows, err := a.db.Query(`SELECT x.key,x.service_id,COALESCE(s.name,'shared'),x.about,x.kind,x.example,x.required,x.updated_by,x.updated_at
	  FROM var_specs x LEFT JOIN services s ON s.id=x.service_id WHERE x.project_id=? AND x.service_id IN (?,'') ORDER BY x.key,x.service_id=''`, projID, svcID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out, seen := []*spec{}, map[string]bool{}
	for rows.Next() {
		s := &spec{}
		var req string
		if err := rows.Scan(&s.Key, &s.svcID, &s.Scope, &s.About, &s.Kind, &s.Example, &req, &s.By, &s.At); err != nil {
			return nil, err
		}
		json.Unmarshal([]byte(req), &s.in)
		if !seen[s.Key] {
			seen[s.Key] = true
			out = append(out, s)
		}
	}
	return out, rows.Err()
}

func (a *App) handleSpecList(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.projectFor(p, r.PathValue("org"), r.PathValue("proj"))
	if err != nil {
		return err
	}
	if acc.Role == "service" {
		return errForbidden
	}
	sid, err := a.serviceFor(acc.Proj.ID, r.URL.Query().Get("service"))
	if err != nil {
		return err
	}
	envs, err := a.projectEnvs(acc.Proj.ID)
	if err != nil {
		return err
	}
	all, err := a.specs(acc.Proj.ID, sid)
	if err != nil {
		return err
	}
	out := []*spec{}
	for _, s := range all {
		s.Required = []string{}
		if slices.Contains(s.in, "*") {
			s.Required = []string{"*"}
		}
		hidden := false
		for _, e := range envs {
			if !slices.Contains(s.in, e.ID) {
				continue
			}
			if acc.Org.Policy.HideNames && !acc.canRead(e, sid) {
				hidden = true
				continue
			}
			s.Required = append(s.Required, e.Slug)
		}
		if s.Hidden = hidden; hidden && len(s.Required) == 0 { // it only exists where this person may not look
			continue
		}
		out = append(out, s)
	}
	writeJSON(w, 200, map[string]any{"specs": out, "can_edit": acc.atLeast("member")})
	return nil
}

// PUT /specs {service, specs: [{key, about, kind, example, required}]}. An empty rule is removed.
func (a *App) handleSpecPut(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.projectFor(p, r.PathValue("org"), r.PathValue("proj"))
	if err != nil {
		return err
	}
	if acc.Role == "service" || !acc.atLeast("member") {
		return errForbidden
	}
	var in struct {
		Service string
		Specs   []spec
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	if len(in.Specs) == 0 || len(in.Specs) > maxChangeKeys {
		return errf(400, "name 1 to %d variables", maxChangeKeys)
	}
	sid, err := a.serviceFor(acc.Proj.ID, in.Service)
	if err != nil {
		return err
	}
	envs, err := a.projectEnvs(acc.Proj.ID)
	if err != nil {
		return err
	}
	shared, err := a.specs(acc.Proj.ID, "")
	if err != nil {
		return err
	}
	before, err := a.specs(acc.Proj.ID, sid)
	if err != nil {
		return err
	}
	ruleOf := func(list []*spec, key string) *spec {
		for _, s := range list {
			if s.Key == key {
				return s
			}
		}
		return &spec{}
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	names := []string{}
	for _, s := range in.Specs {
		if len(s.Key) > maxKeyLen || !dotenv.KeyRe.MatchString(s.Key) {
			return errf(400, "invalid variable name %q", clip(s.Key, 60))
		}
		if !slices.Contains(specKinds, s.Kind) {
			return errf(400, "a value can be url, number, bool or json, not %q", clip(s.Kind, 40))
		}
		s.About, s.Example = clip(s.About, 300), clip(s.Example, 200)
		if s.Example != "" && dotenv.SecretName(s.Key) && dotenv.LooksSecret(s.Example) {
			return errf(400, "the example for %s looks like a real secret. Everybody in the project can read it, so make one up", s.Key)
		}
		ids := []string{}
		for _, n := range s.Required {
			if n == "*" {
				ids = []string{"*"}
				break
			}
			e, err := a.envFor(acc.Proj.ID, n)
			if err != nil {
				return err
			}
			if !slices.Contains(ids, e.ID) {
				ids = append(ids, e.ID)
			}
		}
		// A missing required variable holds deployments, so it takes the right to change an environment to say what it
		// needs. What this person can't see stays as it was.
		was, after := ruleOf(before, s.Key), &spec{in: ids}
		empty := s.About == "" && s.Kind == "" && s.Example == "" && len(ids) == 0
		if empty && sid != "" { // without a rule of its own, the service follows the shared one
			after = ruleOf(shared, s.Key)
		}
		kept := false
		for _, e := range envs {
			if was.needs(e) == after.needs(e) || acc.canWrite(e) {
				continue
			}
			if acc.Org.Policy.HideNames && !acc.canRead(e, sid) && was.needs(e) {
				ids, kept = append(ids, e.ID), true
				continue
			}
			if after.needs(e) && slices.Contains(ids, "*") {
				return errf(403, "only somebody who can change %s can say what it needs, so you can't choose every environment. Name the ones you mean", e.Slug)
			}
			return errf(403, "only somebody who can change %s can say what it needs", e.Slug)
		}
		if empty && !kept {
			_, err = tx.Exec(`DELETE FROM var_specs WHERE project_id=? AND service_id=? AND key=?`, acc.Proj.ID, sid, s.Key)
		} else {
			_, err = tx.Exec(`INSERT INTO var_specs(project_id,service_id,key,about,kind,example,required,updated_by,updated_at) VALUES(?,?,?,?,?,?,?,?,?)
			  ON CONFLICT(project_id,service_id,key) DO UPDATE SET about=excluded.about,kind=excluded.kind,example=excluded.example,required=excluded.required,updated_by=excluded.updated_by,updated_at=excluded.updated_at`,
				acc.Proj.ID, sid, s.Key, s.About, s.Kind, s.Example, toJSON(ids), p.User.Email, now())
		}
		if err != nil {
			return err
		}
		need := strings.Join(s.Required, "+")
		if kept {
			need = strings.TrimPrefix(need+"+others", "+")
		}
		names = append(names, s.Key+map[bool]string{true: " (required in " + map[bool]string{true: "every environment", false: need}[need == "*"] + ")"}[need != ""])
	}
	if err := a.writeEvent(tx, newEvent(p, acc.Org.ID, acc.Proj.ID, "spec.update", orDefault(in.Service, "shared"), strings.Join(names, ", ")), nil); err != nil {
		return err
	}
	// a deployment that waits for a variable may not have to wait any more
	if _, err := tx.Exec(`UPDATE hosting_targets SET dirty=CASE dirty WHEN 3 THEN 3 ELSE 1 END,retry_at=0 WHERE project_id=? AND deploy_due=1 AND auto=1 AND removing=0`, acc.Proj.ID); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	a.hosting.wake()
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

// gapList is what keeps an environment from meeting the rules.
type gapList struct {
	Missing []string          `json:"missing"`
	Wrong   map[string]string `json:"wrong"` // name -> what is wrong, never the value
}

func (g *gapList) wrongNames() []string { return sorted(g.Wrong) }

func headerNames(l []string) string {
	if len(l) > 40 {
		l = l[:40]
	}
	return strings.Join(l, ",")
}

// gaps compares values with the rules. vals must be complete for the scope, with references filled in.
func (a *App) gaps(sc *scopeCtx, vals map[string]string) (*gapList, error) {
	list, err := a.specs(sc.acc.Proj.ID, sc.svcID)
	if err != nil {
		return nil, err
	}
	g := &gapList{Missing: []string{}, Wrong: map[string]string{}}
	for _, s := range list {
		v, ok := vals[s.Key]
		switch {
		case s.needs(sc.env) && (!ok || strings.TrimSpace(v) == ""):
			g.Missing = append(g.Missing, s.Key)
		case ok && v != "":
			if why := wrongKind(s.Kind, v); why != "" {
				g.Wrong[s.Key] = why
			}
		}
	}
	return g, nil
}

func wrongKind(kind, v string) string {
	switch kind {
	case "url":
		if u, err := url.Parse(v); err != nil || u.Scheme == "" || (u.Host == "" && u.Opaque == "" && u.Path == "") {
			return "is not an address like https://example.com"
		}
	case "number":
		if _, err := strconv.ParseFloat(v, 64); err != nil {
			return "is not a number"
		}
	case "bool":
		if !slices.Contains([]string{"true", "false", "1", "0", "yes", "no", "on", "off"}, strings.ToLower(v)) {
			return "is not true or false"
		}
	case "json":
		if !json.Valid([]byte(v)) {
			return "is not valid JSON"
		}
	}
	return ""
}

// GET /secrets/check?env=&service= tells what is missing. It works in a closed environment too, by name only.
func (a *App) handleSecretsCheck(w http.ResponseWriter, r *http.Request, p *Principal) error {
	q := r.URL.Query()
	sc, err := a.scope(p, r, q.Get("env"), q.Get("service"))
	if err != nil {
		return err
	}
	reads := sc.acc.canRead(sc.env, sc.svcID)
	if !reads && (p.User == nil || sc.acc.Org.Policy.HideNames) {
		return errf(403, "you don't have access to the %s environment", sc.env.Slug)
	}
	items, err := a.load(sc, true)
	if err != nil {
		return err
	}
	vals := expandRefs(itemMap(items))
	if !reads { // nothing about the values, not even whether one is empty
		for k := range vals {
			vals[k] = "x"
		}
	}
	g, err := a.gaps(sc, vals)
	if err != nil {
		return err
	}
	if !reads {
		g.Wrong = map[string]string{}
	}
	writeJSON(w, 200, map[string]any{"env": sc.env.Slug, "missing": g.Missing, "wrong": g.Wrong, "names": sorted(vals), "values_checked": reads})
	return nil
}

// errHeld: the variables were sent, and the deployment waits for one that is missing.
type errHeld struct{ msg string }

func (e *errHeld) Error() string { return e.msg }

// readyToDeploy holds a deployment back while something that the code needs is missing.
func (a *App) readyToDeploy(t *hostTarget) error {
	sc, _, ok, err := a.scopeOf("hosting_targets", t.ID)
	if err != nil || !ok {
		return nil // the run itself has dealt with that
	}
	items, err := a.load(sc, true)
	if err != nil {
		return internal(err)
	}
	g, err := a.gaps(sc, expandRefs(itemMap(items)))
	if err != nil {
		return internal(err)
	}
	if len(g.Missing) > 0 {
		return &errHeld{fmt.Sprintf("no deployment was started: %s is required in %s and has no value", strings.Join(g.Missing, ", "), sc.env.Slug)}
	}
	return nil
}

// POST /secrets/find {lines} tells which of the project's secrets stand in a text, so that a commit can be checked
// without downloading them. It only looks at what the person may read anyway.
func (a *App) handleSecretsFind(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.projectFor(p, r.PathValue("org"), r.PathValue("proj"))
	if err != nil {
		return err
	}
	if p.User == nil || (p.Tok != nil && p.Tok.Kind == "app") { // an app that may not see values could guess them here
		return errForbidden
	}
	var in struct{ Lines []string }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	envs, err := a.projectEnvs(acc.Proj.ID)
	if err != nil {
		return err
	}
	text := strings.Join(in.Lines, "\n")
	type hit struct {
		Line  int    `json:"line"`
		Key   string `json:"key"`
		Env   string `json:"env"`
		Scope string `json:"scope"`
	}
	hits, seen, checked, closed := []hit{}, map[string]bool{}, 0, []string{}
	names := a.serviceNames(acc.Proj.ID)
	for _, e := range envs {
		if !acc.canRead(e, "") {
			closed = append(closed, e.Slug)
			continue
		}
		for _, sid := range sorted(names) {
			sc := &scopeCtx{acc: acc, env: e, svcID: sid}
			items, err := a.load(sc, true)
			if err != nil {
				return err
			}
			own, err := a.ownFor(p, sc)
			if err != nil {
				return err
			}
			team := itemMap(items) // the way programs get them, with references filled in and with the person's own values
			mine := maps.Clone(team)
			layOver(mine, items, own, sid)
			for _, m := range []map[string]string{expandRefs(team), expandRefs(mine)} {
				for _, k := range sorted(m) {
					v := dotenv.LongestLine(m[k])
					if seen[v] || !dotenv.LooksSecret(v) {
						continue
					}
					seen[v] = true
					checked++
					if !strings.Contains(text, v) {
						continue
					}
					for i, l := range in.Lines {
						if strings.Contains(l, v) {
							hits = append(hits, hit{i, k, e.Slug, names[sid]})
						}
					}
				}
			}
		}
	}
	writeJSON(w, 200, map[string]any{"hits": hits, "checked": checked, "closed": closed})
	return nil
}
