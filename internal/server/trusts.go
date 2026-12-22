package server

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/brittytino/envx/internal/github"
	"github.com/brittytino/envx/internal/oidc"
)

// CI without stored tokens: a pipeline proves who it is with the identity token its platform signs, and gets a
// read-only envx token for 15 minutes. A trust says which repository may read which environment.
//
// The decision only looks at separate claims (repository, repository_id, ref, environment, …), never at "sub":
// GitHub changed what is in there in 2026 and organizations can change it themselves.

func (a *App) routesTrust(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/orgs/{org}/projects/{proj}/trusts", a.api(true, a.handleTrustList))
	mux.HandleFunc("POST /api/orgs/{org}/projects/{proj}/trusts", a.api(true, a.handleTrustCreate))
	mux.HandleFunc("DELETE /api/orgs/{org}/projects/{proj}/trusts/{id}", a.api(true, a.handleTrustDelete))
	mux.HandleFunc("GET /api/orgs/{org}/trusts", a.api(true, a.handleOrgTrusts))
	mux.HandleFunc("POST /api/auth/oidc", a.api(false, a.handleCIExchange))
}

const (
	githubIssuer = "https://token.actions.githubusercontent.com"
	gitlabIssuer = "https://gitlab.com"
	ciTTL        = int64(15 * 60)
)

type trust struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Provider  string `json:"provider"`
	Issuer    string `json:"issuer"`
	Repo      string `json:"repo"` // for "custom": the exact subject
	Ref       string `json:"ref"`
	Env       string `json:"env"`
	Service   string `json:"service"` // "" = any, "shared" = shared variables only
	CreatedBy string `json:"created_by"`
	CreatedAt int64  `json:"created_at"`
	LastUsed  int64  `json:"last_used"`
	Pinned    bool   `json:"pinned"` // the repository has been seen once and is recognized by its number since
	Project   string `json:"project,omitempty"`

	pin, envID, serviceID, host string
}

// trusts lists what may be used right now: nothing in the trash, no service that is gone.
func (a *App) trusts(where string, args ...any) ([]*trust, error) {
	rows, err := a.db.Query(`SELECT t.id,t.name,t.provider,t.issuer,t.subject,t.ref,t.pinned_id,t.env_id,e.slug,t.service_id,CASE WHEN t.service_id=? THEN 'shared' ELSE COALESCE(s.name,'') END,
	    t.created_by,t.created_at,t.last_used,p.slug,t.host
	  FROM trusts t JOIN projects p ON p.id=t.project_id JOIN environments e ON e.id=t.env_id LEFT JOIN services s ON s.id=t.service_id AND s.deleted_at=0
	  WHERE p.deleted_at=0 AND e.deleted_at=0 AND (t.service_id IN ('',?) OR s.id IS NOT NULL) AND `+where+` ORDER BY p.slug,t.created_at,t.rowid`, append([]any{sharedOnly, sharedOnly}, args...)...)
	if err != nil {
		return nil, unavailable(err)
	}
	defer rows.Close()
	out := []*trust{}
	for rows.Next() {
		t := &trust{}
		if err := rows.Scan(&t.ID, &t.Name, &t.Provider, &t.Issuer, &t.Repo, &t.Ref, &t.pin, &t.envID, &t.Env, &t.serviceID, &t.Service, &t.CreatedBy, &t.CreatedAt, &t.LastUsed, &t.Project, &t.host); err != nil {
			return nil, unavailable(err)
		}
		t.Pinned = t.pin != ""
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, unavailable(err)
	}
	return out, nil
}

func (a *App) handleTrustList(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	list, err := a.trusts(`t.project_id=?`, acc.Proj.ID)
	if err != nil {
		return err
	}
	for _, t := range list {
		t.Project = ""
	}
	writeJSON(w, 200, map[string]any{"audience": a.baseURL(r), "trusts": list})
	return nil
}

func (a *App) handleOrgTrusts(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	list, err := a.trusts(`p.org_id=?`, org.ID)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"audience": a.baseURL(r), "trusts": list})
	return nil
}

func (a *App) handleTrustCreate(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	var in struct{ Name, Provider, Issuer, Repo, Ref, Env, Service string }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	if in.Env == "" {
		return errf(400, "choose the environment this repository may read")
	}
	e, err := a.envFor(acc.Proj.ID, in.Env)
	if err != nil {
		return err
	}
	if rank[acc.Role] < rank[e.ReadRole] { // the same rule as for access tokens; temporary access doesn't count
		return errf(403, "you can't open %s to CI because you can't open it yourself", e.Slug)
	}
	svcID, err := a.serviceFor(acc.Proj.ID, in.Service)
	if err != nil {
		return err
	}
	if in.Service == "shared" {
		svcID = sharedOnly
	}
	t := &trust{Provider: in.Provider, Issuer: strings.TrimSpace(in.Issuer), Repo: strings.TrimSpace(in.Repo), Ref: strings.TrimSpace(in.Ref), Env: e.Slug, Service: in.Service}
	if err := t.clean(); err != nil {
		return err
	}
	if t.Issuer != githubIssuer && t.Issuer != gitlabIssuer {
		if !a.rl.allow("trust:"+p.User.ID, 30, 10*time.Minute) {
			return errf(429, "too many attempts, try again in a few minutes")
		}
		prov, err := a.idp().Discover(r.Context(), t.Issuer)
		if err != nil {
			return errf(400, "envx can't use this issuer: %s", providerProblem(t.Issuer, err))
		}
		t.Issuer = prov.Issuer
	}
	t.ID, t.Name = newID(), orDefault(clip(in.Name, 80), clip(t.Repo, 80))
	res, err := a.db.Exec(`INSERT INTO trusts(id,project_id,name,issuer,subject,ref,env_id,service_id,created_by,created_at,provider,host)
	  SELECT ?,?,?,?,?,?,?,?,?,?,?,? WHERE NOT EXISTS(SELECT 1 FROM trusts WHERE project_id=? AND issuer=? AND subject=? COLLATE NOCASE AND ref=? AND env_id=? AND service_id=?)`,
		t.ID, acc.Proj.ID, t.Name, t.Issuer, t.Repo, t.Ref, e.ID, svcID, p.User.Email, now(), t.Provider, r.Host, acc.Proj.ID, t.Issuer, t.Repo, t.Ref, e.ID, svcID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errf(409, "%s may already read %s this way", t.Repo, e.Slug)
	}
	a.audit(p, acc.Org.ID, acc.Proj.ID, "trust.create", t.Name, fmt.Sprintf("%s %s, %s, env=%s service=%s", t.Provider, t.Repo, refWords(t), e.Slug, orDefault(in.Service, "any")))
	out := map[string]any{"id": t.ID, "audience": a.baseURL(r)}
	if t.Provider != "custom" && t.Ref == "" && rank[e.ReadRole] >= rank["admin"] {
		out["warning"] = fmt.Sprintf("Everybody who can push a branch to %s can now read %s. Name a branch, or an environment with protection rules, to limit that.", t.Repo, e.Slug)
	}
	writeJSON(w, 201, out)
	return nil
}

func (a *App) handleTrustDelete(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	if err := a.deleteTrust(p, acc.Org.ID, acc.Proj.ID, r.PathValue("id"), ""); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

// deleteTrust also ends the jobs that got in through it and are still running.
func (a *App) deleteTrust(p *Principal, orgID, projID, id, why string) error {
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var name, env string
	if err := tx.QueryRow(`DELETE FROM trusts WHERE id=? AND project_id=? RETURNING name,COALESCE((SELECT slug FROM environments WHERE id=env_id),'')`, id, projID).Scan(&name, &env); err == sql.ErrNoRows {
		return errNotFound
	} else if err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM tokens WHERE method='oidc' AND created_by=?`, trustActor(id)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	a.audit(p, orgID, projID, "trust.delete", name, strings.TrimSpace("env="+env+" "+why))
	return nil
}

func trustActor(id string) string { return "trust:" + id }

// ---------- the rules of a trust ----------

var (
	gitlabRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*(/[A-Za-z0-9_][A-Za-z0-9_.-]*)+$`)
	ciRefRe  = regexp.MustCompile(`^[^\s\\~^:?\[\x00-\x1f\x7f]{1,200}$`) // what git allows in names, plus *
)

// clean checks a new trust and fills in what can be left out.
func (t *trust) clean() error {
	switch t.Provider {
	case "github":
		if t.Issuer == "" {
			t.Issuer = githubIssuer
		}
		t.Repo = strings.TrimSuffix(strings.TrimPrefix(t.Repo, "https://github.com/"), ".git")
		if !github.ValidRepo(t.Repo) {
			return errf(400, "enter the repository as owner/name, for example acme/shop")
		}
	case "gitlab":
		if t.Issuer = strings.TrimRight(t.Issuer, "/"); t.Issuer == "" {
			t.Issuer = gitlabIssuer
		}
		t.Repo = strings.TrimSuffix(strings.TrimPrefix(t.Repo, t.Issuer+"/"), ".git")
		if !gitlabRe.MatchString(t.Repo) || len(t.Repo) > 255 {
			return errf(400, "enter the GitLab project with its group, for example acme/shop")
		}
	case "custom":
		switch {
		case t.Issuer == "":
			return errf(400, "enter the issuer, the address of whoever signs the tokens")
		case strings.HasPrefix(t.Issuer, githubIssuer) || strings.TrimRight(t.Issuer, "/") == gitlabIssuer:
			return errf(400, "choose GitHub or GitLab instead: the subject of their tokens is not a safe thing to compare")
		case t.Repo == "" || len(t.Repo) > 255 || clip(t.Repo, 255) != t.Repo:
			return errf(400, "enter the exact subject (sub) of the tokens to accept")
		case t.Ref != "":
			return errf(400, "a custom issuer is matched by its subject only; leave ref empty")
		}
	default:
		return errf(400, "provider must be github, gitlab or custom")
	}
	if err := oidc.CheckURL(t.Issuer); err != nil {
		return errf(400, "issuer: %v", err)
	}
	kind, pat := splitRef(t.Ref)
	for _, short := range []string{pat, "tag:" + pat} { // refs/heads/main is kept as main, unless that would mean something else
		if k, p := splitRef(short); k == kind && p == pat && t.Provider != "custom" {
			t.Ref = short
			break
		}
	}
	if (kind == "branch" || kind == "tag" || kind == "env") && !(ciRefRe.MatchString(pat) || kind == "env" && clip(pat, 200) == pat && pat != "") {
		return errf(400, "%q is not a branch. Use a branch like main or release/*, tag:v*, env:production, protected, or pull_request", clip(t.Ref, 80))
	}
	return nil
}

// splitRef explains the ref of a trust:
//
//	""             any branch
//	"release/*"    branches with a matching name (refs/heads/release/* means the same)
//	"tag:v*"       tags with a matching name
//	"env:prod"     jobs that use a GitHub or GitLab environment of this name
//	"protected"    any protected branch or tag
//	"pull_request" pull requests (merge requests), forks included; nothing else ever accepts those
func splitRef(ref string) (kind, pattern string) {
	switch ref {
	case "":
		return "any", ""
	case "protected", "pull_request":
		return ref, ""
	}
	if b, ok := strings.CutPrefix(ref, "refs/heads/"); ok { // always a branch, also one that is called "protected"
		return "branch", b
	}
	if t, ok := strings.CutPrefix(ref, "refs/tags/"); ok {
		return "tag", t
	}
	for _, k := range []string{"tag", "env"} {
		if p, ok := strings.CutPrefix(ref, k+":"); ok {
			return k, p
		}
	}
	return "branch", ref
}

func refWords(t *trust) string {
	if t.Provider == "custom" {
		return "this subject"
	}
	switch kind, pat := splitRef(t.Ref); kind {
	case "any":
		return "any branch"
	case "protected":
		return "protected branches and tags"
	case "pull_request":
		return "pull requests"
	case "env":
		return "jobs with the environment " + pat
	default:
		return kind + " " + pat
	}
}

// globMatch works like the branch filters in a workflow file: * stops at a slash, ** doesn't.
func globMatch(pattern, s string) bool {
	q := regexp.QuoteMeta(pattern)
	q = strings.ReplaceAll(q, `\*\*`, `.*`)
	q = strings.ReplaceAll(q, `\*`, `[^/]*`)
	re, err := regexp.Compile(`(?s)^(?:` + q + `)$`)
	return err == nil && re.MatchString(s)
}

// job is what a CI platform says about the job that holds a token.
type job struct {
	repo, repoID string
	kind, ref    string // branch | tag | "" for anything else
	env          string
	event        string
	pull         bool // started by a pull request: whoever opened it may have written the code
	protected    bool
	why          string // why no trust can match, whatever it says
}

func readJob(provider string, c oidc.Claims) job {
	j := job{env: c.String("environment"), protected: c.String("ref_protected") == "true"}
	switch provider {
	case "github":
		j.repo, j.repoID, j.event = c.String("repository"), c.String("repository_id"), c.String("event_name")
		full := c.String("ref")
		if b, ok := strings.CutPrefix(full, "refs/heads/"); ok {
			j.kind, j.ref = "branch", b
		} else if t, ok := strings.CutPrefix(full, "refs/tags/"); ok {
			j.kind, j.ref = "tag", t
		} else {
			j.ref = full
		}
		j.pull = strings.HasPrefix(j.event, "pull_request") || strings.HasPrefix(full, "refs/pull/")
	case "gitlab":
		j.repo, j.repoID, j.event = c.String("project_path"), c.String("project_id"), c.String("pipeline_source")
		if k := c.String("ref_type"); k == "branch" || k == "tag" {
			j.kind = k
		}
		j.ref = c.String("ref")
		// The ref of a merge request pipeline is the name of the source branch, which can be "main" in a fork.
		j.pull = j.event == "merge_request_event" || j.event == "external_pull_request_event" || strings.HasPrefix(c.String("ref_path"), "refs/merge-requests/")
		if j.event == "parent_pipeline" && !j.protected {
			j.why = "a child pipeline only counts on a protected branch or tag, because its parent may belong to a merge request"
		}
	default:
		j.repo = c.String("sub")
		return j
	}
	if j.repo == "" || j.repoID == "" || j.event == "" {
		j.why = "the token doesn't name the repository, its number and the event that started the job"
	}
	return j
}

// where describes the job for error messages, the audit log and the name of its token.
func (j *job) where() string {
	switch {
	case j.pull:
		return "a pull request"
	case j.kind == "":
		return orDefault(j.ref, "no branch")
	}
	return j.kind + " " + j.ref
}

// allows reports whether the job runs where the trust says. The repository has been compared before.
func (t *trust) allows(j *job) bool {
	if t.Provider == "custom" {
		return true
	}
	if j.why != "" {
		return false
	}
	kind, pat := splitRef(t.Ref)
	if j.pull || kind == "pull_request" {
		return j.pull && kind == "pull_request"
	}
	switch kind {
	case "any":
		return j.kind == "branch"
	case "protected":
		return j.kind != "" && j.protected
	case "env":
		return j.env != "" && globMatch(pat, j.env)
	}
	return j.kind == kind && globMatch(pat, j.ref)
}

func (t *trust) isRepo(j *job) bool {
	if t.Provider == "custom" {
		return t.Repo == j.repo
	}
	return strings.EqualFold(t.Repo, j.repo) // both platforms ignore case in names
}

// ---------- audience ----------

// Without ENVX_PUBLIC_URL a server doesn't know its own name, and believing the Host header of the exchange would let
// another service replay the tokens it receives. So every trust remembers the name its admin used when setting it up,
// and only that name counts for it. One organization can't add names for another.
func audiencesOf(host string) []string {
	return []string{"https://" + host, "http://" + host, "https://" + host + "/", "http://" + host + "/"} // a proxy in front may add the https
}

// audiences lists every name a token of this issuer may have been made for. Without ENVX_PUBLIC_URL that is only the
// first check; forThisServer then compares with the trust itself.
func (a *App) audiences(issuer string) ([]string, error) {
	if a.cfg.PublicURL != "" {
		return []string{a.cfg.PublicURL, a.cfg.PublicURL + "/"}, nil
	}
	rows, err := a.db.Query(`SELECT DISTINCT host FROM trusts WHERE issuer=? AND host<>''`, issuer)
	if err != nil {
		return nil, unavailable(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, unavailable(err)
		}
		out = append(out, audiencesOf(h)...)
	}
	if err := rows.Err(); err != nil {
		return nil, unavailable(err)
	}
	return out, nil
}

// forThisServer leaves out trusts that were set up under another name than the token was made for.
func (a *App) forThisServer(list []*trust, c oidc.Claims) []*trust {
	if a.cfg.PublicURL != "" {
		return list
	}
	aud := c.Strings("aud")
	return slices.DeleteFunc(list, func(t *trust) bool {
		return !slices.ContainsFunc(audiencesOf(t.host), func(x string) bool { return slices.Contains(aud, x) })
	})
}

// ---------- the exchange ----------

type ciRequest struct{ Token, Project, Env, Service string }

// POST /api/auth/oidc {token, project: "org/project", env?, service?}
//
// Anybody can own a repository and have a valid token for it. So until a trust names the caller's own repository, the
// answer is the same whether the project exists or not.
func (a *App) handleCIExchange(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if !a.rl.allow("ci:"+ipKey(p.IP), 300, 10*time.Minute) { // hosted runners share their addresses
		return errf(429, "too many CI sign-ins from this address, try again in a few minutes")
	}
	var in ciRequest
	if err := readJSON(r, &in); err != nil {
		return err
	}
	claims, err := a.checkCIToken(r, in.Token)
	if err != nil {
		return err
	}
	org, pr, list, err := a.trustsFor(in.Project, claims.String("iss"))
	if err != nil {
		return err
	}
	t, j, err := a.pickTrust(p, org, pr, a.forThisServer(list, claims), &in, claims)
	if err != nil {
		return err
	}
	if err := enforce(&Principal{IP: p.IP}, org, ""); err != nil { // the organization's allowed addresses count for CI as well
		return err
	}
	return a.mintCI(w, p, org, pr, t, j, in.Token, claims)
}

func (a *App) checkCIToken(r *http.Request, raw string) (oidc.Claims, error) {
	c, err := oidc.Unverified(raw)
	if err != nil {
		return nil, errf(400, "%v", err)
	}
	iss := c.String("iss")
	if iss != githubIssuer && iss != gitlabIssuer { // never ask a server that no admin has named
		var n int
		if err := a.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM trusts WHERE issuer=?)`, iss).Scan(&n); err != nil {
			return nil, unavailable(err)
		}
		if n == 0 {
			return nil, errf(401, "no project on this server accepts tokens from %s. Add the repository to a project first", orDefault(clip(iss, 200), "an unnamed issuer"))
		}
	}
	want, err := a.audiences(iss)
	if err != nil {
		return nil, err
	}
	c, err = a.idp().Verify(r.Context(), iss, raw, want...)
	var bad oidc.Refusal
	if errors.As(err, &bad) {
		return nil, errf(401, "envx can't accept this CI token: %s", clip(string(bad), 400))
	} else if err != nil {
		log.Printf("keyless CI: %v", err)
		return nil, errf(503, "envx can't check this CI token because %s can't be reached right now. Run the job again in a minute", clip(iss, 200))
	}
	return c, nil
}

// trustsFor returns nothing at all, without an error, if the project doesn't exist.
func (a *App) trustsFor(project, issuer string) (*Org, *Project, []*trust, error) {
	orgSlug, slug, _ := strings.Cut(project, "/")
	pr := &Project{}
	org, err := scanOrg(a.db.QueryRow(`SELECT o.id,o.name,o.slug,o.personal,o.policy,p.id,p.slug FROM projects p JOIN orgs o ON o.id=p.org_id WHERE o.slug=? AND p.slug=? AND p.deleted_at=0`, orgSlug, slug), &pr.ID, &pr.Slug)
	if err == sql.ErrNoRows {
		return nil, nil, nil, nil
	} else if err != nil {
		return nil, nil, nil, unavailable(err)
	}
	pr.OrgID = org.ID
	list, err := a.trusts(`t.project_id=? AND t.issuer=?`, pr.ID, issuer)
	return org, pr, list, err
}

// pickTrust finds the trust a job may use, or says what to change.
func (a *App) pickTrust(p *Principal, org *Org, pr *Project, list []*trust, in *ciRequest, c oidc.Claims) (*trust, *job, error) {
	want := in.Env
	if want != "" && len(list) > 0 {
		if e, err := a.envFor(pr.ID, want); err == nil { // also knows "production" for main
			want = e.Slug
		}
	}
	var j job
	var ok, near []*trust
	for _, t := range list {
		cur := readJob(t.Provider, c)
		if !t.isRepo(&cur) {
			continue
		}
		if t.pin != "" && t.pin != cur.repoID {
			// The same name with another number: the repository was deleted and somebody made a new one.
			if a.rl.allow("ci-pin:"+t.ID, 1, time.Hour) {
				a.audit(&Principal{Tok: &Token{Name: "ci:" + clip(cur.repo, 100)}, IP: p.IP}, org.ID, pr.ID, "trust.refused", t.Name, fmt.Sprintf("repository number %s, expected %s", clip(cur.repoID, 40), t.pin))
			}
			continue
		}
		j, near = cur, append(near, t)
		if (want == "" || t.Env == want) && (in.Service == "" || t.Service == "" || t.Service == in.Service) && t.allows(&cur) {
			ok = append(ok, t)
		}
	}
	if len(near) == 0 {
		j = readJob(platformOf(c), c)
		return nil, nil, errf(403, "no trust in %s matches this job (%s, %s, event %s). An admin of the project can add the repository in envx under CI. If the repository was deleted and created again, remove its trust there and add it again",
			orDefault(clip(in.Project, 120), "the project"), clip(orDefault(j.repo, "unknown repository"), 200), clip(j.where(), 200), orDefault(clip(j.event, 40), "unknown"))
	}
	if len(ok) == 0 {
		if j.why != "" {
			return nil, nil, errf(403, "%s is known here, but %s", j.repo, j.why)
		}
		var may []string
		for _, t := range near {
			s := t.Env + " from " + refWords(t)
			if t.Service != "" {
				s += " (" + t.Service + ")"
			}
			may = append(may, s)
		}
		if near[0].Provider == "custom" {
			return nil, nil, errf(403, "%s may read %s, not %s", clip(j.repo, 200), near[0].Env, orDefault(clip(strings.TrimSpace(want+" "+in.Service), 100), "anything else"))
		}
		msg := fmt.Sprintf("%s may read %s. This job asked for %s and runs on %s", j.repo, strings.Join(may, "; "), orDefault(clip(want, 60), "any environment"), clip(j.where(), 200))
		if j.env != "" {
			msg += " with the environment " + clip(j.env, 100)
		}
		if j.pull {
			msg += ". Pull requests need a trust of their own, because their code may come from a stranger: envx trust add with --ref pull_request, for dev only"
		}
		return nil, nil, &apiErr{code: 403, msg: msg}
	}
	for _, t := range ok[1:] {
		if t.Env != ok[0].Env {
			return nil, nil, errf(400, "%s may read several environments here. Say which one you want", j.repo)
		}
	}
	for _, t := range ok {
		if t.Service == in.Service || t.Service == "" { // the exact service, or all of them
			return t, &j, nil
		}
	}
	for _, t := range ok[1:] {
		if t.Service != ok[0].Service {
			return nil, nil, errf(400, "%s may read several services here. Say which one you want, for example with ENVX_SERVICE", j.repo)
		}
	}
	return ok[0], &j, nil
}

func platformOf(c oidc.Claims) string {
	switch {
	case c.String("repository") != "":
		return "github"
	case c.String("project_path") != "":
		return "gitlab"
	}
	return "custom"
}

var errReplay = errf(401, "this CI token was already used. Every sign-in needs a fresh one: keep the envx token you got, or ask the CI system for another identity token")

// mintCI hands out the short-lived token. The token, the log entry and the pinned repository stand or fall together.
func (a *App) mintCI(w http.ResponseWriter, p *Principal, org *Org, pr *Project, t *trust, j *job, raw string, c oidc.Claims) error {
	once := c.String("iss") + "|" + oidc.ID(raw)
	h := sha256.Sum256([]byte(once))
	// Derived from the identity token, so the database refuses a second use even after a restart.
	id := "ci" + hex.EncodeToString(h[:12])
	exp, _ := c.Time("exp")
	if !a.fed.first(once, exp.Unix()+120) {
		return errReplay
	}
	name := "ci:" + clip(j.repo, 120)
	if j.kind != "" && !j.pull {
		name += "@" + clip(j.ref, 80)
	} else if j.pull {
		name += "@pull-request"
	}
	tok, until := newToken("envxt"), now()+ciTTL
	var refused error
	err := a.auditWith(&Principal{Tok: &Token{ID: id, Name: name}, IP: p.IP}, org.ID, pr.ID, "trust.use", t.Env+"/"+orDefault(t.Service, "any"), jobDetail(t, j, c), func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE trusts SET last_used=?,pinned_id=? WHERE id=? AND pinned_id IN ('',?)`, now(), j.repoID, t.ID, j.repoID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 { // removed, or pinned to another repository, a moment ago
			refused = errf(403, "this trust changed just now, run the job again")
			return refused
		}
		_, err = tx.Exec(`INSERT INTO tokens(id,hash,kind,name,project_id,env_id,service_id,created_by,created_at,expires_at,method) VALUES(?,?,'service',?,?,?,?,?,?,?,'oidc')`,
			id, hashToken(tok), name, pr.ID, t.envID, t.serviceID, trustActor(t.ID), now(), until)
		if isUnique(err) {
			refused = errReplay
		}
		return err
	})
	if err != nil {
		if refused != errReplay {
			a.fed.forget(once) // it wasn't used after all
		}
		if refused != nil {
			return refused
		}
		return err
	}
	a.sweepCI()
	writeJSON(w, 200, map[string]any{"token": tok, "expires_at": until, "env": t.Env, "service": t.Service})
	return nil
}

func jobDetail(t *trust, j *job, c oidc.Claims) string {
	out := []string{"trust " + t.Name}
	if t.Provider != "custom" {
		out = append(out, j.where(), "event "+j.event)
		if j.env != "" {
			out = append(out, "environment "+j.env)
		}
	}
	for _, x := range [][2]string{{"run", "run_id"}, {"pipeline", "pipeline_id"}, {"job", "job_id"}, {"by", "actor"}, {"by", "user_login"}, {"commit", "sha"}} {
		if v := c.String(x[1]); v != "" {
			out = append(out, x[0]+" "+clip(v, 60))
		}
	}
	return clip(strings.Join(out, ", "), 500)
}

// first reports whether an identity token is seen for the first time.
func (f *federation) first(id string, until int64) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.used == nil {
		f.used = map[string]int64{}
	}
	if len(f.used) > 1000 {
		for k, exp := range f.used {
			if exp < now() {
				delete(f.used, k)
			}
		}
	}
	if exp, seen := f.used[id]; seen && exp >= now() {
		return false
	}
	f.used[id] = until
	return true
}

func (f *federation) forget(id string) { f.mu.Lock(); delete(f.used, id); f.mu.Unlock() }

// sweepCI deletes the tokens of finished jobs, and with them the row each one left in the list of readers. The audit
// log keeps what they did. It also drops trusts for services that no longer exist.
func (a *App) sweepCI() {
	for _, q := range []string{
		`DELETE FROM reads WHERE subject IN (SELECT 'token:'||id FROM tokens WHERE method='oidc' AND expires_at<?)`,
		`DELETE FROM tokens WHERE method='oidc' AND expires_at<?`,
	} {
		if _, err := a.db.Exec(q, now()); err != nil {
			log.Printf("keyless CI: %v", err)
			return
		}
	}
	a.db.Exec(`DELETE FROM trusts WHERE service_id NOT IN ('','` + sharedOnly + `') AND service_id NOT IN (SELECT id FROM services)`)
}
