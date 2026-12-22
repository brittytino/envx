package server

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// ---------- who can reach what ----------

// orgMap holds an organization's projects and every rule that decides access to them, so that reports about many
// people don't need a query per person. Decisions still come from effectiveRole and Access, the same code that
// guards each request.
type orgMap struct {
	org      *Org
	projects []*mapProject
	groups   map[string][]string // user id -> group ids
	names    map[string]string   // group id -> name
}

type mapProject struct {
	Project
	envs   []*Env
	users  map[string]string            // user id -> role given directly
	groups map[string]string            // group id -> role
	grants map[string]map[string]string // user id -> env id -> level
}

func (a *App) loadOrgMap(org *Org) (*orgMap, error) {
	m := &orgMap{org: org, groups: map[string][]string{}, names: map[string]string{}}
	by := map[string]*mapProject{}
	rows, err := a.db.Query(`SELECT id,name,slug,restricted FROM projects WHERE org_id=? AND deleted_at=0 ORDER BY name`, org.ID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		p := &mapProject{users: map[string]string{}, groups: map[string]string{}, grants: map[string]map[string]string{}}
		p.OrgID = org.ID
		rows.Scan(&p.ID, &p.Name, &p.Slug, &p.Restricted)
		m.projects, by[p.ID] = append(m.projects, p), p
	}
	rows.Close()
	rows, err = a.db.Query(`SELECT e.project_id,e.id,e.slug,e.name,e.read_role,e.write_role,e.position,e.approval FROM environments e JOIN projects p ON p.id=e.project_id WHERE p.org_id=? AND p.deleted_at=0 AND e.deleted_at=0 ORDER BY e.position,e.slug`, org.ID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var pid string
		e := &Env{}
		rows.Scan(&pid, &e.ID, &e.Slug, &e.Name, &e.ReadRole, &e.WriteRole, &e.Position, &e.Approval)
		by[pid].envs = append(by[pid].envs, e)
	}
	rows.Close()
	rows, err = a.db.Query(`SELECT x.project_id,x.subject_kind,x.subject_id,x.role FROM project_access x JOIN projects p ON p.id=x.project_id WHERE p.org_id=? AND p.deleted_at=0`, org.ID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var pid, kind, sid, role string
		rows.Scan(&pid, &kind, &sid, &role)
		if kind == "group" {
			by[pid].groups[sid] = role
		} else {
			by[pid].users[sid] = role
		}
	}
	rows.Close()
	rows, err = a.db.Query(`SELECT gm.user_id,g.id,g.name FROM groups g LEFT JOIN group_members gm ON gm.group_id=g.id WHERE g.org_id=?`, org.ID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var uid *string
		var gid, name string
		rows.Scan(&uid, &gid, &name)
		m.names[gid] = name
		if uid != nil {
			m.groups[*uid] = append(m.groups[*uid], gid)
		}
	}
	rows.Close()
	rows, err = a.db.Query(`SELECT project_id,user_id,env_id,level FROM grants WHERE org_id=? AND status='active' AND expires_at>?`, org.ID, now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var pid, uid, env, level string
		rows.Scan(&pid, &uid, &env, &level)
		p := by[pid]
		if p == nil {
			continue
		}
		if p.grants[uid] == nil {
			p.grants[uid] = map[string]string{}
		}
		if p.grants[uid][env] != "write" {
			p.grants[uid][env] = level
		}
	}
	return m, rows.Err()
}

// access returns what a person has on a project, or nil if they can't open it.
func (m *orgMap) access(p *mapProject, uid, orgRole string) *Access {
	given := p.users[uid]
	for _, g := range m.groups[uid] {
		if rank[p.groups[g]] > rank[given] {
			given = p.groups[g]
		}
	}
	role := effectiveRole(orgRole, p.Restricted, given)
	if role == "" {
		return nil
	}
	return &Access{Org: m.org, Proj: &p.Project, Role: role, OrgRole: orgRole, Grants: p.grants[uid]}
}

// via explains where a person's role on a project comes from.
func (m *orgMap) via(p *mapProject, uid, orgRole string) string {
	ac := m.access(p, uid, orgRole)
	if ac == nil {
		return ""
	}
	if rank[orgRole] >= rank["admin"] || (!p.Restricted && ac.Role == orgRole) {
		return "organization role"
	}
	if p.users[uid] == ac.Role {
		return "added to the project"
	}
	for _, g := range m.groups[uid] {
		if p.groups[g] == ac.Role {
			return "group " + m.names[g]
		}
	}
	return "organization role"
}

// level sums up one environment: write, propose, read or none.
func (acc *Access) level(e *Env) string {
	switch {
	case acc.canWrite(e):
		return "write"
	case acc.canPropose(e) && acc.canRead(e, ""):
		return "read and propose"
	case acc.canPropose(e):
		return "propose"
	case acc.canRead(e, ""):
		return "read"
	}
	return "none"
}

func (m *orgMap) levels(p *mapProject, ac *Access) []map[string]any {
	out := []map[string]any{}
	for _, e := range p.envs {
		out = append(out, map[string]any{"env": e.Slug, "level": ac.level(e), "temporary": ac.Grants[e.ID] != ""})
	}
	return out
}

// GET /api/orgs/{org}/access[?project=slug][&format=csv] answers "who can read production?".
func (a *App) handleAccessReport(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	om, err := a.loadOrgMap(org)
	if err != nil {
		return err
	}
	people, err := a.people(org)
	if err != nil {
		return err
	}
	only := r.URL.Query().Get("project")
	if r.URL.Query().Get("format") == "csv" {
		a.audit(p, org.ID, "", "access.export", org.Slug, only)
		c := csvDownload(w, "envx-access-"+org.Slug)
		c.Write([]string{"person", "organization_role", "project", "project_role", "comes_from", "environment", "access", "temporary"})
		for _, row := range om.table(people, only) {
			c.Write(row)
		}
		c.Flush()
		return c.Error()
	}
	projects := []map[string]any{}
	for _, pr := range om.projects {
		if only != "" && pr.Slug != only {
			continue
		}
		envs := []map[string]any{}
		for _, e := range pr.envs {
			envs = append(envs, map[string]any{"slug": e.Slug, "name": e.Name, "read_role": e.ReadRole, "write_role": e.WriteRole, "approval": org.needsApproval(e)})
		}
		rows := []map[string]any{}
		for _, u := range people {
			if ac := om.access(pr, u.ID, u.Role); ac != nil && !u.Disabled {
				rows = append(rows, map[string]any{"id": u.ID, "email": u.Email, "name": u.Name, "role": ac.Role, "via": om.via(pr, u.ID, u.Role), "envs": om.levels(pr, ac)})
			}
		}
		projects = append(projects, map[string]any{"slug": pr.Slug, "name": pr.Name, "restricted": pr.Restricted, "envs": envs, "people": rows})
	}
	writeJSON(w, 200, map[string]any{"projects": projects, "people": len(people)})
	return nil
}

func (m *orgMap) table(people []*person, only string) [][]string {
	var out [][]string
	for _, pr := range m.projects {
		if only != "" && pr.Slug != only {
			continue
		}
		for _, u := range people {
			ac := m.access(pr, u.ID, u.Role)
			if ac == nil || u.Disabled {
				continue
			}
			for _, e := range pr.envs {
				out = append(out, []string{csvSafe(u.Email), u.Role, pr.Slug, ac.Role, csvSafe(m.via(pr, u.ID, u.Role)), e.Slug, ac.level(e), fmt.Sprint(ac.Grants[e.ID] != "")})
			}
		}
	}
	return out
}

func csvDownload(w http.ResponseWriter, name string) *csv.Writer {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", "text/csv; charset=utf-8")
	h.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-%s.csv"`, name, time.Now().UTC().Format("2006-01-02")))
	return csv.NewWriter(w)
}

// ---------- access to one project ----------

func validProjectRole(r string) bool { return r == "viewer" || r == "member" || r == "admin" }

func (a *App) handleProjectAccess(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	rows, err := a.db.Query(`SELECT x.subject_kind,x.subject_id,x.role,COALESCE(u.email,g.name,''),COALESCE(u.name,'') FROM project_access x
	  LEFT JOIN users u ON x.subject_kind='user' AND u.id=x.subject_id LEFT JOIN groups g ON x.subject_kind='group' AND g.id=x.subject_id
	  WHERE x.project_id=? ORDER BY x.subject_kind,4`, acc.Proj.ID)
	if err != nil {
		return err
	}
	given := []map[string]any{}
	for rows.Next() {
		var kind, id, role, label, name string
		rows.Scan(&kind, &id, &role, &label, &name)
		given = append(given, map[string]any{"kind": kind, "id": id, "role": role, "label": label, "name": name})
	}
	rows.Close()
	// whom this project's admin can add: people and groups of the organization
	people, groups := []map[string]any{}, []map[string]any{}
	if err := a.each(`SELECT u.id,u.email FROM members m JOIN users u ON u.id=m.user_id WHERE m.org_id=? ORDER BY u.email`, []any{acc.Org.ID}, func(id, email string, _ int) {
		people = append(people, map[string]any{"id": id, "email": email})
	}); err != nil {
		return err
	}
	if err := a.each(`SELECT g.id,g.name,(SELECT COUNT(*) FROM group_members x WHERE x.group_id=g.id) FROM groups g WHERE g.org_id=? ORDER BY g.name`, []any{acc.Org.ID}, func(id, name string, n int) {
		groups = append(groups, map[string]any{"id": id, "name": name, "members": n})
	}); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"restricted": acc.Proj.Restricted, "given": given, "people": people, "groups": groups})
	return nil
}

// PUT /projects/{proj}/access {restricted} or {kind, id, role}; an empty role takes the access away.
func (a *App) handleProjectAccessPut(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	if acc.Org.Personal {
		return errf(400, "a personal workspace belongs to one person")
	}
	var in struct {
		Restricted     *bool
		Kind, ID, Role string
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	if in.Restricted != nil && *in.Restricted != acc.Proj.Restricted {
		if _, err := a.db.Exec(`UPDATE projects SET restricted=? WHERE id=?`, *in.Restricted, acc.Proj.ID); err != nil {
			return err
		}
		a.audit(p, acc.Org.ID, acc.Proj.ID, "project.access", acc.Proj.Slug, map[bool]string{true: "only people who were added", false: "everyone in the organization"}[*in.Restricted])
	}
	if in.ID != "" {
		if in.Role != "" && !validProjectRole(in.Role) {
			return errf(400, "a project role is viewer, member or admin")
		}
		var label string
		switch in.Kind {
		case "user":
			err = a.db.QueryRow(`SELECT u.email FROM members m JOIN users u ON u.id=m.user_id WHERE m.org_id=? AND m.user_id=?`, acc.Org.ID, in.ID).Scan(&label)
		case "group":
			err = a.db.QueryRow(`SELECT name FROM groups WHERE org_id=? AND id=?`, acc.Org.ID, in.ID).Scan(&label)
		default:
			return errf(400, "kind must be user or group")
		}
		if err != nil {
			return errf(404, "%s not found in this organization", in.Kind)
		}
		if in.Role == "" {
			_, err = a.db.Exec(`DELETE FROM project_access WHERE project_id=? AND subject_kind=? AND subject_id=?`, acc.Proj.ID, in.Kind, in.ID)
		} else {
			_, err = a.db.Exec(`INSERT INTO project_access(project_id,subject_kind,subject_id,role) VALUES(?,?,?,?) ON CONFLICT DO UPDATE SET role=excluded.role`, acc.Proj.ID, in.Kind, in.ID, in.Role)
		}
		if err != nil {
			return err
		}
		a.audit(p, acc.Org.ID, acc.Proj.ID, "project.access", acc.Proj.Slug, in.Kind+" "+label+": "+orDefault(in.Role, "removed"))
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

// ---------- temporary access ----------

const (
	defaultMaxHours = 72
	requestTTL      = int64(72 * 3600) // unanswered requests lapse
)

// POST /projects/{proj}/grants {env, level, hours, reason, emergency}
func (a *App) handleGrantRequest(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.projectFor(p, r.PathValue("org"), r.PathValue("proj"))
	if err != nil {
		return err
	}
	if p.User == nil {
		return errForbidden
	}
	var in struct {
		Env, Level, Reason string
		Hours              int
		Emergency          bool
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	e, err := a.envFor(acc.Proj.ID, in.Env)
	if err != nil {
		return err
	}
	if in.Level = orDefault(in.Level, "read"); in.Level != "read" && in.Level != "write" {
		return errf(400, "level must be read or write")
	}
	if in.Reason = clip(in.Reason, 300); in.Reason == "" {
		return errf(400, "say briefly why you need it")
	}
	if acc.canWrite(e) || (in.Level == "read" && acc.canRead(e, "")) {
		return errf(400, "you already have that access to %s", e.Slug)
	}
	max := acc.Org.Policy.MaxAccessHours
	if max == 0 {
		max = defaultMaxHours
	}
	if in.Hours <= 0 {
		in.Hours = min(8, max)
	}
	if in.Hours > max {
		return errf(400, "%s allows temporary access for at most %d hours", acc.Org.Name, max)
	}
	status, exp := "pending", int64(0)
	if in.Emergency {
		switch {
		case !acc.Org.Policy.Emergency:
			return errf(403, "%s doesn't allow emergency access; ask for access instead", acc.Org.Name)
		case !acc.atLeast("member"):
			return errForbidden
		case !p.Tok.MFA && p.Tok.Method != "sso":
			return &apiErr{code: 403, why: "need_2fa", msg: "emergency access needs a sign-in with two-factor"}
		}
		in.Hours, status, exp = 1, "active", now()+3600
	}
	id := newID()
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM grants WHERE user_id=? AND env_id=? AND status='pending'`, p.User.ID, e.ID); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO grants(id,org_id,project_id,env_id,user_id,level,reason,hours,status,emergency,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
		id, acc.Org.ID, acc.Proj.ID, e.ID, p.User.ID, in.Level, in.Reason, in.Hours, status, in.Emergency, now(), exp); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	action := "access.request"
	if in.Emergency {
		action = "access.emergency"
	}
	a.audit(p, acc.Org.ID, acc.Proj.ID, action, e.Slug, fmt.Sprintf("%s for %dh: %s", in.Level, in.Hours, in.Reason))
	subject := fmt.Sprintf("%s asks for access to %s/%s", p.User.Email, acc.Proj.Slug, e.Slug)
	if in.Emergency {
		subject = fmt.Sprintf("Emergency access: %s opened %s/%s", p.User.Email, acc.Proj.Slug, e.Slug)
	}
	a.mailReviewers(acc, e, p.User.ID, subject, fmt.Sprintf("%s for %d hour(s).\nReason: %s\n", in.Level, in.Hours, in.Reason))
	writeJSON(w, 201, map[string]any{"id": id, "status": status, "expires_at": exp})
	return nil
}

type grantRow struct {
	ID        string `json:"id"`
	Project   string `json:"project"`
	Env       string `json:"env"`
	User      string `json:"user"`
	Level     string `json:"level"`
	Reason    string `json:"reason"`
	Hours     int    `json:"hours"`
	Status    string `json:"status"` // pending | active | expired | denied | revoked | lapsed
	Emergency bool   `json:"emergency"`
	CreatedAt int64  `json:"created_at"`
	DecidedBy string `json:"decided_by"`
	DecidedAt int64  `json:"decided_at"`
	ExpiresAt int64  `json:"expires_at"`
	Mine      bool   `json:"mine"`
	CanDecide bool   `json:"can_decide"`

	userID, projectID, envID string
}

func (a *App) grants(org *Org, where string, args ...any) ([]*grantRow, error) {
	rows, err := a.db.Query(`SELECT g.id,p.slug,e.slug,u.email,g.level,g.reason,g.hours,g.status,g.emergency,g.created_at,g.decided_by,g.decided_at,g.expires_at,g.user_id,g.project_id,g.env_id
	  FROM grants g JOIN projects p ON p.id=g.project_id JOIN environments e ON e.id=g.env_id JOIN users u ON u.id=g.user_id
	  WHERE g.org_id=? AND p.deleted_at=0 AND e.deleted_at=0 AND `+where+` ORDER BY g.created_at DESC LIMIT 500`, append([]any{org.ID}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*grantRow{}
	for rows.Next() {
		g := &grantRow{}
		if err := rows.Scan(&g.ID, &g.Project, &g.Env, &g.User, &g.Level, &g.Reason, &g.Hours, &g.Status, &g.Emergency, &g.CreatedAt, &g.DecidedBy, &g.DecidedAt, &g.ExpiresAt, &g.userID, &g.projectID, &g.envID); err != nil {
			return nil, err
		}
		if g.Status == "active" && g.ExpiresAt <= now() {
			g.Status = "expired"
		}
		if g.Status == "pending" && g.CreatedAt+requestTTL < now() {
			g.Status = "lapsed"
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// mayDecide: a project admin whose own role covers what is asked, and never the person asking.
func (acc *Access) mayDecide(e *Env, level, requester, me string) bool {
	if requester == me || !acc.atLeast("admin") {
		return false
	}
	if level == "write" {
		return rank[acc.Role] >= rank[e.WriteRole]
	}
	return rank[acc.Role] >= rank[e.ReadRole]
}

func (m *orgMap) mark(gs []*grantRow, uid, orgRole string) {
	for _, g := range gs {
		g.Mine = g.userID == uid
		for _, pr := range m.projects {
			if pr.ID != g.projectID {
				continue
			}
			ac := m.access(pr, uid, orgRole)
			for _, e := range pr.envs {
				if ac != nil && e.ID == g.envID && g.Status == "pending" {
					g.CanDecide = ac.mayDecide(e, g.Level, g.userID, uid)
				}
			}
		}
	}
}

func (a *App) handleGrantList(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, role, err := a.orgFor(p, r.PathValue("org"))
	if err != nil {
		return err
	}
	where, args := "1", []any{}
	if rank[role] < rank["admin"] {
		where, args = "g.user_id=?", []any{p.User.ID}
	}
	gs, err := a.grants(org, where, args...)
	if err != nil {
		return err
	}
	om, err := a.loadOrgMap(org)
	if err != nil {
		return err
	}
	om.mark(gs, p.User.ID, role)
	writeJSON(w, 200, map[string]any{"grants": gs})
	return nil
}

// POST /grants/{id}/approve | deny | revoke
func (a *App) handleGrantDecide(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, _, err := a.orgFor(p, r.PathValue("org"))
	if err != nil {
		return err
	}
	gs, err := a.grants(org, "g.id=?", r.PathValue("id"))
	if err != nil {
		return err
	}
	if len(gs) == 0 {
		return errNotFound
	}
	g, verb := gs[0], r.PathValue("verb")
	acc, err := a.projectFor(p, org.Slug, g.Project)
	if err != nil {
		return err
	}
	e, err := a.envExact(acc.Proj.ID, g.Env)
	if err != nil {
		return err
	}
	mine := g.userID == p.User.ID
	may := acc.mayDecide(e, g.Level, g.userID, p.User.ID)
	var res interface{ RowsAffected() (int64, error) }
	switch verb {
	case "approve":
		if !may {
			return errf(403, "somebody else with access to %s has to approve this", g.Env)
		}
		if g.Status != "pending" {
			return errf(409, "this request is no longer open")
		}
		res, err = a.db.Exec(`UPDATE grants SET status='active',decided_by=?,decided_at=?,expires_at=? WHERE id=? AND status='pending'`, p.User.Email, now(), now()+int64(g.Hours)*3600, g.ID)
	case "deny":
		if !may && !mine {
			return errForbidden
		}
		res, err = a.db.Exec(`UPDATE grants SET status='denied',decided_by=?,decided_at=? WHERE id=? AND status='pending'`, p.User.Email, now(), g.ID)
	case "revoke":
		if !acc.atLeast("admin") && !mine {
			return errForbidden
		}
		res, err = a.db.Exec(`UPDATE grants SET status='revoked',decided_by=?,decided_at=?,expires_at=? WHERE id=? AND status='active' AND expires_at>?`, p.User.Email, now(), now(), g.ID, now())
	default:
		return errNotFound
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errf(409, "this request is no longer open")
	}
	a.audit(p, org.ID, acc.Proj.ID, "access."+verb, g.Env, fmt.Sprintf("%s: %s for %dh", g.User, g.Level, g.Hours))
	if !mine {
		past := map[string]string{"approve": "approved", "deny": "declined", "revoke": "ended"}[verb]
		a.mailUsers([]string{g.userID}, fmt.Sprintf("Your access to %s/%s was %s", g.Project, g.Env, past), fmt.Sprintf("%s %s your %s access to %s/%s.\n", p.User.Email, past, g.Level, g.Project, g.Env))
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

// ---------- the approvals inbox ----------

// GET /api/orgs/{org}/inbox lists everything that waits for the caller, across all projects.
func (a *App) handleInbox(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, role, err := a.orgFor(p, r.PathValue("org"))
	if err != nil {
		return err
	}
	om, err := a.loadOrgMap(org)
	if err != nil {
		return err
	}
	changes, todo := []*changeRow{}, 0
	for _, pr := range om.projects {
		ac := om.access(pr, p.User.ID, role)
		if ac == nil {
			continue
		}
		list, err := a.changeRows(ac, p, `c.status='pending'`)
		if err != nil {
			return err
		}
		for _, c := range list {
			c.Project = pr.Slug
			if c.CanReview {
				todo++
			}
			if c.CanReview || c.Mine {
				changes = append(changes, c)
			}
		}
	}
	gs, err := a.grants(org, `g.status='pending' AND g.created_at>?`, now()-requestTTL)
	if err != nil {
		return err
	}
	om.mark(gs, p.User.ID, role)
	access := []*grantRow{}
	for _, g := range gs {
		if g.CanDecide {
			todo++
		}
		if g.CanDecide || g.Mine {
			access = append(access, g)
		}
	}
	writeJSON(w, 200, map[string]any{"changes": changes, "access": access, "todo": todo})
	return nil
}

// ---------- telling people ----------

// mailUsers sends a plain message to people by user id. Without SMTP settings it does nothing.
func (a *App) mailUsers(ids []string, subject, body string) {
	if !a.emailEnabled() || len(ids) == 0 {
		return
	}
	if len(ids) > 50 {
		ids = ids[:50]
	}
	var to []string
	for _, id := range ids {
		var e string
		if a.db.QueryRow(`SELECT email FROM users WHERE id=? AND disabled=0`, id).Scan(&e) == nil {
			to = append(to, e)
		}
	}
	go func() {
		for _, e := range to {
			if err := a.sendMail(e, "envx: "+clip(subject, 150), body+"\n"+a.cfg.PublicURL+"/\n"); err != nil {
				a.mailFailed(err)
				return
			}
		}
	}()
}

// mailReviewers tells the people who can decide about an environment that something waits for them.
func (a *App) mailReviewers(acc *Access, e *Env, except, subject, body string) {
	if !a.emailEnabled() {
		return
	}
	om, err := a.loadOrgMap(acc.Org)
	if err != nil {
		return
	}
	people, err := a.people(acc.Org)
	if err != nil {
		return
	}
	var ids []string
	for _, pr := range om.projects {
		if pr.ID != acc.Proj.ID {
			continue
		}
		for _, u := range people {
			if ac := om.access(pr, u.ID, u.Role); ac != nil && u.ID != except && ac.atLeast("admin") && ac.canWrite(e) {
				ids = append(ids, u.ID)
			}
		}
	}
	a.mailUsers(ids, subject, strings.TrimSpace(body)+"\n\nDecide in the inbox of "+acc.Org.Name+":")
}
