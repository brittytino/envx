package server

import (
	"database/sql"
	"fmt"
	"net/http"
	"path"
	"strings"
)

type svcIn struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

// cleanPath keeps a service's folder inside the repository: `envx pull --all` writes files there.
func cleanPath(p string) (string, error) {
	p = strings.Trim(strings.ReplaceAll(strings.TrimSpace(p), "\\", "/"), "/")
	p = strings.TrimPrefix(p, "./")
	if p == "." || p == "" {
		return "", nil
	}
	if len(p) > 200 || path.Clean(p) != p || strings.HasPrefix(p, "..") || strings.Contains(p, ":") || clip(p, 200) != p {
		return "", errf(400, "%q is not a folder inside the repository", clip(p, 80))
	}
	return p, nil
}

// checkService validates a new service's name and folder.
func checkService(in svcIn) (name, dir string, err error) {
	name = slugify(in.Name)
	if name == "" || name == "shared" {
		return "", "", errf(400, "choose another service name than %q", clip(in.Name, 60))
	}
	dir, err = cleanPath(in.Path)
	return name, dir, err
}

// One grouped query each instead of one per project. The second goes through the environments, because the unique
// index on secrets(env_id, service_id, key) can answer it without touching a single encrypted value.
const (
	countServices = `SELECT s.project_id,'',COUNT(*) FROM projects p JOIN services s ON s.project_id=p.id WHERE p.org_id=? AND p.deleted_at=0 AND s.deleted_at=0 GROUP BY 1`

	countVariables = `SELECT p.id,'',COUNT(*) FROM projects p JOIN environments e ON e.project_id=p.id CROSS JOIN secrets x ON x.env_id=e.id
	  WHERE p.org_id=? AND p.deleted_at=0 AND e.deleted_at=0 AND x.service_id NOT IN (SELECT id FROM services WHERE deleted_at>0) GROUP BY 1`
)

func (a *App) handleProjectList(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, role, err := a.orgFor(p, r.PathValue("org"))
	if err != nil {
		return err
	}
	given, err := a.givenRoles(org.ID, p.User.ID)
	if err != nil {
		return err
	}
	services, variables := map[string]int{}, map[string]int{}
	for q, m := range map[string]map[string]int{countServices: services, countVariables: variables} {
		if err := a.each(q, []any{org.ID}, func(id, _ string, n int) { m[id] = n }); err != nil {
			return err
		}
	}
	rows, err := a.db.Query(`SELECT id,slug,name,repo_url,restricted FROM projects WHERE org_id=? AND deleted_at=0 ORDER BY name`, org.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, slug, name, repo string
		var restricted bool
		if err := rows.Scan(&id, &slug, &name, &repo, &restricted); err != nil {
			return err
		}
		mine := effectiveRole(role, restricted, given[id])
		if mine == "" {
			continue
		}
		out = append(out, map[string]any{"slug": slug, "name": name, "repo_url": repo, "restricted": restricted, "role": mine, "services": services[id], "variables": variables[id]})
	}
	if err := rows.Err(); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"projects": out, "role": role})
	return nil
}

func (a *App) handleProjectCreate(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, role, err := a.orgFor(p, r.PathValue("org"))
	if err != nil {
		return err
	}
	if rank[role] < rank[orDefault(org.Policy.ProjectCreate, "member")] {
		return errf(403, "only %ss can create projects in %s", orDefault(org.Policy.ProjectCreate, "member"), org.Name)
	}
	var in struct {
		Name     string  `json:"name"`
		Slug     string  `json:"slug"`
		RepoURL  string  `json:"repo_url"`
		Services []svcIn `json:"services"`
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	in.Name = clip(in.Name, 80)
	slug := slugify(in.Slug)
	if slug == "" {
		slug = slugify(in.Name)
	}
	if in.Name == "" {
		in.Name = slug
	}
	if slug == "" {
		return errf(400, "project name is required")
	}
	_, wrapped, err := a.v.NewDEK()
	if err != nil {
		return err
	}
	pid := newID()
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO projects(id,org_id,name,slug,repo_url,wrapped_dek,created_at) VALUES(?,?,?,?,?,?,?)`,
		pid, org.ID, in.Name, slug, strings.TrimSpace(in.RepoURL), wrapped, now()); err != nil {
		if isUnique(err) {
			return errf(409, "a project with this name already exists")
		}
		return err
	}
	defaults := []struct{ slug, name, read, write string }{
		{"dev", "Dev", "viewer", "member"},
		{"stage", "Stage", "member", "member"},
		{"main", "Main", "admin", "admin"},
	}
	for i, e := range defaults {
		if _, err := tx.Exec(`INSERT INTO environments(id,project_id,slug,name,read_role,write_role,position) VALUES(?,?,?,?,?,?,?)`,
			newID(), pid, e.slug, e.name, e.read, e.write, i); err != nil {
			return err
		}
	}
	for _, s := range in.Services {
		if strings.TrimSpace(s.Name) == "" {
			continue
		}
		n, dir, err := checkService(s)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO services(id,project_id,name,path,created_at) VALUES(?,?,?,?,?)`, newID(), pid, n, dir, now()); isUnique(err) {
			return errf(409, "service %q is listed twice", n)
		} else if err != nil {
			return err
		}
	}
	if rank[role] < rank["admin"] { // whoever creates a project can run it
		if _, err := tx.Exec(`INSERT INTO project_access(project_id,subject_kind,subject_id,role) VALUES(?,'user',?,'admin')`, pid, p.User.ID); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	a.audit(p, org.ID, pid, "project.create", slug, "")
	writeJSON(w, 201, map[string]string{"slug": slug, "name": in.Name})
	return nil
}

func (a *App) handleProjectGet(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.projectFor(p, r.PathValue("org"), r.PathValue("proj"))
	if err != nil {
		return err
	}
	if acc.Role == "service" {
		return errForbidden
	}
	envs := []map[string]any{}
	rows, err := a.db.Query(`SELECT id,slug,name,read_role,write_role,approval FROM environments WHERE project_id=? AND deleted_at=0 ORDER BY position,slug`, acc.Proj.ID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var e Env
		if err := rows.Scan(&e.ID, &e.Slug, &e.Name, &e.ReadRole, &e.WriteRole, &e.Approval); err != nil {
			return err
		}
		envs = append(envs, map[string]any{"slug": e.Slug, "name": e.Name, "read_role": e.ReadRole, "write_role": e.WriteRole,
			"approval": acc.needsApproval(&e), "approval_by_policy": !e.Approval && acc.Org.needsApproval(&e), "can_manage": acc.canManage(&e), "temporary": acc.Grants[e.ID],
			"can_read": acc.canRead(&e, ""), "can_write": acc.canWrite(&e), "can_propose": acc.canPropose(&e)})
	}
	rows.Close()
	svcs := []map[string]any{}
	rows, err = a.db.Query(`SELECT name,path FROM services WHERE project_id=? AND deleted_at=0 ORDER BY name`, acc.Proj.ID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var n, pa string
		rows.Scan(&n, &pa)
		svcs = append(svcs, map[string]any{"name": n, "path": pa})
	}
	rows.Close()
	writeJSON(w, 200, map[string]any{
		"project": map[string]any{"slug": acc.Proj.Slug, "name": acc.Proj.Name, "repo_url": acc.Proj.RepoURL, "restricted": acc.Proj.Restricted},
		"org":     map[string]any{"slug": acc.Org.Slug, "name": acc.Org.Name, "personal": acc.Org.Personal, "emergency": acc.Org.Policy.Emergency, "max_access_hours": acc.Org.Policy.MaxAccessHours, "token_max_days": acc.Org.Policy.TokenMaxDays},
		"owner":   acc.canWeaken(),
		"role":    acc.Role, "envs": envs, "services": svcs,
	})
	return nil
}

func (a *App) adminAccess(w http.ResponseWriter, r *http.Request, p *Principal, min string) (*Access, error) {
	acc, err := a.projectFor(p, r.PathValue("org"), r.PathValue("proj"))
	if err != nil {
		return nil, err
	}
	if !acc.atLeast(min) {
		return nil, errForbidden
	}
	return acc, nil
}

func (a *App) handleProjectUpdate(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	var in struct {
		Name    *string `json:"name"`
		RepoURL *string `json:"repo_url"`
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	var what []string
	if in.Name != nil && clip(*in.Name, 80) != "" && clip(*in.Name, 80) != acc.Proj.Name {
		if _, err := a.db.Exec(`UPDATE projects SET name=? WHERE id=?`, clip(*in.Name, 80), acc.Proj.ID); err != nil {
			return err
		}
		what = append(what, acc.Proj.Name+" → "+clip(*in.Name, 80))
	}
	if in.RepoURL != nil && clip(*in.RepoURL, 300) != acc.Proj.RepoURL {
		if _, err := a.db.Exec(`UPDATE projects SET repo_url=? WHERE id=?`, clip(*in.RepoURL, 300), acc.Proj.ID); err != nil {
			return err
		}
		what = append(what, "repository "+clip(*in.RepoURL, 300))
	}
	if len(what) > 0 {
		a.audit(p, acc.Org.ID, acc.Proj.ID, "project.update", acc.Proj.Slug, strings.Join(what, ", "))
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

// ---------- services (monorepo) ----------

func (a *App) handleServiceCreate(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "member")
	if err != nil {
		return err
	}
	var in svcIn
	if err := readJSON(r, &in); err != nil {
		return err
	}
	name, dir, err := checkService(in)
	if err != nil {
		return err
	}
	_, err = a.db.Exec(`INSERT INTO services(id,project_id,name,path,created_at) VALUES(?,?,?,?,?)`, newID(), acc.Proj.ID, name, dir, now())
	if isUnique(err) {
		return errf(409, "service %q already exists", name)
	}
	if err != nil {
		return err
	}
	a.audit(p, acc.Org.ID, acc.Proj.ID, "service.create", name, dir)
	writeJSON(w, 201, map[string]string{"name": name})
	return nil
}

func (a *App) handleServiceUpdate(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "member")
	if err != nil {
		return err
	}
	var in svcIn
	if err := readJSON(r, &in); err != nil {
		return err
	}
	dir, err := cleanPath(in.Path)
	if err != nil {
		return err
	}
	res, err := a.db.Exec(`UPDATE services SET path=? WHERE project_id=? AND name=? AND deleted_at=0`, dir, acc.Proj.ID, r.PathValue("svc"))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errNotFound
	}
	a.audit(p, acc.Org.ID, acc.Proj.ID, "service.update", r.PathValue("svc"), "folder "+orDefault(dir, "(repository root)"))
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

// ---------- environments ----------

func (a *App) handleEnvCreate(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	var in struct {
		Name      string `json:"name"`
		ReadRole  string `json:"read_role"`
		WriteRole string `json:"write_role"`
		After     string `json:"after"` // environment it follows; by default it goes before the last one
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	slug := slugify(in.Name)
	if slug == "" {
		return errf(400, "environment name is required")
	}
	if in.ReadRole == "" {
		in.ReadRole = "member"
	}
	if in.WriteRole == "" {
		in.WriteRole = "member"
	}
	if !validEnvRole(in.ReadRole) || !validEnvRole(in.WriteRole) {
		return errf(400, "invalid role")
	}
	if rank[acc.Role] < rank[in.ReadRole] || rank[acc.Role] < rank[in.WriteRole] {
		return errf(403, "you can't close an environment to yourself")
	}
	envs, err := a.projectEnvs(acc.Proj.ID)
	if err != nil {
		return err
	}
	// dev -> stage -> main: a new step usually belongs before the last one
	at := max(len(envs)-1, 0)
	if in.After != "" {
		e, err := a.envFor(acc.Proj.ID, in.After)
		if err != nil {
			return err
		}
		for i := range envs {
			if envs[i].ID == e.ID {
				at = i + 1
			}
		}
	}
	id := newID()
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	order := []string{}
	for i, e := range envs {
		if i == at {
			order = append(order, id)
		}
		order = append(order, e.ID)
	}
	if at >= len(envs) {
		order = append(order, id)
	}
	_, err = tx.Exec(`INSERT INTO environments(id,project_id,slug,name,read_role,write_role,position) VALUES(?,?,?,?,?,?,?)`,
		id, acc.Proj.ID, slug, clip(in.Name, 40), in.ReadRole, in.WriteRole, at)
	if isUnique(err) {
		return errf(409, "environment %q already exists", slug)
	}
	if err != nil {
		return err
	}
	if err := setPositions(tx, order); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	a.audit(p, acc.Org.ID, acc.Proj.ID, "env.create", slug, "read="+in.ReadRole+" write="+in.WriteRole)
	writeJSON(w, 201, map[string]string{"slug": slug})
	return nil
}

func setPositions(tx *sql.Tx, ids []string) error {
	for i, id := range ids {
		if _, err := tx.Exec(`UPDATE environments SET position=? WHERE id=?`, i, id); err != nil {
			return err
		}
	}
	return nil
}

func (a *App) handleEnvUpdate(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	e, err := a.envFor(acc.Proj.ID, r.PathValue("env"))
	if err != nil {
		return err
	}
	var in struct {
		Name      string `json:"name"`
		ReadRole  string `json:"read_role"`
		WriteRole string `json:"write_role"`
		Approval  *bool  `json:"approval"`
		Move      int    `json:"move"` // -1 = one step earlier, 1 = one step later
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	next := *e
	next.ReadRole, next.WriteRole = orDefault(in.ReadRole, e.ReadRole), orDefault(in.WriteRole, e.WriteRole)
	next.Name = orDefault(clip(in.Name, 40), e.Name)
	if in.Approval != nil {
		next.Approval = *in.Approval
	}
	if !validEnvRole(next.ReadRole) || !validEnvRole(next.WriteRole) {
		return errf(400, "invalid role")
	}
	if !acc.canManage(e, next.ReadRole, next.WriteRole) {
		return errf(403, "only somebody whose role covers %s can change who may use it", e.Slug)
	}
	weaker := (e.Approval && !next.Approval) || rank[next.ReadRole] < rank[e.ReadRole] || rank[next.WriteRole] < rank[e.WriteRole]
	if weaker && acc.Org.needsApproval(e) && !acc.canWeaken() {
		return errf(403, "changes to %s need a second person, so only an owner of the organization can loosen its rules", e.Slug)
	}
	if next.Approval && !e.Approval {
		if err := a.enoughReviewers(acc, &next); err != nil {
			return err
		}
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE environments SET name=?,read_role=?,write_role=?,approval=? WHERE id=?`, next.Name, next.ReadRole, next.WriteRole, next.Approval, e.ID); err != nil {
		return err
	}
	if in.Move != 0 {
		envs, err := a.projectEnvs(acc.Proj.ID)
		if err != nil {
			return err
		}
		ids, at := []string{}, 0
		for i, x := range envs {
			ids = append(ids, x.ID)
			if x.ID == e.ID {
				at = i
			}
		}
		if to := at + in.Move; to >= 0 && to < len(ids) {
			ids[at], ids[to] = ids[to], ids[at]
			if err := setPositions(tx, ids); err != nil {
				return err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if next.ReadRole != e.ReadRole || next.WriteRole != e.WriteRole || next.Approval != e.Approval {
		a.audit(p, acc.Org.ID, acc.Proj.ID, "env.access", e.Slug, fmt.Sprintf("read=%s write=%s approval=%v (was read=%s write=%s approval=%v)", next.ReadRole, next.WriteRole, next.Approval, e.ReadRole, e.WriteRole, e.Approval))
	}
	if next.Name != e.Name || in.Move != 0 {
		a.audit(p, acc.Org.ID, acc.Proj.ID, "env.update", e.Slug, next.Name)
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

// enoughReviewers refuses approval where nobody could ever approve.
func (a *App) enoughReviewers(acc *Access, e *Env) error {
	om, err := a.loadOrgMap(acc.Org)
	if err != nil {
		return err
	}
	people, err := a.people(acc.Org)
	if err != nil {
		return err
	}
	n := 0
	for _, pr := range om.projects {
		if pr.ID != acc.Proj.ID {
			continue
		}
		for _, u := range people {
			if ac := om.access(pr, u.ID, u.Role); ac != nil && !u.Disabled && ac.canReview(e) {
				n++
			}
		}
	}
	if n < 2 {
		return errf(400, "approval needs at least two people who can edit %s; right now there is %d", e.Slug, n)
	}
	return nil
}
