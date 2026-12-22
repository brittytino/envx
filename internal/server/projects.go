package server

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

type svcIn struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

func cleanPath(p string) string {
	p = strings.Trim(strings.ReplaceAll(strings.TrimSpace(p), "\\", "/"), "/")
	p = strings.TrimPrefix(p, "./")
	if p == "." {
		return ""
	}
	return p
}

func (a *App) handleProjectList(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, role, err := a.orgFor(p, r.PathValue("org"))
	if err != nil {
		return err
	}
	rows, err := a.db.Query(`SELECT p.slug,p.name,p.repo_url,
	  (SELECT COUNT(*) FROM services s WHERE s.project_id=p.id),
	  (SELECT COUNT(*) FROM secrets x WHERE x.project_id=p.id)
	  FROM projects p WHERE p.org_id=? ORDER BY p.name`, org.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var slug, name, repo string
		var ns, nk int
		rows.Scan(&slug, &name, &repo, &ns, &nk)
		out = append(out, map[string]any{"slug": slug, "name": name, "repo_url": repo, "services": ns, "variables": nk})
	}
	writeJSON(w, 200, map[string]any{"projects": out, "role": role})
	return nil
}

func (a *App) handleProjectCreate(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, role, err := a.orgFor(p, r.PathValue("org"))
	if err != nil {
		return err
	}
	if rank[role] < rank["member"] {
		return errForbidden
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
	in.Name = strings.TrimSpace(in.Name)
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
		n := slugify(s.Name)
		if n == "" {
			continue
		}
		if _, err := tx.Exec(`INSERT INTO services(id,project_id,name,path,created_at) VALUES(?,?,?,?,?)`, newID(), pid, n, cleanPath(s.Path), now()); err != nil {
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
	rows, err := a.db.Query(`SELECT slug,name,read_role,write_role,approval FROM environments WHERE project_id=? ORDER BY position,slug`, acc.Proj.ID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var s, n, rr, wr string
		var approval bool
		rows.Scan(&s, &n, &rr, &wr, &approval)
		envs = append(envs, map[string]any{"slug": s, "name": n, "read_role": rr, "write_role": wr, "approval": approval,
			"can_read": rank[acc.Role] >= rank[rr], "can_write": rank[acc.Role] >= rank[wr],
			"can_propose": acc.canPropose(&Env{Approval: approval})})
	}
	rows.Close()
	svcs := []map[string]any{}
	rows, err = a.db.Query(`SELECT name,path FROM services WHERE project_id=? ORDER BY name`, acc.Proj.ID)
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
		"project": map[string]any{"slug": acc.Proj.Slug, "name": acc.Proj.Name, "repo_url": acc.Proj.RepoURL},
		"org":     map[string]any{"slug": acc.Org.Slug, "name": acc.Org.Name},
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
	if in.Name != nil && strings.TrimSpace(*in.Name) != "" {
		a.db.Exec(`UPDATE projects SET name=? WHERE id=?`, strings.TrimSpace(*in.Name), acc.Proj.ID)
	}
	if in.RepoURL != nil {
		a.db.Exec(`UPDATE projects SET repo_url=? WHERE id=?`, strings.TrimSpace(*in.RepoURL), acc.Proj.ID)
	}
	a.audit(p, acc.Org.ID, acc.Proj.ID, "project.update", acc.Proj.Slug, "")
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

func (a *App) handleProjectDelete(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	tx.Exec(`DELETE FROM secret_versions WHERE project_id=?`, acc.Proj.ID)
	if _, err := tx.Exec(`DELETE FROM projects WHERE id=?`, acc.Proj.ID); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	a.audit(p, acc.Org.ID, "", "project.delete", acc.Proj.Slug, "")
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
	name := slugify(in.Name)
	if name == "" || name == "shared" {
		return errf(400, "choose another service name")
	}
	_, err = a.db.Exec(`INSERT INTO services(id,project_id,name,path,created_at) VALUES(?,?,?,?,?)`, newID(), acc.Proj.ID, name, cleanPath(in.Path), now())
	if isUnique(err) {
		return errf(409, "service %q already exists", name)
	}
	if err != nil {
		return err
	}
	a.audit(p, acc.Org.ID, acc.Proj.ID, "service.create", name, in.Path)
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
	res, err := a.db.Exec(`UPDATE services SET path=? WHERE project_id=? AND name=?`, cleanPath(in.Path), acc.Proj.ID, r.PathValue("svc"))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errNotFound
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

func (a *App) handleServiceDelete(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	sid, err := a.serviceFor(acc.Proj.ID, r.PathValue("svc"))
	if err != nil || sid == "" {
		return errNotFound
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	tx.Exec(`DELETE FROM secrets WHERE service_id=?`, sid)
	tx.Exec(`DELETE FROM secret_versions WHERE service_id=?`, sid)
	tx.Exec(`DELETE FROM tokens WHERE service_id=?`, sid)
	tx.Exec(`DELETE FROM sync_targets WHERE service_id=?`, sid)
	tx.Exec(`DELETE FROM change_requests WHERE service_id=?`, sid)
	tx.Exec(`DELETE FROM services WHERE id=?`, sid)
	if err := tx.Commit(); err != nil {
		return err
	}
	a.audit(p, acc.Org.ID, acc.Proj.ID, "service.delete", r.PathValue("svc"), "")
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
	if !validRole(in.ReadRole) || !validRole(in.WriteRole) {
		return errf(400, "invalid role")
	}
	var pos int
	a.db.QueryRow(`SELECT COALESCE(MAX(position),0)+1 FROM environments WHERE project_id=?`, acc.Proj.ID).Scan(&pos)
	_, err = a.db.Exec(`INSERT INTO environments(id,project_id,slug,name,read_role,write_role,position) VALUES(?,?,?,?,?,?,?)`,
		newID(), acc.Proj.ID, slug, strings.TrimSpace(in.Name), in.ReadRole, in.WriteRole, pos)
	if isUnique(err) {
		return errf(409, "environment %q already exists", slug)
	}
	if err != nil {
		return err
	}
	a.audit(p, acc.Org.ID, acc.Proj.ID, "env.create", slug, "")
	writeJSON(w, 201, map[string]string{"slug": slug})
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
		ReadRole  string `json:"read_role"`
		WriteRole string `json:"write_role"`
		Approval  *bool  `json:"approval"`
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	if in.ReadRole == "" {
		in.ReadRole = e.ReadRole
	}
	if in.WriteRole == "" {
		in.WriteRole = e.WriteRole
	}
	if !validRole(in.ReadRole) || !validRole(in.WriteRole) {
		return errf(400, "invalid role")
	}
	approval := e.Approval
	if in.Approval != nil {
		approval = *in.Approval
	}
	if _, err := a.db.Exec(`UPDATE environments SET read_role=?, write_role=?, approval=? WHERE id=?`, in.ReadRole, in.WriteRole, approval, e.ID); err != nil {
		return err
	}
	a.audit(p, acc.Org.ID, acc.Proj.ID, "env.access", e.Slug, fmt.Sprintf("read=%s write=%s approval=%v", in.ReadRole, in.WriteRole, approval))
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

func (a *App) handleEnvDelete(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	e, err := a.envFor(acc.Proj.ID, r.PathValue("env"))
	if err != nil {
		return err
	}
	var n int
	a.db.QueryRow(`SELECT COUNT(*) FROM environments WHERE project_id=?`, acc.Proj.ID).Scan(&n)
	if n <= 1 {
		return errf(400, "a project needs at least one environment")
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	tx.Exec(`DELETE FROM secret_versions WHERE env_id=?`, e.ID)
	tx.Exec(`DELETE FROM tokens WHERE env_id=?`, e.ID)
	if _, err := tx.Exec(`DELETE FROM environments WHERE id=?`, e.ID); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	a.audit(p, acc.Org.ID, acc.Proj.ID, "env.delete", e.Slug, "")
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

// ---------- service tokens (CI / servers) ----------

func (a *App) handleTokenList(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	rows, err := a.db.Query(`SELECT t.id,t.name,COALESCE(e.slug,''),COALESCE(s.name,''),t.created_by,t.created_at,t.last_used,t.expires_at
	  FROM tokens t LEFT JOIN environments e ON e.id=t.env_id LEFT JOIN services s ON s.id=t.service_id
	  WHERE t.kind='service' AND t.project_id=? ORDER BY t.created_at DESC`, acc.Proj.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, name, env, svc, by string
		var created, used, exp int64
		rows.Scan(&id, &name, &env, &svc, &by, &created, &used, &exp)
		out = append(out, map[string]any{"id": id, "name": name, "env": env, "service": svc, "created_by": by, "created_at": created, "last_used": used, "expires_at": exp})
	}
	writeJSON(w, 200, map[string]any{"tokens": out})
	return nil
}

func (a *App) handleTokenCreate(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	var in struct {
		Name        string `json:"name"`
		Env         string `json:"env"`
		Service     string `json:"service"`
		ExpiresDays int    `json:"expires_days"`
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	if strings.TrimSpace(in.Name) == "" {
		return errf(400, "token name is required")
	}
	var envID string
	if in.Env != "" {
		e, err := a.envFor(acc.Proj.ID, in.Env)
		if err != nil {
			return err
		}
		envID = e.ID
	}
	svcID, err := a.serviceFor(acc.Proj.ID, in.Service)
	if err != nil {
		return err
	}
	var exp int64
	if in.ExpiresDays > 0 {
		exp = now() + int64(time.Duration(in.ExpiresDays)*24*3600)
	}
	tok := newToken("envxt")
	id := newID()
	if _, err := a.db.Exec(`INSERT INTO tokens(id,hash,kind,name,project_id,env_id,service_id,created_by,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		id, hashToken(tok), "service", strings.TrimSpace(in.Name), acc.Proj.ID, envID, svcID, p.User.Email, now(), exp); err != nil {
		return err
	}
	a.audit(p, acc.Org.ID, acc.Proj.ID, "token.create", in.Name, "env="+in.Env+" service="+in.Service)
	writeJSON(w, 201, map[string]string{"id": id, "token": tok})
	return nil
}

func (a *App) handleTokenDelete(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	a.db.Exec(`DELETE FROM tokens WHERE id=? AND project_id=? AND kind='service'`, r.PathValue("id"), acc.Proj.ID)
	a.audit(p, acc.Org.ID, acc.Proj.ID, "token.revoke", r.PathValue("id"), "")
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}
