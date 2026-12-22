package server

import "net/http"

// guardDelete: deleting a project or service also deletes its protected variables, so where any environment needs a
// second person, one admin can't do it alone.
func (a *App) guardDelete(acc *Access) error {
	envs, err := a.projectEnvs(acc.Proj.ID)
	if err != nil {
		return err
	}
	for _, e := range envs {
		if !acc.canManage(e) {
			return errf(403, "you can't delete this because %s is closed to you", e.Slug)
		}
		if acc.Org.needsApproval(e) && !acc.canWeaken() {
			return errf(403, "changes to %s need a second person, so only an owner of the organization can delete this", e.Slug)
		}
	}
	return nil
}

func (a *App) handleProjectDelete(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	if err := a.guardDelete(acc); err != nil {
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

func (a *App) handleServiceDelete(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	sid, err := a.serviceFor(acc.Proj.ID, r.PathValue("svc"))
	if err != nil || sid == "" {
		return errNotFound
	}
	if err := a.guardDelete(acc); err != nil {
		return err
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

func (a *App) handleEnvDelete(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	e, err := a.envFor(acc.Proj.ID, r.PathValue("env"))
	if err != nil {
		return err
	}
	if !acc.canManage(e) {
		return errForbidden
	}
	if acc.Org.needsApproval(e) && !acc.canWeaken() {
		return errf(403, "changes to %s need a second person, so only an owner of the organization can delete it", e.Slug)
	}
	var n int
	a.db.QueryRow(`SELECT COUNT(*) FROM environments WHERE project_id=? AND deleted_at=0`, acc.Proj.ID).Scan(&n)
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

func (a *App) routesTrash(mux *http.ServeMux) {}

func (a *App) emptyTrash() {}
