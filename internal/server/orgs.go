package server

import (
	"net/http"
)

func (a *App) handleOrgCreate(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if p.User == nil {
		return errForbidden
	}
	if b, ok, _ := a.setting("org_create"); ok && string(b) == "admin" && !p.User.ServerAdmin {
		return errf(403, "only the server administrator can create organizations here")
	}
	var in struct{ Name, Slug string }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	in.Name = clip(in.Name, 80)
	if in.Name == "" {
		return errf(400, "name is required")
	}
	slug := slugify(in.Slug)
	if slug == "" {
		slug = slugify(in.Name)
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	got, err := createOrg(tx, p.User.ID, in.Name, slug, false)
	if err != nil {
		return err
	}
	var id string
	if err := tx.QueryRow(`SELECT id FROM orgs WHERE slug=?`, got).Scan(&id); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	a.audit(p, id, "", "org.create", got, in.Name)
	writeJSON(w, 201, map[string]string{"slug": got, "name": in.Name})
	return nil
}

func (a *App) handleOrgGet(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, role, err := a.orgFor(p, r.PathValue("org"))
	if err != nil {
		return err
	}
	admin := rank[role] >= rank["admin"]
	people, err := a.people(org)
	if err != nil {
		return err
	}
	members := []map[string]any{}
	for _, m := range people {
		if role == "guest" && m.ID != p.User.ID { // guests don't get the staff list
			continue
		}
		row := map[string]any{"id": m.ID, "email": m.Email, "name": m.Name, "role": m.Role}
		if admin {
			row["joined_at"], row["last_active"], row["two_factor"], row["sign_in"], row["groups"], row["tokens"], row["disabled"], row["invited_by"] =
				m.Joined, m.LastActive, m.TwoFactor, m.SignIn, m.Groups, m.Tokens, m.Disabled, m.InvitedBy
		}
		members = append(members, row)
	}
	invites := []map[string]any{}
	if admin {
		rows, err := a.db.Query(`SELECT i.id,i.email,i.role,i.expires_at,i.emailed,COALESCE(u.email,'') FROM invites i LEFT JOIN users u ON u.id=i.invited_by WHERE i.org_id=? AND i.expires_at>? ORDER BY i.created_at DESC`, org.ID, now())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, email, rl, by string
			var exp int64
			var mailed bool
			if err := rows.Scan(&id, &email, &rl, &exp, &mailed, &by); err != nil {
				return err
			}
			invites = append(invites, map[string]any{"id": id, "email": email, "role": rl, "expires_at": exp, "emailed": mailed, "invited_by": by})
		}
	}
	writeJSON(w, 200, map[string]any{
		"org":  map[string]any{"slug": org.Slug, "name": org.Name, "personal": org.Personal},
		"role": role, "members": members, "invites": invites,
		"can_create_projects": rank[role] >= rank[orDefault(org.Policy.ProjectCreate, "member")],
	})
	return nil
}

func (a *App) handleOrgUpdate(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	var in struct{ Name string }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	if in.Name = clip(in.Name, 80); in.Name == "" {
		return errf(400, "name is required")
	}
	// The short name stays: it is part of links and of every repository's .envx.json.
	if _, err := a.db.Exec(`UPDATE orgs SET name=? WHERE id=?`, in.Name, org.ID); err != nil {
		return err
	}
	if in.Name != org.Name {
		a.audit(p, org.ID, "", "org.rename", org.Slug, org.Name+" → "+in.Name)
	}
	writeJSON(w, 200, map[string]string{"slug": org.Slug, "name": in.Name})
	return nil
}

// handleOrgDelete removes an organization for good. Its projects have to be moved to the trash first, so nobody
// loses live variables to one click.
func (a *App) handleOrgDelete(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, role, err := a.orgFor(p, r.PathValue("org"))
	if err != nil {
		return err
	}
	if role != "owner" || org.Personal {
		return errForbidden
	}
	var in struct{ Confirm string }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	if in.Confirm != org.Slug {
		return errf(400, "type %q to confirm", org.Slug)
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var live int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM projects WHERE org_id=? AND deleted_at=0`, org.ID).Scan(&live); err != nil {
		return err
	}
	if live > 0 {
		return errf(409, "move its %d project(s) to the trash first", live)
	}
	for _, q := range []string{
		`DELETE FROM secret_versions WHERE project_id IN (SELECT id FROM projects WHERE org_id=?)`,
		`DELETE FROM tokens WHERE project_id IN (SELECT id FROM projects WHERE org_id=?)`,
		`DELETE FROM reads WHERE env_id IN (SELECT e.id FROM environments e JOIN projects p ON p.id=e.project_id WHERE p.org_id=?)`,
		`DELETE FROM usage_daily WHERE org_id=?`,
		`DELETE FROM orgs WHERE id=?`,
	} {
		if _, err := tx.Exec(q, org.ID); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	a.audit(p, "", "", "org.delete", org.Slug, org.Name) // the organization's own log can't be opened any more
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}
