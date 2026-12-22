package server

import (
	"net/http"
	"sort"
	"strings"
)

// Groups give several people the same access to projects. Single sign-on can fill them.

func (a *App) handleGroupList(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	type member struct {
		ID     string `json:"id"`
		Email  string `json:"email"`
		Name   string `json:"name"`
		Source string `json:"source"`
	}
	type access struct {
		Project string `json:"project"`
		Name    string `json:"name"`
		Role    string `json:"role"`
	}
	type group struct {
		ID       string   `json:"id"`
		Name     string   `json:"name"`
		External string   `json:"external"`
		Members  []member `json:"members"`
		Projects []access `json:"projects"`
	}
	out, by := []*group{}, map[string]*group{}
	rows, err := a.db.Query(`SELECT id,name,external FROM groups WHERE org_id=? ORDER BY name`, org.ID)
	if err != nil {
		return err
	}
	for rows.Next() {
		g := &group{Members: []member{}, Projects: []access{}}
		rows.Scan(&g.ID, &g.Name, &g.External)
		out, by[g.ID] = append(out, g), g
	}
	rows.Close()
	rows, err = a.db.Query(`SELECT gm.group_id,u.id,u.email,u.name,gm.source FROM group_members gm JOIN groups g ON g.id=gm.group_id JOIN users u ON u.id=gm.user_id WHERE g.org_id=? ORDER BY u.email`, org.ID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var gid string
		var m member
		rows.Scan(&gid, &m.ID, &m.Email, &m.Name, &m.Source)
		by[gid].Members = append(by[gid].Members, m)
	}
	rows.Close()
	rows, err = a.db.Query(`SELECT x.subject_id,p.slug,p.name,x.role FROM project_access x JOIN projects p ON p.id=x.project_id WHERE p.org_id=? AND p.deleted_at=0 AND x.subject_kind='group' ORDER BY p.name`, org.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var gid string
		var x access
		rows.Scan(&gid, &x.Project, &x.Name, &x.Role)
		if g := by[gid]; g != nil {
			g.Projects = append(g.Projects, x)
		}
	}
	writeJSON(w, 200, map[string]any{"groups": out})
	return rows.Err()
}

type groupIn struct {
	Name     *string   `json:"name"`
	External *string   `json:"external"`
	Members  *[]string `json:"members"` // user ids; replaces the list
}

func (a *App) handleGroupCreate(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	if org.Personal {
		return errf(400, "personal workspaces have no groups")
	}
	var in groupIn
	if err := readJSON(r, &in); err != nil {
		return err
	}
	if in.Name == nil || clip(*in.Name, 60) == "" {
		return errf(400, "group name is required")
	}
	id := newID()
	name := clip(*in.Name, 60)
	if _, err := a.db.Exec(`INSERT INTO groups(id,org_id,name,created_at) VALUES(?,?,?,?)`, id, org.ID, name, now()); isUnique(err) {
		return errf(409, "there is already a group called %s", name)
	} else if err != nil {
		return err
	}
	a.audit(p, org.ID, "", "group.create", name, "")
	in.Name = nil
	if err := a.updateGroup(p, org, id, in); err != nil {
		return err
	}
	writeJSON(w, 201, map[string]string{"id": id})
	return nil
}

func (a *App) handleGroupUpdate(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	var in groupIn
	if err := readJSON(r, &in); err != nil {
		return err
	}
	if err := a.updateGroup(p, org, r.PathValue("gid"), in); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

func (a *App) updateGroup(p *Principal, org *Org, id string, in groupIn) error {
	var name, ext string
	if a.db.QueryRow(`SELECT name,external FROM groups WHERE id=? AND org_id=?`, id, org.ID).Scan(&name, &ext) != nil {
		return errNotFound
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var notes []string
	if in.Name != nil {
		n := clip(*in.Name, 60)
		if n == "" {
			return errf(400, "group name is required")
		}
		if n != name {
			if _, err := tx.Exec(`UPDATE groups SET name=? WHERE id=?`, n, id); isUnique(err) {
				return errf(409, "there is already a group called %s", n)
			} else if err != nil {
				return err
			}
			notes = append(notes, "renamed to "+n)
		}
	}
	if in.External != nil && clip(*in.External, 200) != ext {
		e := clip(*in.External, 200)
		if _, err := tx.Exec(`UPDATE groups SET external=? WHERE id=?`, e, id); err != nil {
			return err
		}
		notes = append(notes, "filled from sign-in group "+orDefault(e, "(none)"))
	}
	if in.Members != nil {
		want := map[string]bool{}
		for _, uid := range *in.Members {
			want[uid] = true
		}
		have := map[string]string{}
		rows, err := tx.Query(`SELECT u.id,u.email FROM group_members gm JOIN users u ON u.id=gm.user_id WHERE gm.group_id=?`, id)
		if err != nil {
			return err
		}
		for rows.Next() {
			var uid, email string
			rows.Scan(&uid, &email)
			have[uid] = email
		}
		rows.Close()
		var add, del []string
		for uid := range want {
			if have[uid] != "" {
				continue
			}
			var email string
			if tx.QueryRow(`SELECT u.email FROM members m JOIN users u ON u.id=m.user_id WHERE m.org_id=? AND m.user_id=?`, org.ID, uid).Scan(&email) != nil {
				return errf(400, "only people in %s can be in its groups", org.Name)
			}
			if _, err := tx.Exec(`INSERT INTO group_members(group_id,user_id) VALUES(?,?)`, id, uid); err != nil {
				return err
			}
			add = append(add, "+"+email)
		}
		for uid, email := range have {
			if !want[uid] {
				if _, err := tx.Exec(`DELETE FROM group_members WHERE group_id=? AND user_id=?`, id, uid); err != nil {
					return err
				}
				del = append(del, "-"+email)
			}
		}
		sort.Strings(add)
		sort.Strings(del)
		notes = append(append(notes, add...), del...)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if len(notes) > 0 {
		a.audit(p, org.ID, "", "group.update", name, strings.Join(notes, " "))
	}
	return nil
}

func (a *App) handleGroupDelete(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var name string
	id := r.PathValue("gid")
	if tx.QueryRow(`DELETE FROM groups WHERE id=? AND org_id=? RETURNING name`, id, org.ID).Scan(&name) != nil {
		return errNotFound
	}
	if _, err := tx.Exec(`DELETE FROM project_access WHERE subject_kind='group' AND subject_id=?`, id); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	a.audit(p, org.ID, "", "group.delete", name, "")
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}
