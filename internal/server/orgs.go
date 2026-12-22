package server

import (
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"
)

func (a *App) handleOrgCreate(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if p.User == nil {
		return errForbidden
	}
	var in struct{ Name, Slug string }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	in.Name = strings.TrimSpace(in.Name)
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
	if err := tx.Commit(); err != nil {
		return err
	}
	writeJSON(w, 201, map[string]string{"slug": got, "name": in.Name})
	return nil
}

func (a *App) handleOrgGet(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, role, err := a.orgFor(p, r.PathValue("org"))
	if err != nil {
		return err
	}
	members := []map[string]any{}
	rows, err := a.db.Query(`SELECT u.id,u.email,u.name,m.role FROM members m JOIN users u ON u.id=m.user_id WHERE m.org_id=? ORDER BY m.created_at`, org.ID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id, email, name, rl string
		rows.Scan(&id, &email, &name, &rl)
		members = append(members, map[string]any{"id": id, "email": email, "name": name, "role": rl})
	}
	rows.Close()
	invites := []map[string]any{}
	if rank[role] >= rank["admin"] {
		rows, err := a.db.Query(`SELECT id,email,role,expires_at FROM invites WHERE org_id=? ORDER BY created_at DESC`, org.ID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id, email, rl string
			var exp int64
			rows.Scan(&id, &email, &rl, &exp)
			invites = append(invites, map[string]any{"id": id, "email": email, "role": rl, "expires_at": exp})
		}
		rows.Close()
	}
	writeJSON(w, 200, map[string]any{"org": map[string]any{"slug": org.Slug, "name": org.Name, "personal": org.Personal}, "role": role, "members": members, "invites": invites})
	return nil
}

func (a *App) handleInviteCreate(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, role, err := a.orgFor(p, r.PathValue("org"))
	if err != nil {
		return err
	}
	if rank[role] < rank["admin"] {
		return errForbidden
	}
	if org.Personal {
		return errf(400, "personal workspaces can't have members; create an organization first")
	}
	var in struct{ Email, Role string }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	in.Email = strings.ToLower(strings.TrimSpace(in.Email))
	if in.Role == "" {
		in.Role = "member"
	}
	if _, err := mail.ParseAddress(in.Email); err != nil || !validRole(in.Role) || strings.ContainsAny(in.Email, "<>\r\n") {
		return errf(400, "valid email and role required")
	}
	if in.Role == "owner" && role != "owner" {
		return errForbidden
	}
	tok := newToken("envxi")
	a.db.Exec(`DELETE FROM invites WHERE org_id=? AND email=?`, org.ID, in.Email)
	_, err = a.db.Exec(`INSERT INTO invites(id,org_id,email,role,token_hash,invited_by,expires_at,created_at) VALUES(?,?,?,?,?,?,?,?)`,
		newID(), org.ID, in.Email, in.Role, hashToken(tok), p.User.ID, now()+int64((7*24*time.Hour).Seconds()), now())
	if err != nil {
		return err
	}
	a.audit(p, org.ID, "", "member.invite", in.Email, in.Role)
	emailed := a.mailInvite(in.Email, org.Name, p.User.Name, tok)
	base := a.cfg.PublicURL
	if base == "" {
		base = "http://" + r.Host
	}
	writeJSON(w, 201, map[string]any{"link": base + "/#/join/" + tok, "email": in.Email, "role": in.Role, "emailed": emailed})
	return nil
}

func (a *App) handleInviteDelete(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, role, err := a.orgFor(p, r.PathValue("org"))
	if err != nil {
		return err
	}
	if rank[role] < rank["admin"] {
		return errForbidden
	}
	a.db.Exec(`DELETE FROM invites WHERE id=? AND org_id=?`, r.PathValue("id"), org.ID)
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

func (a *App) ownerCount(orgID string) int {
	var n int
	a.db.QueryRow(`SELECT COUNT(*) FROM members WHERE org_id=? AND role='owner'`, orgID).Scan(&n)
	return n
}

func (a *App) handleMemberUpdate(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, role, err := a.orgFor(p, r.PathValue("org"))
	if err != nil {
		return err
	}
	if rank[role] < rank["admin"] {
		return errForbidden
	}
	var in struct{ Role string }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	if !validRole(in.Role) {
		return errf(400, "invalid role")
	}
	uid := r.PathValue("uid")
	var cur, email string
	if a.db.QueryRow(`SELECT m.role,u.email FROM members m JOIN users u ON u.id=m.user_id WHERE m.org_id=? AND m.user_id=?`, org.ID, uid).Scan(&cur, &email) != nil {
		return errNotFound
	}
	if (cur == "owner" || in.Role == "owner") && role != "owner" {
		return errForbidden
	}
	if cur == "owner" && in.Role != "owner" && a.ownerCount(org.ID) <= 1 {
		return errf(400, "an organization needs at least one owner")
	}
	a.db.Exec(`UPDATE members SET role=? WHERE org_id=? AND user_id=?`, in.Role, org.ID, uid)
	a.audit(p, org.ID, "", "member.role", email, cur+" → "+in.Role)
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

func (a *App) handleMemberDelete(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, role, err := a.orgFor(p, r.PathValue("org"))
	if err != nil {
		return err
	}
	uid := r.PathValue("uid")
	self := uid == p.User.ID
	if !self && rank[role] < rank["admin"] {
		return errForbidden
	}
	var cur, email string
	if a.db.QueryRow(`SELECT m.role,u.email FROM members m JOIN users u ON u.id=m.user_id WHERE m.org_id=? AND m.user_id=?`, org.ID, uid).Scan(&cur, &email) != nil {
		return errNotFound
	}
	if cur == "owner" && !self && role != "owner" {
		return errForbidden
	}
	if cur == "owner" && a.ownerCount(org.ID) <= 1 {
		return errf(400, "an organization needs at least one owner")
	}
	if org.Personal {
		return errf(400, "you can't leave your personal workspace")
	}
	a.db.Exec(`DELETE FROM members WHERE org_id=? AND user_id=?`, org.ID, uid)
	a.audit(p, org.ID, "", "member.remove", email, "")
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

func (a *App) handleAudit(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, role, err := a.orgFor(p, r.PathValue("org"))
	if err != nil {
		return err
	}
	if rank[role] < rank["admin"] {
		return errForbidden
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	if before == 0 {
		before = 1 << 62
	}
	rows, err := a.db.Query(`SELECT a.id,a.actor,a.action,a.target,a.detail,a.ip,a.at,COALESCE(p.slug,'') FROM audit a LEFT JOIN projects p ON p.id=a.project_id WHERE a.org_id=? AND a.id<? ORDER BY a.id DESC LIMIT ?`, org.ID, before, limit)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, at int64
		var actor, action, target, detail, ip, proj string
		rows.Scan(&id, &actor, &action, &target, &detail, &ip, &at, &proj)
		out = append(out, map[string]any{"id": id, "actor": actor, "action": action, "target": target, "detail": detail, "ip": ip, "at": at, "project": proj})
	}
	writeJSON(w, 200, map[string]any{"events": out})
	return nil
}
