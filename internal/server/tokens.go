package server

import (
	"fmt"
	"net/http"
	"strings"
)

// Service tokens let CI and servers read variables. They belong to one project and never see more than the scope
// they were created with.

type tokenRow struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Project    string   `json:"project"`
	Env        string   `json:"env"`     // "" = any
	Service    string   `json:"service"` // "" = any, "shared" = shared variables only
	CreatedBy  string   `json:"created_by"`
	Owner      string   `json:"owner"` // who answers for it now; "" if that person left
	CreatedAt  int64    `json:"created_at"`
	LastUsed   int64    `json:"last_used"`
	LastIP     string   `json:"last_ip"`
	ExpiresAt  int64    `json:"expires_at"`
	AllowedIPs []string `json:"allowed_ips"`
	Issues     []string `json:"issues"` // expired | expiring | no_expiry | unused | owner_left | too_long
}

const tokenIdle = int64(90 * 86400)

// serviceTokens lists the tokens of an organization's live projects. The ones CI jobs get for a few minutes
// (method oidc) aren't among them; what matters there is the trust they come from.
func (a *App) serviceTokens(org *Org, where string, args ...any) ([]*tokenRow, error) {
	rows, err := a.db.Query(`SELECT t.id,t.name,p.slug,COALESCE(e.slug,''),CASE WHEN t.service_id=? THEN 'shared' ELSE COALESCE(s.name,'') END,t.created_by,
	    COALESCE((SELECT u.email FROM members m JOIN users u ON u.id=m.user_id WHERE m.org_id=p.org_id AND m.user_id=t.owner_id AND u.disabled=0),''),
	    t.created_at,t.last_used,t.last_ip,t.expires_at,t.allowed_ips
	  FROM tokens t JOIN projects p ON p.id=t.project_id LEFT JOIN environments e ON e.id=t.env_id LEFT JOIN services s ON s.id=t.service_id
	  WHERE t.kind='service' AND t.method<>'oidc' AND p.org_id=? AND p.deleted_at=0 AND COALESCE(e.deleted_at,0)=0 AND COALESCE(s.deleted_at,0)=0 AND `+where+` ORDER BY t.created_at DESC,t.name`, append([]any{sharedOnly, org.ID}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*tokenRow{}
	for rows.Next() {
		t := &tokenRow{Issues: []string{}}
		var ips string
		if err := rows.Scan(&t.ID, &t.Name, &t.Project, &t.Env, &t.Service, &t.CreatedBy, &t.Owner, &t.CreatedAt, &t.LastUsed, &t.LastIP, &t.ExpiresAt, &ips); err != nil {
			return nil, err
		}
		t.AllowedIPs = strings.Fields(ips)
		n, max := now(), int64(org.Policy.TokenMaxDays)*86400
		switch {
		case t.ExpiresAt == 0:
			t.Issues = append(t.Issues, "no_expiry")
		case t.ExpiresAt < n:
			t.Issues = append(t.Issues, "expired")
		case t.ExpiresAt < n+14*86400:
			t.Issues = append(t.Issues, "expiring")
		}
		if max > 0 && t.ExpiresAt > t.CreatedAt+max+86400 {
			t.Issues = append(t.Issues, "too_long")
		}
		if (t.LastUsed == 0 && t.CreatedAt < n-14*86400) || (t.LastUsed > 0 && t.LastUsed < n-tokenIdle) {
			t.Issues = append(t.Issues, "unused")
		}
		if t.Owner == "" {
			t.Issues = append(t.Issues, "owner_left")
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (a *App) handleTokenList(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	out, err := a.serviceTokens(acc.Org, `t.project_id=?`, acc.Proj.ID)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"tokens": out, "max_days": acc.Org.Policy.TokenMaxDays})
	return nil
}

func (a *App) handleOrgTokens(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	out, err := a.serviceTokens(org, `1`)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"tokens": out, "max_days": org.Policy.TokenMaxDays})
	return nil
}

func (a *App) handleTokenCreate(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	var in struct {
		Name        string   `json:"name"`
		Env         string   `json:"env"`
		Service     string   `json:"service"`
		ExpiresDays int      `json:"expires_days"`
		AllowedIPs  []string `json:"allowed_ips"`
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	if in.Name = clip(in.Name, 80); in.Name == "" {
		return errf(400, "token name is required")
	}
	// A token can't open what its creator can't.
	envs, err := a.projectEnvs(acc.Proj.ID)
	if err != nil {
		return err
	}
	var envID string
	if in.Env != "" {
		e, err := a.envFor(acc.Proj.ID, in.Env)
		if err != nil {
			return err
		}
		envID, envs = e.ID, []*Env{e}
	}
	for _, e := range envs {
		if rank[acc.Role] < rank[e.ReadRole] { // temporary access doesn't count: the token would outlive it
			return errf(403, "you can't create a token for %s because you can't open it yourself", e.Slug)
		}
	}
	svcID, err := a.serviceFor(acc.Proj.ID, in.Service)
	if err != nil {
		return err
	}
	if in.Service == "shared" {
		svcID = sharedOnly
	}
	if max := acc.Org.Policy.TokenMaxDays; max > 0 && (in.ExpiresDays <= 0 || in.ExpiresDays > max) {
		return errf(400, "%s requires tokens to expire within %d days", acc.Org.Name, max)
	}
	var exp int64
	if in.ExpiresDays > 0 {
		if in.ExpiresDays > 3650 {
			return errf(400, "a token can last at most 3650 days")
		}
		exp = now() + int64(in.ExpiresDays)*86400
	}
	ips, err := normalizeIPs(in.AllowedIPs)
	if err != nil {
		return err
	}
	tok := newToken("envxt")
	id := newID()
	if _, err := a.db.Exec(`INSERT INTO tokens(id,hash,kind,name,project_id,env_id,service_id,created_by,owner_id,created_at,expires_at,allowed_ips) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
		id, hashToken(tok), "service", in.Name, acc.Proj.ID, envID, svcID, p.User.Email, p.User.ID, now(), exp, strings.Join(ips, " ")); err != nil {
		return err
	}
	life := "never expires"
	if in.ExpiresDays > 0 {
		life = fmt.Sprintf("expires in %d days", in.ExpiresDays)
	}
	a.audit(p, acc.Org.ID, acc.Proj.ID, "token.create", in.Name, fmt.Sprintf("env=%s service=%s, %s, id=%s", orDefault(in.Env, "any"), orDefault(in.Service, "any"), life, id))
	writeJSON(w, 201, map[string]any{"id": id, "token": tok, "expires_at": exp})
	return nil
}

func (a *App) projectEnvs(projID string) ([]*Env, error) {
	rows, err := a.db.Query(`SELECT id,slug,name,read_role,write_role,position,approval FROM environments WHERE project_id=? AND deleted_at=0 ORDER BY position,slug`, projID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Env
	for rows.Next() {
		e := &Env{}
		if err := rows.Scan(&e.ID, &e.Slug, &e.Name, &e.ReadRole, &e.WriteRole, &e.Position, &e.Approval); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (a *App) revokeToken(p *Principal, orgID, projID, id string) error {
	var name, env string
	if a.db.QueryRow(`DELETE FROM tokens WHERE id=? AND project_id=? AND kind='service' RETURNING name,COALESCE((SELECT CASE WHEN deleted_at>0 THEN old_slug ELSE slug END FROM environments WHERE id=env_id),'')`, id, projID).Scan(&name, &env) != nil {
		return errNotFound
	}
	a.audit(p, orgID, projID, "token.revoke", name, "env="+orDefault(env, "any")+", id="+id)
	return nil
}

func (a *App) handleTokenDelete(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	if err := a.revokeToken(p, acc.Org.ID, acc.Proj.ID, r.PathValue("id")); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

func (a *App) handleOrgTokenDelete(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	var pid string
	if a.db.QueryRow(`SELECT t.project_id FROM tokens t JOIN projects p ON p.id=t.project_id WHERE t.id=? AND t.kind='service' AND p.org_id=?`, r.PathValue("id"), org.ID).Scan(&pid) != nil {
		return errNotFound
	}
	if err := a.revokeToken(p, org.ID, pid, r.PathValue("id")); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}
