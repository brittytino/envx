package server

import (
	"database/sql"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/brittytino/envx/internal/hosting"
)

type person struct {
	ID         string   `json:"id"`
	Email      string   `json:"email"`
	Name       string   `json:"name"`
	Role       string   `json:"role"`
	Joined     int64    `json:"joined_at"`
	LastActive int64    `json:"last_active"`
	TwoFactor  bool     `json:"two_factor"`
	SignIn     []string `json:"sign_in"` // password | github | sso
	Groups     []string `json:"groups"`
	Tokens     int      `json:"tokens"` // service tokens they answer for
	Disabled   bool     `json:"disabled"`
	InvitedBy  string   `json:"invited_by"`
}

// people lists everybody in an organization with what an admin needs to review them.
func (a *App) people(org *Org) ([]*person, error) {
	rows, err := a.db.Query(`SELECT u.id,u.email,u.name,m.role,m.created_at,m.last_active,u.totp_enabled,u.pw_hash<>'!',u.disabled,
	    COALESCE((SELECT GROUP_CONCAT(DISTINCT CASE WHEN i.provider='github' THEN 'github' ELSE 'sso' END) FROM identities i WHERE i.user_id=u.id),''),
	    COALESCE((SELECT email FROM users x WHERE x.id=m.invited_by),'')
	  FROM members m JOIN users u ON u.id=m.user_id WHERE m.org_id=? ORDER BY m.created_at,u.email`, org.ID)
	if err != nil {
		return nil, err
	}
	out, by := []*person{}, map[string]*person{}
	for rows.Next() {
		m := &person{SignIn: []string{}, Groups: []string{}}
		var pw bool
		var ext string
		if err := rows.Scan(&m.ID, &m.Email, &m.Name, &m.Role, &m.Joined, &m.LastActive, &m.TwoFactor, &pw, &m.Disabled, &ext, &m.InvitedBy); err != nil {
			rows.Close()
			return nil, err
		}
		if pw {
			m.SignIn = append(m.SignIn, "password")
		}
		if ext != "" {
			m.SignIn = append(m.SignIn, strings.Split(ext, ",")...)
		}
		out, by[m.ID] = append(out, m), m
	}
	rows.Close()
	if err := a.each(`SELECT gm.user_id,g.name FROM group_members gm JOIN groups g ON g.id=gm.group_id WHERE g.org_id=? ORDER BY g.name`, []any{org.ID}, func(uid, name string, _ int) {
		if m := by[uid]; m != nil {
			m.Groups = append(m.Groups, name)
		}
	}); err != nil {
		return nil, err
	}
	return out, a.each(`SELECT t.owner_id,'',COUNT(*) FROM tokens t JOIN projects p ON p.id=t.project_id WHERE t.kind='service' AND p.org_id=? AND `+live("t")+` GROUP BY 1`, []any{org.ID}, func(uid, _ string, n int) {
		if m := by[uid]; m != nil {
			m.Tokens = n
		}
	})
}

// each runs a query that returns two texts and, if it has a third column, a number.
func (a *App) each(q string, args []any, fn func(a, b string, n int)) error {
	rows, err := a.db.Query(q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	for rows.Next() {
		var x, y string
		var n int
		dst := []any{&x, &y}
		if len(cols) > 2 {
			dst = append(dst, &n)
		}
		if err := rows.Scan(dst...); err != nil {
			return err
		}
		fn(x, y, n)
	}
	return rows.Err()
}

// memberOf loads one member of an organization.
func (a *App) memberOf(orgID, uid string) (role string, u User, err error) {
	u.ID = uid
	if a.db.QueryRow(`SELECT m.role,u.email,u.name FROM members m JOIN users u ON u.id=m.user_id WHERE m.org_id=? AND m.user_id=?`, orgID, uid).Scan(&role, &u.Email, &u.Name) != nil {
		return "", u, errNotFound
	}
	return role, u, nil
}

func needOwner(tx *sql.Tx, orgID string) error {
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM members m JOIN users u ON u.id=m.user_id WHERE m.org_id=? AND m.role='owner' AND u.disabled=0`, orgID).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return errf(400, "an organization needs at least one owner who can sign in")
	}
	return nil
}

func (a *App) handleMemberUpdate(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, role, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	var in struct{ Role string }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	if !validRole(in.Role) {
		return errf(400, "invalid role")
	}
	cur, u, err := a.memberOf(org.ID, r.PathValue("uid"))
	if err != nil {
		return err
	}
	if (cur == "owner" || in.Role == "owner") && role != "owner" {
		return errForbidden
	}
	if org.Personal {
		return errf(400, "a personal workspace belongs to one person")
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE members SET role=? WHERE org_id=? AND user_id=?`, in.Role, org.ID, u.ID); err != nil {
		return err
	}
	if err := needOwner(tx, org.ID); err != nil { // checked after the change, inside the transaction, so two people can't step down at once
		return err
	}
	if rank[in.Role] < rank["admin"] {
		if _, err := tx.Exec(`DELETE FROM invites WHERE org_id=? AND invited_by=?`, org.ID, u.ID); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if cur != in.Role {
		a.audit(p, org.ID, "", "member.role", u.Email, cur+" → "+in.Role)
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

// exposure is one value a person has seen, or typed in, that is still in use.
type exposure struct {
	Project string `json:"project"`
	Env     string `json:"env"`
	Service string `json:"service"`
	Key     string `json:"key"`
	SeenAt  int64  `json:"seen_at"`
	Wrote   bool   `json:"wrote"`
	Flagged bool   `json:"flagged"`

	id string // secrets.id
}

// exposureOf lists the values in an organization that a person knows and that haven't changed since. Reading a
// service also shows the shared variables, so both count.
func (a *App) exposureOf(orgID string, u *User) ([]exposure, error) {
	rows, err := a.db.Query(`SELECT s.id,p.slug,e.slug,COALESCE(sv.name,'shared'),s.key,
	    MAX(COALESCE((SELECT MAX(r.last_at) FROM reads r WHERE r.env_id=s.env_id AND r.subject=? AND (r.service_id=s.service_id OR s.service_id='') AND r.last_at>=s.updated_at),0),
	        CASE WHEN s.updated_by=? THEN s.updated_at ELSE 0 END) AS seen,
	    s.updated_by=?, s.flagged<>''
	  FROM secrets s JOIN projects p ON p.id=s.project_id JOIN environments e ON e.id=s.env_id LEFT JOIN services sv ON sv.id=s.service_id
	  WHERE p.org_id=? AND p.deleted_at=0 AND e.deleted_at=0 AND COALESCE(sv.deleted_at,0)=0
	  GROUP BY s.id HAVING seen>0 ORDER BY p.slug,e.position,4,s.key`, u.ID, u.Email, u.Email, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []exposure{}
	for rows.Next() {
		var x exposure
		if err := rows.Scan(&x.id, &x.Project, &x.Env, &x.Service, &x.Key, &x.SeenAt, &x.Wrote, &x.Flagged); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// handleMemberGet is the page about one person: what they can reach, what they answer for, what they have seen.
func (a *App) handleMemberGet(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	people, err := a.people(org)
	if err != nil {
		return err
	}
	var who *person
	for _, m := range people {
		if m.ID == r.PathValue("uid") {
			who = m
		}
	}
	if who == nil {
		return errNotFound
	}
	om, err := a.loadOrgMap(org)
	if err != nil {
		return err
	}
	access := []map[string]any{}
	for _, pr := range om.projects {
		if ac := om.access(pr, who.ID, who.Role); ac != nil {
			access = append(access, map[string]any{"project": pr.Slug, "name": pr.Name, "role": ac.Role, "via": om.via(pr, who.ID, who.Role), "envs": om.levels(pr, ac)})
		}
	}
	toks, err := a.serviceTokens(org, `t.owner_id=?`, who.ID)
	if err != nil {
		return err
	}
	seen, err := a.exposureOf(org.ID, &User{ID: who.ID, Email: who.Email})
	if err != nil {
		return err
	}
	var sessions, terminals, pending int
	a.db.QueryRow(`SELECT COALESCE(SUM(kind='session'),0),COALESCE(SUM(kind='cli'),0) FROM tokens WHERE user_id=? AND expires_at>?`, who.ID, now()).Scan(&sessions, &terminals)
	a.db.QueryRow(`SELECT COUNT(*) FROM change_requests c JOIN projects p ON p.id=c.project_id WHERE p.org_id=? AND c.user_id=? AND c.status='pending' AND `+live("c"), org.ID, who.ID).Scan(&pending)
	conns := []string{}
	if err := a.each(`SELECT p.slug,'' FROM integrations i JOIN projects p ON p.id=i.project_id WHERE p.org_id=? AND p.deleted_at=0 AND i.created_by=? ORDER BY 1`, []any{org.ID, who.Email}, func(s, _ string, _ int) { conns = append(conns, s) }); err != nil {
		return err
	}
	hosts := []string{}
	if err := a.each(`SELECT p.slug,h.provider,0 FROM hosting h JOIN projects p ON p.id=h.project_id WHERE p.org_id=? AND p.deleted_at=0 AND h.created_by=? ORDER BY 1`, []any{org.ID, who.Email}, func(s, pv string, _ int) {
		if x := hosting.Find(pv); x != nil {
			hosts = append(hosts, s+" ("+x.Name+")")
		}
	}); err != nil {
		return err
	}
	apps, err := a.appRows(`g.user_id=?`, who.ID)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"hosting_connections": hosts, "apps": apps, "person": who, "access": access, "tokens": toks, "seen": seen, "browsers": sessions, "terminals": terminals,
		"pending_changes": pending, "github_connections": conns})
	return nil
}

// handleMemberDelete takes somebody out of the organization. Everything they could still use afterwards is dealt
// with in the same step: invites they sent, open requests, temporary access, and the service tokens they created.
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
	cur, u, err := a.memberOf(org.ID, uid)
	if err != nil {
		return err
	}
	if cur == "owner" && !self && role != "owner" {
		return errForbidden
	}
	if org.Personal {
		return errf(400, "you can't leave your personal workspace")
	}
	q := r.URL.Query()
	if q.Get("tokens") != "revoke" && q.Get("tokens") != "keep" && !self {
		toks, err := a.serviceTokens(org, `t.owner_id=?`, uid)
		if err != nil {
			return err
		}
		if len(toks) > 0 {
			return &apiErr{code: 409, why: "tokens", msg: fmt.Sprintf("%s created %d service token(s) and may still have copies. Choose tokens=revoke to stop them, or tokens=keep to take them over.", u.Email, len(toks))}
		}
	}
	flagged, err := a.removeMember(p, org, &u, q.Get("tokens") == "revoke", q.Get("flag") == "1")
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"ok": true, "flagged": flagged})
	return nil
}

// removeMember does the work. revoke stops the service tokens they created, otherwise p takes them over; mark flags
// every value they know for replacement. It returns how many values were flagged.
func (a *App) removeMember(p *Principal, org *Org, u *User, revoke, mark bool) (int, error) {
	uid, self := u.ID, u.ID == p.User.ID
	toks, err := a.serviceTokens(org, `t.owner_id=?`, uid)
	if err != nil {
		return 0, err
	}
	var flag []exposure
	if !self && mark {
		if flag, err = a.exposureOf(org.ID, u); err != nil {
			return 0, err
		}
	}
	tx, err := a.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	const inOrg = `(SELECT id FROM projects WHERE org_id=?)`
	steps := []struct {
		q    string
		args []any
	}{
		{`DELETE FROM members WHERE org_id=? AND user_id=?`, []any{org.ID, uid}},
		{`DELETE FROM invites WHERE org_id=? AND invited_by=?`, []any{org.ID, uid}},
		{`UPDATE change_requests SET status='rejected',reviewed_by=?,reviewed_at=?,review_note='The author left the organization' WHERE status='pending' AND user_id=? AND project_id IN ` + inOrg, []any{p.User.Email, now(), uid, org.ID}},
		{`DELETE FROM grants WHERE org_id=? AND user_id=?`, []any{org.ID, uid}},
		{`DELETE FROM project_access WHERE subject_kind='user' AND subject_id=? AND project_id IN ` + inOrg, []any{uid, org.ID}},
		{`DELETE FROM group_members WHERE user_id=? AND group_id IN (SELECT id FROM groups WHERE org_id=?)`, []any{uid, org.ID}},
		{`DELETE FROM personal_values WHERE user_id=? AND project_id IN ` + inOrg, []any{uid, org.ID}},
	}
	if !self { // tokens in the trash weren't part of the question above, and a restore would bring them back to life
		steps = append(steps, struct {
			q    string
			args []any
		}{`DELETE FROM tokens WHERE kind='service' AND owner_id=? AND project_id IN ` + inOrg + ` AND NOT ` + live("tokens"), []any{uid, org.ID}})
	}
	if revoke {
		steps = append(steps, struct {
			q    string
			args []any
		}{`DELETE FROM tokens WHERE kind='service' AND owner_id=? AND project_id IN ` + inOrg, []any{uid, org.ID}})
	} else if !self {
		steps = append(steps, struct {
			q    string
			args []any
		}{`UPDATE tokens SET owner_id=? WHERE kind='service' AND owner_id=? AND project_id IN ` + inOrg, []any{p.User.ID, uid, org.ID}})
	}
	for _, s := range steps {
		if _, err := tx.Exec(s.q, s.args...); err != nil {
			return 0, err
		}
	}
	if err := needOwner(tx, org.ID); err != nil {
		return 0, err
	}
	why := "known to " + u.Email + ", who left"
	for _, x := range flag {
		if _, err := tx.Exec(`UPDATE secrets SET flagged=? WHERE id=?`, why, x.id); err != nil {
			return 0, err
		}
	}
	if !self && mark { // the same for what is in the trash, so the mark is there after a restore
		if _, err := tx.Exec(`UPDATE secrets SET flagged=? WHERE project_id IN `+inOrg+` AND NOT `+live("secrets")+` AND (updated_by=? OR EXISTS(SELECT 1 FROM reads r
		  WHERE r.env_id=secrets.env_id AND r.subject=? AND (r.service_id=secrets.service_id OR secrets.service_id='') AND r.last_at>=secrets.updated_at))`, why, org.ID, u.Email, uid); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	detail := []string{}
	if self {
		detail = append(detail, "left")
	}
	if n := len(toks); n > 0 && !self {
		detail = append(detail, fmt.Sprintf("%d service token(s) %s", n, map[bool]string{true: "revoked", false: "taken over"}[revoke]))
	}
	if n := len(flag); n > 0 {
		detail = append(detail, fmt.Sprintf("%d value(s) marked for replacement", n))
	}
	a.audit(p, org.ID, "", "member.remove", u.Email, strings.Join(detail, ", "))
	return len(flag), nil
}

// POST /api/orgs/{org}/remind-2fa sends one friendly e-mail to everybody without two-factor, at most once a week.
func (a *App) handleRemind2FA(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	if !a.emailEnabled() {
		return errf(400, "this server can't send e-mail yet; the server administrator can set it up")
	}
	people, err := a.people(org)
	if err != nil {
		return err
	}
	var ids []string
	for _, m := range people {
		if !m.TwoFactor && !m.Disabled && !slices.Contains(m.SignIn, "sso") {
			ids = append(ids, m.ID)
		}
	}
	if len(ids) == 0 {
		return errf(400, "everybody has two-factor on already")
	}
	if !a.rl.allow("remind2fa:"+org.ID, 1, 7*24*time.Hour) {
		return errf(429, "a reminder went out in the last seven days. Give people a little time")
	}
	for l := range slices.Chunk(ids, 50) { // as many as mailUsers takes at once
		a.mailUsers(l, "Protect your account with a second step", p.User.Email+" asks everybody in "+org.Name+" to turn on two-factor.\n\nIt takes a minute: open envx, go to Your account, choose Two-factor and scan the code with an authenticator app on your phone. After that, a stolen password alone doesn't open your account.\n")
	}
	a.audit(p, org.ID, "", "member.remind", org.Slug, fmt.Sprintf("two-factor, %d people", len(ids)))
	writeJSON(w, 200, map[string]int{"sent": len(ids)})
	return nil
}
