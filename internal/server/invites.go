package server

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/mail"
	"strings"
	"time"
)

const inviteTTL = int64(7 * 24 * 3600)

// inviteExtra is what somebody gets on joining, besides their role in the organization.
type inviteExtra struct {
	Projects map[string]string `json:"projects,omitempty"` // project id -> role
	Groups   []string          `json:"groups,omitempty"`   // group ids
}

type invite struct {
	ID, OrgID, OrgName, OrgSlug, Email, Role, By string
	Emailed                                      bool
	Extra                                        inviteExtra
	policy                                       Policy
}

var errInvite = errf(400, "this invite is invalid or has expired")

// findInvite looks an invite up and checks that it may still be used: the person who sent it must still be
// allowed to hand out that role.
func (a *App) findInvite(token string) (*invite, error) {
	var i invite
	var exp int64
	var extra, pol, byRole string
	err := a.db.QueryRow(`SELECT i.id,i.org_id,o.name,o.slug,i.email,i.role,i.invited_by,i.emailed,i.extra,i.expires_at,o.policy,COALESCE(m.role,'')
	  FROM invites i JOIN orgs o ON o.id=i.org_id LEFT JOIN members m ON m.org_id=i.org_id AND m.user_id=i.invited_by WHERE i.token_hash=?`, hashToken(token)).
		Scan(&i.ID, &i.OrgID, &i.OrgName, &i.OrgSlug, &i.Email, &i.Role, &i.By, &i.Emailed, &extra, &exp, &pol, &byRole)
	if err != nil || exp < now() || rank[byRole] < rank["admin"] || (i.Role == "owner" && byRole != "owner") {
		return nil, errInvite
	}
	json.Unmarshal([]byte(extra), &i.Extra)
	i.policy = parsePolicy(pol)
	if !i.policy.emailAllowed(i.Email) {
		return nil, errInvite
	}
	return &i, nil
}

// join uses an invite inside tx. It reports whether the person is new to the organization.
func (i *invite) join(tx *sql.Tx, uid string) (bool, error) {
	res, err := tx.Exec(`DELETE FROM invites WHERE id=?`, i.ID)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, errInvite // used a moment ago
	}
	if i.Emailed { // nobody else has seen the link, so the address is really theirs
		if _, err := tx.Exec(`UPDATE users SET email_verified=1 WHERE id=? AND email=?`, uid, i.Email); err != nil {
			return false, err
		}
	}
	res, err = tx.Exec(`INSERT OR IGNORE INTO members(org_id,user_id,role,created_at,invited_by,last_active) VALUES(?,?,?,?,?,?)`, i.OrgID, uid, i.Role, now(), i.By, now())
	if err != nil {
		return false, err
	}
	for pid, role := range i.Extra.Projects {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO project_access(project_id,subject_kind,subject_id,role) SELECT id,'user',?,? FROM projects WHERE id=? AND org_id=?`, uid, role, pid, i.OrgID); err != nil {
			return false, err
		}
	}
	for _, g := range i.Extra.Groups {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO group_members(group_id,user_id) SELECT id,? FROM groups WHERE id=? AND org_id=?`, uid, g, i.OrgID); err != nil {
			return false, err
		}
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func (a *App) auditJoin(p *Principal, i *invite, u *User) {
	a.audit(&Principal{User: u, IP: p.IP}, i.OrgID, "", "member.join", u.Email, i.Role)
}

func (a *App) handleInviteCreate(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, role, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	if org.Personal {
		return errf(400, "personal workspaces can't have members; create an organization first")
	}
	var in struct {
		Email, Role string
		Emails      []string
		Projects    map[string]string // project slug -> role
		Groups      []string          // group ids
		Link        bool              // give me the link instead of e-mailing it
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	if in.Email != "" {
		in.Emails = append(in.Emails, in.Email)
	}
	if in.Role == "" {
		in.Role = "member"
	}
	if !validRole(in.Role) {
		return errf(400, "valid email and role required")
	}
	if in.Role == "owner" && role != "owner" {
		return errForbidden
	}
	if len(in.Emails) == 0 || len(in.Emails) > 100 {
		return errf(400, "enter between 1 and 100 email addresses")
	}
	extra := inviteExtra{Projects: map[string]string{}}
	for slug, rl := range in.Projects {
		var pid string
		if a.db.QueryRow(`SELECT id FROM projects WHERE org_id=? AND slug=? AND deleted_at=0`, org.ID, slug).Scan(&pid) != nil {
			return errf(404, "project %q not found", slug)
		}
		if !validProjectRole(rl) {
			return errf(400, "a project role is viewer, member or admin")
		}
		extra.Projects[pid] = rl
	}
	for _, g := range in.Groups {
		var n int
		if a.db.QueryRow(`SELECT COUNT(*) FROM groups WHERE id=? AND org_id=?`, g, org.ID).Scan(&n); n == 0 {
			return errf(404, "group not found")
		}
		extra.Groups = append(extra.Groups, g)
	}
	xb, _ := json.Marshal(extra)

	seen := map[string]bool{}
	var list []string
	for _, e := range in.Emails {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" || seen[e] {
			continue
		}
		seen[e] = true
		if _, err := mail.ParseAddress(e); err != nil || strings.ContainsAny(e, "<>\r\n ") || len(e) > 254 {
			return errf(400, "%q is not a valid email address", clip(e, 80))
		}
		if !org.Policy.emailAllowed(e) {
			return errf(400, "%s only invites people with an address at %s", org.Name, strings.Join(org.Policy.EmailDomains, ", "))
		}
		var n int
		if a.db.QueryRow(`SELECT COUNT(*) FROM members m JOIN users u ON u.id=m.user_id WHERE m.org_id=? AND u.email=?`, org.ID, e).Scan(&n); n > 0 {
			return errf(409, "%s is already in %s; change their role in the list instead", e, org.Name)
		}
		list = append(list, e)
	}
	if len(list) == 0 {
		return errf(400, "enter an email address")
	}
	out := []map[string]any{}
	for _, e := range list {
		if !a.rl.allow("invite:"+p.User.ID, 200, time.Hour) {
			return errf(429, "that's a lot of invites; try again in an hour")
		}
		tok := newToken("envxi")
		byMail := a.emailEnabled() && !in.Link
		tx, err := a.db.Begin()
		if err != nil {
			return err
		}
		tx.Exec(`DELETE FROM invites WHERE org_id=? AND email=?`, org.ID, e)
		_, err = tx.Exec(`INSERT INTO invites(id,org_id,email,role,token_hash,invited_by,expires_at,created_at,emailed,extra) VALUES(?,?,?,?,?,?,?,?,?,?)`,
			newID(), org.ID, e, in.Role, hashToken(tok), p.User.ID, now()+inviteTTL, now(), byMail, string(xb))
		if err == nil {
			err = tx.Commit()
		}
		tx.Rollback()
		if err != nil {
			return err
		}
		a.audit(p, org.ID, "", "member.invite", e, in.Role)
		row := map[string]any{"email": e, "role": in.Role, "emailed": byMail}
		if byMail {
			a.mailInvite(e, org.Name, orDefault(p.User.Name, p.User.Email), in.Role, tok)
		} else {
			row["link"] = a.baseURL(r) + "/#/join/" + tok
		}
		out = append(out, row)
	}
	res := map[string]any{"invites": out}
	if len(out) == 1 { // the shape older clients know
		for k, v := range out[0] {
			res[k] = v
		}
	}
	writeJSON(w, 201, res)
	return nil
}

func (a *App) handleInviteDelete(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	var email string
	if a.db.QueryRow(`DELETE FROM invites WHERE id=? AND org_id=? RETURNING email`, r.PathValue("id"), org.ID).Scan(&email) != nil {
		return errNotFound
	}
	a.audit(p, org.ID, "", "member.invite.cancel", email, "")
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

func (a *App) handleInviteInfo(w http.ResponseWriter, r *http.Request, p *Principal) error {
	i, err := a.findInvite(r.PathValue("token"))
	if err != nil {
		return errf(404, "this invite is invalid or has expired")
	}
	var exists int
	a.db.QueryRow(`SELECT COUNT(*) FROM users WHERE email=?`, i.Email).Scan(&exists)
	writeJSON(w, 200, map[string]any{"org": i.OrgName, "email": i.Email, "role": i.Role, "has_account": exists > 0})
	return nil
}

func (a *App) handleInviteAccept(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if p.User == nil {
		return errForbidden
	}
	i, err := a.findInvite(r.PathValue("token"))
	if err != nil {
		return errf(404, "this invite is invalid or has expired")
	}
	if !strings.EqualFold(i.Email, p.User.Email) {
		return errf(403, "this invite was issued for %s", i.Email)
	}
	if err := a.accept(p, i, p.User); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]string{"org": i.OrgSlug})
	return nil
}

// accept lets an existing account use an invite.
func (a *App) accept(p *Principal, i *invite, u *User) error {
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	joined, err := i.join(tx, u.ID)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if joined {
		a.auditJoin(p, i, u)
	}
	return nil
}
