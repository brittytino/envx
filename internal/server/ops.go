package server

import (
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/brittytino/envx/internal/brand"
	"github.com/brittytino/envx/internal/db"
	"github.com/brittytino/envx/internal/vault"
)

// Running the server: status, people, settings, backups, metrics. Whoever does this looks after accounts and the
// machine. Nothing here shows a variable or gives access to an organization.
func (a *App) routesOps(mux *http.ServeMux) {
	mux.HandleFunc("GET /readyz", a.handleReady)
	mux.HandleFunc("GET /metrics", a.handleMetrics)

	admin := func(fn hfn) http.HandlerFunc {
		return a.api(true, func(w http.ResponseWriter, r *http.Request, p *Principal) error {
			if err := a.serverAdmin(p); err != nil {
				return err
			}
			return fn(w, r, p)
		})
	}
	mux.HandleFunc("GET /api/admin/status", admin(a.handleServerStatus))
	mux.HandleFunc("PUT /api/admin/settings", admin(a.handleServerSettings))
	mux.HandleFunc("GET /api/admin/users", admin(a.handleServerUsers))
	mux.HandleFunc("PATCH /api/admin/users/{id}", admin(a.handleServerUserUpdate))
	mux.HandleFunc("DELETE /api/admin/users/{id}", admin(a.handleServerUserDelete))
	mux.HandleFunc("POST /api/admin/users/{id}/reset-2fa", admin(a.handleServerReset2FA))
	mux.HandleFunc("POST /api/admin/users/{id}/reset-password", admin(a.handleServerResetPassword))
	mux.HandleFunc("GET /api/admin/orgs", admin(a.handleServerOrgs))
	mux.HandleFunc("GET /api/admin/audit", admin(func(w http.ResponseWriter, r *http.Request, p *Principal) error {
		return a.listAudit(w, r, p, &Org{Slug: "server"}) // events without an organization
	}))
	mux.HandleFunc("POST /api/admin/backup", admin(a.handleServerBackup))
	mux.HandleFunc("POST /api/orgs/{org}/projects/{proj}/rotate-key", a.api(true, a.handleProjectRotateKey))
}

// ---------- status ----------

type warning struct {
	Level string `json:"level"` // warn | bad
	Text  string `json:"text"`
}

type serverStatus struct {
	Version   string          `json:"version"`
	Schema    int             `json:"schema"`
	Uptime    int64           `json:"uptime"`
	DBBytes   int64           `json:"db_bytes"`
	DiskFree  int64           `json:"disk_free"`
	Users     int             `json:"users"`
	Orgs      int             `json:"orgs"`
	Projects  int             `json:"projects"`
	Variables int             `json:"variables"`
	PublicURL string          `json:"public_url"`
	Signup    string          `json:"signup"`
	OrgCreate string          `json:"org_create"`
	Email     bool            `json:"email"`
	GitHub    bool            `json:"github"`
	SSO       bool            `json:"sso"`
	Backup    backupReport    `json:"backup"`
	Key       masterKeyReport `json:"key"`
	Warnings  []warning       `json:"warnings"`
}

type backupReport struct {
	Dir        string `json:"dir"`
	Hours      int    `json:"hours"`
	Keep       int    `json:"keep"`
	LastAt     int64  `json:"last_at"`
	LastOK     bool   `json:"last_ok"`
	LastError  string `json:"last_error"`
	LastGoodAt int64  `json:"last_good_at"`
	Files      int    `json:"files"`
}

type masterKeyReport struct {
	Source    string `json:"source"`
	ID        string `json:"id"`
	RotatedAt int64  `json:"rotated_at"`
}

func (a *App) orgCreateMode() string {
	if b, ok, err := a.setting("org_create"); ok && err == nil && string(b) == "admin" {
		return "admin"
	}
	return "anyone"
}

func (a *App) status() (*serverStatus, error) {
	s := &serverStatus{Version: brand.Version, Schema: db.Latest(), PublicURL: a.cfg.PublicURL, Signup: a.signupMode(), OrgCreate: a.orgCreateMode(),
		Email: a.emailEnabled(), GitHub: a.githubEnabled(), SSO: a.ssoPublic() != nil, Warnings: []warning{}}
	if !a.ops.started.IsZero() {
		s.Uptime = int64(time.Since(a.ops.started).Seconds())
	}
	if err := a.db.QueryRow(`SELECT (SELECT COUNT(*) FROM users),(SELECT COUNT(*) FROM orgs WHERE personal=0),(SELECT COUNT(*) FROM projects WHERE deleted_at=0),
	  (SELECT COUNT(*) FROM secrets s JOIN projects p ON p.id=s.project_id WHERE p.deleted_at=0)`).Scan(&s.Users, &s.Orgs, &s.Projects, &s.Variables); err != nil {
		return nil, err
	}
	s.DBBytes, _ = a.dbBytes()
	s.DiskFree, _, _ = a.dataSpace()
	c, err := readKeyCheck(a.db)
	if err != nil {
		return nil, err
	}
	s.Key = masterKeyReport{Source: a.v.Origin.Source(), ID: a.v.ID()}
	if c != nil {
		s.Key.RotatedAt = c.RotatedAt
	}
	if s.Backup = (backupReport{Dir: a.cfg.BackupDir}); a.cfg.BackupDir != "" {
		b := a.backupStatus()
		own, _ := a.ownBackups()
		s.Backup = backupReport{Dir: a.cfg.BackupDir, Hours: a.cfg.BackupHours, Keep: a.cfg.BackupKeep, LastAt: b.LastAt, LastOK: b.OK, LastError: b.Error, LastGoodAt: b.GoodAt, Files: len(own)}
	}
	return s, a.addWarnings(s)
}

// addWarnings lists what whoever runs the server should do something about, worst first.
func (a *App) addWarnings(s *serverStatus) error {
	bad := func(f string, v ...any) { s.Warnings = append(s.Warnings, warning{"bad", fmt.Sprintf(f, v...)}) }
	warn := func(f string, v ...any) { s.Warnings = append(s.Warnings, warning{"warn", fmt.Sprintf(f, v...)}) }
	if free, total, err := a.dataSpace(); err == nil && !roomy(free, total) {
		bad("The disk is almost full: %s left. envx stops working when it can't write.", humanBytes(free))
	}
	if n := a.ops.metrics.auditErrors.Load(); n > 0 {
		bad("%d event(s) could not be written to the audit log since the server started. Check the disk and the server's log.", n)
	}
	var lost []string // projects made while an earlier version ran with a different key
	rows, err := a.db.Query(`SELECT o.slug||'/'||p.slug,p.wrapped_dek FROM projects p JOIN orgs o ON o.id=p.org_id`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var name string
		var w []byte
		if err := rows.Scan(&name, &w); err != nil {
			rows.Close()
			return err
		}
		if _, err := a.v.UnwrapDEK(w); err != nil {
			lost = append(lost, name)
		}
	}
	rows.Close()
	if len(lost) > 0 {
		bad("The master key doesn't open %s. It was probably created while the server ran with another key.", strings.Join(lost, ", "))
	}
	switch b := s.Backup; {
	case b.Dir == "":
		warn("Backups are off. Set ENVX_BACKUP_DIR to turn them on.")
	case b.LastError != "":
		bad("The last backup failed: %s", b.LastError)
	case b.LastGoodAt > 0 && now()-b.LastGoodAt > int64(b.Hours)*3600*2+3600:
		bad("The last good backup is from %s.", when(b.LastGoodAt))
	}
	switch {
	case a.cfg.PublicURL == "":
		warn("ENVX_PUBLIC_URL is not set. Links in invitations may point to the wrong address.")
	case strings.HasPrefix(a.cfg.PublicURL, "http://") && !strings.HasPrefix(a.cfg.PublicURL, "http://localhost"):
		bad("envx is reached without HTTPS, so passwords and variables travel unencrypted.")
	}
	if s.Signup == "open" {
		warn("Anybody who can reach this server can create an account.")
	}
	var without int
	if err := a.db.QueryRow(`SELECT COUNT(*) FROM users u WHERE server_admin=1 AND disabled=0 AND totp_enabled=0 AND NOT EXISTS(SELECT 1 FROM identities i WHERE i.user_id=u.id AND i.provider<>'github')`).Scan(&without); err != nil {
		return err
	}
	if without > 0 {
		if without == 1 {
			warn("A server administrator signs in without two-factor.")
		} else {
			warn("%d server administrators sign in without two-factor.", without)
		}
	}
	if st, err := os.Stat(vault.File(a.cfg.DataDir)); err == nil && s.Key.Source == "file" && os.PathSeparator == '/' && st.Mode().Perm()&0o077 != 0 {
		warn("Other users of this machine can read the master key. Run: chmod 600 %s", vault.File(absDir(a.cfg.DataDir)))
	}
	return nil
}

func (a *App) handleServerStatus(w http.ResponseWriter, r *http.Request, p *Principal) error {
	s, err := a.status()
	if err != nil {
		return err
	}
	writeJSON(w, 200, s)
	return nil
}

func (a *App) handleServerSettings(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Signup    *string `json:"signup"`
		OrgCreate *string `json:"org_create"`
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	if in.Signup != nil && *in.Signup != "invite" && *in.Signup != "open" {
		return errf(400, "signup must be invite or open")
	}
	if in.OrgCreate != nil && *in.OrgCreate != "anyone" && *in.OrgCreate != "admin" {
		return errf(400, "org_create must be anyone or admin")
	}
	for _, s := range []struct {
		key, was string
		to       *string
	}{{"signup", a.signupMode(), in.Signup}, {"org_create", a.orgCreateMode(), in.OrgCreate}} {
		if s.to == nil || *s.to == s.was {
			continue
		}
		if err := a.setSetting(s.key, []byte(*s.to)); err != nil {
			return err
		}
		a.audit(p, "", "", "server.settings", s.key, s.was+" → "+*s.to)
	}
	writeJSON(w, 200, map[string]string{"signup": a.signupMode(), "org_create": a.orgCreateMode()})
	return nil
}

// POST /api/admin/backup makes a backup now, in the configured folder.
func (a *App) handleServerBackup(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if a.cfg.BackupDir == "" {
		return errf(400, "choose where backups go first: set ENVX_BACKUP_DIR and restart the server")
	}
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(10 * time.Minute))
	s, err := a.runBackup()
	if err == errBackupRunning {
		return err
	}
	out := map[string]any{"file": s.File, "bytes": s.Bytes, "ok": err == nil}
	detail := fmt.Sprintf("%d bytes", s.Bytes)
	if err != nil {
		out["error"], detail = err.Error(), "failed: "+err.Error()
	}
	a.audit(p, "", "", "server.backup", s.File, detail)
	writeJSON(w, 200, out)
	return nil
}

func (a *App) handleServerOrgs(w http.ResponseWriter, r *http.Request, p *Principal) error {
	rows, err := a.db.Query(`SELECT o.slug,o.name,o.personal,o.created_at,
	    COALESCE((SELECT GROUP_CONCAT(u.email,' ') FROM members m JOIN users u ON u.id=m.user_id WHERE m.org_id=o.id AND m.role='owner'),''),
	    (SELECT COUNT(*) FROM members m WHERE m.org_id=o.id),
	    (SELECT COUNT(*) FROM projects p WHERE p.org_id=o.id AND p.deleted_at=0),
	    (SELECT COUNT(*) FROM secrets s JOIN projects p ON p.id=s.project_id WHERE p.org_id=o.id AND p.deleted_at=0),
	    COALESCE((SELECT MAX(m.last_active) FROM members m WHERE m.org_id=o.id),0)
	  FROM orgs o ORDER BY o.personal,o.name COLLATE NOCASE,o.slug`)
	if err != nil {
		return err
	}
	defer rows.Close()
	type row struct {
		Slug       string   `json:"slug"`
		Name       string   `json:"name"`
		Personal   bool     `json:"personal"`
		Owners     []string `json:"owners"`
		Members    int      `json:"members"`
		Projects   int      `json:"projects"`
		Variables  int      `json:"variables"`
		CreatedAt  int64    `json:"created_at"`
		LastActive int64    `json:"last_active"`
	}
	out := []row{}
	for rows.Next() {
		var o row
		var owners string
		if err := rows.Scan(&o.Slug, &o.Name, &o.Personal, &o.CreatedAt, &owners, &o.Members, &o.Projects, &o.Variables, &o.LastActive); err != nil {
			return err
		}
		o.Owners = append([]string{}, strings.Fields(owners)...)
		out = append(out, o)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"orgs": out})
	return nil
}

// ---------- accounts ----------

type account struct {
	User
	Disabled, TwoFactor bool
	Password            string
}

func (a *App) accountBy(col, v string) (*account, error) {
	u := &account{}
	err := a.db.QueryRow(`SELECT id,email,name,server_admin,disabled,totp_enabled,pw_hash FROM users WHERE `+col+`=?`, v).
		Scan(&u.ID, &u.Email, &u.Name, &u.ServerAdmin, &u.Disabled, &u.TwoFactor, &u.Password)
	if err == sql.ErrNoRows {
		return nil, errNotFound
	} else if err != nil {
		return nil, unavailable(err)
	}
	return u, nil
}

type userOrg struct {
	Slug     string `json:"slug"`
	Name     string `json:"name"`
	Role     string `json:"role"`
	Personal bool   `json:"personal"`
}

type userRow struct {
	ID          string    `json:"id"`
	Email       string    `json:"email"`
	Name        string    `json:"name"`
	ServerAdmin bool      `json:"server_admin"`
	Disabled    bool      `json:"disabled"`
	TwoFactor   bool      `json:"two_factor"`
	Password    bool      `json:"password"`   // has one
	Identities  []string  `json:"identities"` // github, sso
	Orgs        []userOrg `json:"orgs"`
	CreatedAt   int64     `json:"created_at"`
	LastActive  int64     `json:"last_active"`
}

const maxUserRows = 1000

func (a *App) userRows(search string) ([]*userRow, error) {
	like := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(strings.TrimSpace(search)) + "%"
	const pick = `(SELECT id FROM users WHERE email LIKE ?1 ESCAPE '\' OR name LIKE ?1 ESCAPE '\' ORDER BY email LIMIT 1000)`
	rows, err := a.db.Query(`SELECT u.id,u.email,u.name,u.server_admin,u.disabled,u.totp_enabled,u.pw_hash<>'!',u.created_at,
	    MAX(COALESCE((SELECT MAX(t.last_used) FROM tokens t WHERE t.user_id=u.id),0),COALESCE((SELECT MAX(m.last_active) FROM members m WHERE m.user_id=u.id),0)),
	    COALESCE((SELECT GROUP_CONCAT(DISTINCT CASE WHEN i.provider='github' THEN 'github' ELSE 'sso' END) FROM identities i WHERE i.user_id=u.id),'')
	  FROM users u WHERE u.id IN `+pick+` ORDER BY u.email`, like)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out, by := []*userRow{}, map[string]*userRow{}
	for rows.Next() {
		u := &userRow{Identities: []string{}, Orgs: []userOrg{}}
		var ids string
		if err := rows.Scan(&u.ID, &u.Email, &u.Name, &u.ServerAdmin, &u.Disabled, &u.TwoFactor, &u.Password, &u.CreatedAt, &u.LastActive, &ids); err != nil {
			return nil, err
		}
		if ids != "" {
			u.Identities = strings.Split(ids, ",")
		}
		out, by[u.ID] = append(out, u), u
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	rows, err = a.db.Query(`SELECT m.user_id,o.slug,o.name,m.role,o.personal FROM members m JOIN orgs o ON o.id=m.org_id WHERE m.user_id IN `+pick+` ORDER BY o.personal,o.name`, like)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var uid string
		var o userOrg
		if err := rows.Scan(&uid, &o.Slug, &o.Name, &o.Role, &o.Personal); err != nil {
			return nil, err
		}
		if u := by[uid]; u != nil {
			u.Orgs = append(u.Orgs, o)
		}
	}
	return out, rows.Err()
}

func (a *App) handleServerUsers(w http.ResponseWriter, r *http.Request, p *Principal) error {
	us, err := a.userRows(r.URL.Query().Get("q"))
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"users": us, "more": len(us) == maxUserRows})
	return nil
}

// auditAccount records what was done to somebody's account: for the server, and in every organization the person
// belongs to. Its admins should see it when somebody else opens or closes the door for one of their people.
func (a *App) auditAccount(p *Principal, orgs []string, action, target, detail string) error {
	err := a.audit(p, "", "", action, target, detail)
	for _, id := range orgs {
		a.audit(p, id, "", action, target, detail)
	}
	return err
}

// teamsOf returns the ids of the organizations a person belongs to, without their own workspace.
func (a *App) teamsOf(uid string) ([]string, error) {
	var ids []string
	err := a.each(`SELECT o.id,'' FROM members m JOIN orgs o ON o.id=m.org_id WHERE m.user_id=? AND o.personal=0`, []any{uid}, func(id, _ string, _ int) { ids = append(ids, id) })
	return ids, err
}

// needServerAdmin runs inside the transaction after a change, so that two people can't take each other out at once.
func needServerAdmin(tx *sql.Tx) error {
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM users WHERE server_admin=1 AND disabled=0`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return errf(400, "this server needs at least one administrator who can sign in. Make somebody else an administrator first")
	}
	return nil
}

// keptTokens counts the service tokens somebody answers for. They belong to the organization and keep working.
func keptTokens(tx *sql.Tx, uid string) (n int, err error) {
	return n, tx.QueryRow(`SELECT COUNT(*) FROM tokens t JOIN projects p ON p.id=t.project_id WHERE t.kind='service' AND t.owner_id=? AND p.deleted_at=0`, uid).Scan(&n)
}

// onlyOwnerOf lists the organizations that nobody else owns.
func onlyOwnerOf(tx *sql.Tx, uid string) ([]string, error) {
	rows, err := tx.Query(`SELECT o.slug FROM members m JOIN orgs o ON o.id=m.org_id WHERE m.user_id=? AND m.role='owner' AND o.personal=0
	  AND NOT EXISTS(SELECT 1 FROM members x JOIN users y ON y.id=x.user_id WHERE x.org_id=o.id AND x.role='owner' AND x.user_id<>m.user_id AND y.disabled=0) ORDER BY o.slug`, uid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// PATCH /api/admin/users/{id} {disabled?, server_admin?}
func (a *App) handleServerUserUpdate(w http.ResponseWriter, r *http.Request, p *Principal) error {
	u, err := a.accountBy("id", r.PathValue("id"))
	if err != nil {
		return err
	}
	var in struct {
		Disabled    *bool `json:"disabled"`
		ServerAdmin *bool `json:"server_admin"`
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	off := in.Disabled != nil && *in.Disabled && !u.Disabled
	if off && u.ID == p.User.ID {
		return errf(400, "you can't turn off your own account")
	}
	teams, err := a.teamsOf(u.ID)
	if err != nil {
		return err
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var acts []string
	if in.ServerAdmin != nil && *in.ServerAdmin != u.ServerAdmin {
		if _, err := tx.Exec(`UPDATE users SET server_admin=? WHERE id=?`, *in.ServerAdmin, u.ID); err != nil {
			return err
		}
		acts = append(acts, map[bool]string{true: "user.admin.add", false: "user.admin.remove"}[*in.ServerAdmin])
	}
	if in.Disabled != nil && *in.Disabled != u.Disabled {
		if _, err := tx.Exec(`UPDATE users SET disabled=? WHERE id=?`, *in.Disabled, u.ID); err != nil {
			return err
		}
		acts = append(acts, map[bool]string{true: "user.disable", false: "user.enable"}[*in.Disabled])
	}
	if off { // for good: turning the account on again must not bring an old session back
		if err := endSessions(tx, u.ID); err != nil {
			return err
		}
		// an invitation to a second address would be a way back in
		if _, err := tx.Exec(`DELETE FROM invites WHERE invited_by=?`, u.ID); err != nil {
			return err
		}
	}
	if err := needServerAdmin(tx); err != nil {
		return err
	}
	kept, err := keptTokens(tx, u.ID)
	if err != nil {
		return err
	}
	alone, err := onlyOwnerOf(tx, u.ID)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for _, act := range acts {
		if strings.HasPrefix(act, "user.admin") {
			a.audit(p, "", "", act, u.Email, "")
			continue
		}
		detail := ""
		if act == "user.disable" && kept > 0 {
			detail = fmt.Sprintf("%d service token(s) keep working", kept)
		}
		a.auditAccount(p, teams, act, u.Email, detail)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "kept_tokens": kept, "only_owner_of": alone})
	return nil
}

// endSessions signs somebody out everywhere and voids password links that are still on their way.
func endSessions(tx querier, uid string) error {
	if _, err := tx.Exec(`DELETE FROM tokens WHERE user_id=? AND kind<>'service'`, uid); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM app_grants WHERE user_id=?`, uid); err != nil {
		return err
	}
	_, err := tx.Exec(`DELETE FROM resets WHERE user_id=?`, uid)
	return err
}

func (a *App) handleServerReset2FA(w http.ResponseWriter, r *http.Request, p *Principal) error {
	u, err := a.accountBy("id", r.PathValue("id"))
	if err != nil {
		return err
	}
	if u.ID == p.User.ID { // it would skip the code that turning it off normally takes
		return errf(400, "turn off your own two-factor under Account")
	}
	if !u.TwoFactor {
		return errf(400, "%s doesn't use two-factor", u.Email)
	}
	if err := a.reset2FA(u.ID); err != nil {
		return err
	}
	teams, err := a.teamsOf(u.ID)
	if err != nil {
		return err
	}
	a.auditAccount(p, teams, "user.2fa.reset", u.Email, "by a server administrator, signed out everywhere")
	a.mailUsers([]string{u.ID}, "Two-factor was turned off for your account", p.User.Email+" turned off two-factor for your account and signed you out everywhere. Sign in and set it up again under Account.\n\nIf you didn't ask for this, tell the admins of your organization.\n")
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

func (a *App) reset2FA(uid string) error {
	if err := a.clear2FA(uid); err != nil {
		return err
	}
	return endSessions(a.db, uid)
}

const adminResetTTL = 24 * 3600

// POST /api/admin/users/{id}/reset-password. With e-mail only the person sees the link. Without it the
// administrator has to pass it on, so this must not go unnoticed: the person is signed out everywhere, their
// two-factor stays on, and it is in the audit log of every organization they belong to.
func (a *App) handleServerResetPassword(w http.ResponseWriter, r *http.Request, p *Principal) error {
	u, err := a.accountBy("id", r.PathValue("id"))
	if err != nil {
		return err
	}
	if u.ID == p.User.ID {
		return errf(400, "change your own password under Account")
	}
	if u.Disabled {
		return errf(400, "this account is turned off; turn it on first")
	}
	if !a.rl.allow("admin-reset:"+u.ID, 5, time.Hour) {
		return errf(429, "too many links for this person, try again later")
	}
	teams, err := a.teamsOf(u.ID)
	if err != nil {
		return err
	}
	if a.emailEnabled() {
		tok := newToken("envxr")
		if err := a.addReset(u.ID, tok); err != nil {
			return err
		}
		if err := a.sendMail(u.Email, "Choose a new envx password", p.User.Email+" sent you this link so that you can choose a new password for envx.\n\nIt works once, within 24 hours:\n"+
			a.cfg.PublicURL+"/#/reset/"+tok+"\n\nYour current password works until then. If you don't need a new one, ignore this message.\n"); err != nil {
			a.mailFailed(err)
			a.db.Exec(`DELETE FROM resets WHERE token_hash=?`, hashToken(tok))
			return errf(502, "the e-mail could not be sent, so nothing was changed. Check the SMTP settings with: envx admin test-email <address>")
		}
		a.auditAccount(p, teams, "user.password.link", u.Email, "sent to them by e-mail")
		writeJSON(w, 200, map[string]any{"emailed": true})
		return nil
	}
	tok := newToken(shownReset)
	if err := endSessions(a.db, u.ID); err != nil {
		return err
	}
	// first the log, then the link
	if err := a.auditAccount(p, teams, "user.password.link", u.Email, "shown to the administrator, signed out everywhere"); err != nil {
		return err
	}
	if err := a.addReset(u.ID, tok); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"emailed": false, "link": a.baseURL(r) + "/#/reset/" + tok})
	return nil
}

func (a *App) addReset(uid, tok string) error {
	_, err := a.db.Exec(`INSERT INTO resets(token_hash,user_id,expires_at) VALUES(?,?,?)`, hashToken(tok), uid, now()+adminResetTTL)
	return err
}

// DELETE /api/admin/users/{id}[?force=1]
func (a *App) handleServerUserDelete(w http.ResponseWriter, r *http.Request, p *Principal) error {
	u, err := a.accountBy("id", r.PathValue("id"))
	if err != nil {
		return err
	}
	if u.ID == p.User.ID {
		return errf(400, "you can't delete your own account")
	}
	teams, err := a.teamsOf(u.ID)
	if err != nil {
		return err
	}
	kept, projects, err := a.deleteUser(p, u, r.URL.Query().Get("force") == "1")
	if err != nil {
		return err
	}
	detail := []string{}
	if projects > 0 {
		detail = append(detail, fmt.Sprintf("with %d project(s) of their own", projects))
	}
	if kept > 0 {
		detail = append(detail, fmt.Sprintf("%d service token(s) keep working", kept))
	}
	a.auditAccount(p, teams, "user.delete", u.Email, strings.Join(detail, ", "))
	writeJSON(w, 200, map[string]any{"ok": true, "kept_tokens": kept})
	return nil
}

func (a *App) deleteUser(p *Principal, u *account, force bool) (kept, projects int, err error) {
	tx, err := a.db.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()
	alone, err := onlyOwnerOf(tx, u.ID)
	if err != nil {
		return 0, 0, err
	}
	if len(alone) > 0 {
		return 0, 0, &apiErr{code: 409, why: "only_owner", msg: fmt.Sprintf("%s is the only owner of %s. Somebody there has to become an owner first", u.Email, strings.Join(alone, ", "))}
	}
	const own = `(SELECT o.id FROM orgs o JOIN members m ON m.org_id=o.id WHERE o.personal=1 AND m.role='owner' AND m.user_id=?)`
	if err := tx.QueryRow(`SELECT COUNT(*) FROM projects WHERE org_id IN `+own, u.ID).Scan(&projects); err != nil {
		return 0, 0, err
	}
	if projects > 0 && !force {
		return 0, 0, &apiErr{code: 409, why: "projects", msg: fmt.Sprintf("%s has %d project(s) in their own workspace, counting the trash. They would be gone for good, with all variables. To delete them too, use force=1", u.Email, projects)}
	}
	const inOwn = `(SELECT id FROM projects WHERE org_id IN ` + own + `)`
	for _, q := range []string{ // their own workspace; what isn't linked by a foreign key first
		`DELETE FROM secret_versions WHERE project_id IN ` + inOwn,
		`DELETE FROM tokens WHERE project_id IN ` + inOwn,
		`DELETE FROM reads WHERE env_id IN (SELECT id FROM environments WHERE project_id IN ` + inOwn + `)`,
		`DELETE FROM usage_daily WHERE org_id IN ` + own,
		`DELETE FROM orgs WHERE id IN ` + own,
	} {
		if _, err := tx.Exec(q, u.ID); err != nil {
			return 0, 0, err
		}
	}
	if kept, err = keptTokens(tx, u.ID); err != nil {
		return 0, 0, err
	}
	if _, err := tx.Exec(`UPDATE change_requests SET status='rejected',reviewed_by=?,reviewed_at=?,review_note='The author''s account was deleted' WHERE status='pending' AND user_id=?`, p.Actor(), now(), u.ID); err != nil {
		return 0, 0, err
	}
	for _, q := range []string{ // what they could still use, or somebody could still use in their name
		`DELETE FROM tokens WHERE user_id=? AND kind<>'service'`,
		`DELETE FROM app_grants WHERE user_id=?`,
		`DELETE FROM invites WHERE invited_by=?`,
		`DELETE FROM project_access WHERE subject_kind='user' AND subject_id=?`,
		`UPDATE tokens SET owner_id='' WHERE owner_id=?`,
		`DELETE FROM users WHERE id=?`,
	} {
		if _, err := tx.Exec(q, u.ID); err != nil {
			return 0, 0, err
		}
	}
	if err := needServerAdmin(tx); err != nil {
		return 0, 0, err
	}
	return kept, projects, tx.Commit()
}

// mailServerAdmins tells whoever runs the server about trouble.
func (a *App) mailServerAdmins(subject, body string) {
	var ids []string
	if err := a.each(`SELECT id,'' FROM users WHERE server_admin=1 AND disabled=0`, nil, func(id, _ string, _ int) { ids = append(ids, id) }); err == nil {
		a.mailUsers(ids, subject, body)
	}
}
