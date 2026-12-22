package server

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"
)

// Deleting a project, environment or service moves it to the trash for 30 days. Nothing can reach it there: every
// query filters on deleted_at. Names are unique, so the row gives its own up ("api~<id>", which no name can look
// like) and remembers it in old_slug or old_name. Whatever hangs on it stays as it is and works again when the thing
// is restored: tokens, trusts, GitHub targets, open change requests, people's own values.

const trashDays = 30

type trashKind struct{ table, name, old, label string }

var trashKinds = map[string]trashKind{
	"project": {"projects", "slug", "old_slug", "project"},
	"env":     {"environments", "slug", "old_slug", "environment"},
	"service": {"services", "name", "old_name", "service"},
}

// live is SQL that holds while nothing a row belongs to is in the trash. t is a table or alias with the columns
// project_id, env_id and service_id, where ” means any.
func live(t string) string {
	return ` (NOT EXISTS(SELECT 1 FROM projects lp WHERE lp.id=` + t + `.project_id AND lp.deleted_at>0)
	  AND NOT EXISTS(SELECT 1 FROM environments le WHERE le.id=` + t + `.env_id AND le.deleted_at>0)
	  AND NOT EXISTS(SELECT 1 FROM services ls WHERE ls.id=` + t + `.service_id AND ls.deleted_at>0)) `
}

// tokenInTrash explains why a service token has stopped working although nobody revoked it.
func (a *App) tokenInTrash(t *Token) error {
	var pr, env, svc bool
	if err := a.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM projects WHERE id=? AND deleted_at>0),EXISTS(SELECT 1 FROM environments WHERE id=? AND deleted_at>0),
	  EXISTS(SELECT 1 FROM services WHERE id=? AND deleted_at>0)`, t.ProjectID, t.EnvID, t.ServiceID).Scan(&pr, &env, &svc); err != nil {
		return unavailable(err)
	}
	for _, x := range []struct {
		gone bool
		what string
	}{{pr, "project"}, {env, "environment"}, {svc, "service"}} {
		if x.gone {
			return errf(401, "this token's %s was moved to the trash. The token works again once the %s is restored", x.what, x.what)
		}
	}
	return nil
}

// systemActor is who the log names when envx does something by itself.
func systemActor() *Principal { return &Principal{User: &User{Email: "envx"}} }

// ---------- moving to the trash ----------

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

// toTrash moves one row to the trash and logs it in the same step. check may refuse; it runs inside the transaction.
func (a *App) toTrash(w http.ResponseWriter, p *Principal, acc *Access, kind, id, name string, check func(*sql.Tx) error) error {
	k := trashKinds[kind]
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if check != nil {
		if err := check(tx); err != nil {
			return err
		}
	}
	at := now()
	res, err := tx.Exec(fmt.Sprintf(`UPDATE %[1]s SET deleted_at=?,deleted_by=?,%[3]s=%[2]s,%[2]s=%[2]s||'~'||id WHERE id=? AND deleted_at=0`, k.table, k.name, k.old), at, p.Actor(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errNotFound
	}
	purge := at + trashDays*86400
	ev := newEvent(p, acc.Org.ID, acc.Proj.ID, kind+".delete", name, "moved to the trash until "+time.Unix(purge, 0).UTC().Format("2 January 2006"))
	if err := a.writeEvent(tx, ev, nil); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	a.alert(ev)
	writeJSON(w, 200, map[string]any{"ok": true, "id": id, "purge_at": purge})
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
	return a.toTrash(w, p, acc, "project", acc.Proj.ID, acc.Proj.Slug, nil)
}

func (a *App) handleServiceDelete(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	sid, err := a.serviceFor(acc.Proj.ID, r.PathValue("svc"))
	if err != nil {
		return err
	}
	if sid == "" { // "shared" is not a service
		return errNotFound
	}
	if err := a.guardDelete(acc); err != nil {
		return err
	}
	return a.toTrash(w, p, acc, "service", sid, r.PathValue("svc"), nil)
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
	return a.toTrash(w, p, acc, "env", e.ID, e.Slug, func(tx *sql.Tx) error { // counted inside, so two people can't delete the last two at once
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM environments WHERE project_id=? AND deleted_at=0`, acc.Proj.ID).Scan(&n); err != nil {
			return err
		}
		if n <= 1 {
			return errf(400, "a project needs at least one environment")
		}
		return nil
	})
}

// ---------- looking into it ----------

type trashItem struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"` // project | env | service
	Name       string `json:"name"`
	Title      string `json:"title"` // as people wrote it
	Project    string `json:"project"`
	DeletedBy  string `json:"deleted_by"`
	DeletedAt  int64  `json:"deleted_at"`
	PurgeAt    int64  `json:"purge_at"`
	Variables  int    `json:"variables"`
	CanRestore bool   `json:"can_restore"`
	CanPurge   bool   `json:"can_purge"`
	InTrash    bool   `json:"in_trash,omitempty"` // its project is in the trash too and has to be restored first

	projectID  string
	restricted bool
	acc        *Access
	envs       []*Env // what deleting it for good would touch
}

// trashQuery lists the trash of every organization. Names are the ones things had before.
const trashQuery = `SELECT * FROM (
  SELECT 'project' AS kind,p.id AS id,p.old_slug AS name,p.name AS title,p.old_slug AS project,p.deleted_by,p.deleted_at AS deleted_at,p.id AS project_id,p.restricted,p.org_id AS org_id,0 AS inside,
    (SELECT COUNT(*) FROM secrets x WHERE x.project_id=p.id) FROM projects p WHERE p.deleted_at>0
  UNION ALL
  SELECT 'env',e.id,e.old_slug,e.name,CASE WHEN p.deleted_at>0 THEN p.old_slug ELSE p.slug END,e.deleted_by,e.deleted_at,p.id,p.restricted,p.org_id,p.deleted_at>0,
    (SELECT COUNT(*) FROM secrets x WHERE x.env_id=e.id) FROM environments e JOIN projects p ON p.id=e.project_id WHERE e.deleted_at>0
  UNION ALL
  SELECT 'service',s.id,s.old_name,s.old_name,CASE WHEN p.deleted_at>0 THEN p.old_slug ELSE p.slug END,s.deleted_by,s.deleted_at,p.id,p.restricted,p.org_id,p.deleted_at>0,
    (SELECT COUNT(*) FROM secrets x WHERE x.project_id=p.id AND x.service_id=s.id) FROM services s JOIN projects p ON p.id=s.project_id WHERE s.deleted_at>0
) WHERE `

func (a *App) scanTrash(where string, args ...any) ([]*trashItem, map[string]string, error) {
	rows, err := a.db.Query(trashQuery+where+` ORDER BY deleted_at DESC,name`, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	out, orgs := []*trashItem{}, map[string]string{}
	for rows.Next() {
		t := &trashItem{}
		var org string
		if err := rows.Scan(&t.Kind, &t.ID, &t.Name, &t.Title, &t.Project, &t.DeletedBy, &t.DeletedAt, &t.projectID, &t.restricted, &org, &t.InTrash, &t.Variables); err != nil {
			return nil, nil, err
		}
		t.PurgeAt = t.DeletedAt + trashDays*86400
		out, orgs[t.ID] = append(out, t), org
	}
	return out, orgs, rows.Err()
}

// trash lists what the caller may know about: things in projects they are an admin of.
func (a *App) trash(p *Principal, org *Org, orgRole, where string, args ...any) ([]*trashItem, error) {
	all, _, err := a.scanTrash(`org_id=? AND `+where, append([]any{org.ID}, args...)...)
	if err != nil || len(all) == 0 {
		return []*trashItem{}, err
	}
	given, err := a.givenRoles(org.ID, p.User.ID)
	if err != nil {
		return nil, err
	}
	envs, err := a.namedEnvs(org.ID)
	if err != nil {
		return nil, err
	}
	out := []*trashItem{}
	for _, t := range all {
		t.acc = &Access{Org: org, Proj: &Project{ID: t.projectID, OrgID: org.ID, Slug: t.Project, Restricted: t.restricted}, OrgRole: orgRole, Role: effectiveRole(orgRole, t.restricted, given[t.projectID])}
		if t.acc.Role == "" || !t.acc.atLeast("admin") {
			continue
		}
		t.envs = envs[t.projectID]
		if t.Kind == "env" {
			t.envs = nil
			for _, e := range envs[t.projectID] {
				if e.ID == t.ID {
					t.envs = []*Env{e}
				}
			}
		}
		t.CanRestore = !t.InTrash && t.refuseRestore() == nil
		t.CanPurge = t.refusePurge() == nil
		out = append(out, t)
	}
	return out, nil
}

// namedEnvs returns all environments of an organization by project, trashed ones under the name they had: the rules
// for main must still hold for something that was main.
func (a *App) namedEnvs(orgID string) (map[string][]*Env, error) {
	rows, err := a.db.Query(`SELECT e.project_id,e.id,CASE WHEN e.deleted_at>0 THEN e.old_slug ELSE e.slug END,e.name,e.read_role,e.write_role,e.position,e.approval
	  FROM environments e JOIN projects p ON p.id=e.project_id WHERE p.org_id=? ORDER BY e.position,e.slug`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]*Env{}
	for rows.Next() {
		var pid string
		e := &Env{}
		if err := rows.Scan(&pid, &e.ID, &e.Slug, &e.Name, &e.ReadRole, &e.WriteRole, &e.Position, &e.Approval); err != nil {
			return nil, err
		}
		out[pid] = append(out[pid], e)
	}
	return out, rows.Err()
}

// refuseRestore: getting something back takes a project admin, for an environment one whose role covers it.
func (t *trashItem) refuseRestore() error {
	if t.Kind == "env" && len(t.envs) == 1 && !t.acc.canManage(t.envs[0]) {
		return errf(403, "%s is closed to you, so somebody whose role covers it has to restore it", t.Name)
	}
	return nil
}

// refusePurge: deleting for good is for admins of the organization, and where something inside needs a second person,
// for an owner.
func (t *trashItem) refusePurge() error {
	if rank[t.acc.OrgRole] < rank["admin"] {
		return errf(403, "only an admin of the organization can delete this for good. It goes by itself on %s", time.Unix(t.PurgeAt, 0).UTC().Format("2 January 2006"))
	}
	for _, e := range t.envs {
		if !t.acc.canManage(e) {
			return errf(403, "you can't delete this for good because %s is closed to you", e.Slug)
		}
		if t.acc.Org.needsApproval(e) && !t.acc.canWeaken() {
			return errf(403, "changes to %s need a second person, so only an owner of the organization can delete this for good", e.Slug)
		}
	}
	return nil
}

func (a *App) routesTrash(mux *http.ServeMux) {
	oo := "/api/orgs/{org}"
	mux.HandleFunc("GET "+oo+"/trash", a.api(true, a.handleTrashList))
	mux.HandleFunc("GET "+oo+"/projects/{proj}/trash", a.api(true, a.handleProjectTrash))
	mux.HandleFunc("POST "+oo+"/trash/{id}/restore", a.api(true, a.handleTrashRestore))
	mux.HandleFunc("DELETE "+oo+"/trash/{id}", a.api(true, a.handleTrashPurge))
}

func (a *App) handleTrashList(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, role, err := a.orgFor(p, r.PathValue("org"))
	if err != nil {
		return err
	}
	items, err := a.trash(p, org, role, `1`)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"items": items})
	return nil
}

func (a *App) handleProjectTrash(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	items, err := a.trash(p, acc.Org, acc.OrgRole, `project_id=?`, acc.Proj.ID)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"items": items})
	return nil
}

func (a *App) trashItemFor(p *Principal, r *http.Request) (*trashItem, error) {
	org, role, err := a.orgFor(p, r.PathValue("org"))
	if err != nil {
		return nil, err
	}
	items, err := a.trash(p, org, role, `id=?`, r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, errf(404, "this is not in the trash. It may have been restored or deleted for good")
	}
	return items[0], nil
}

// ---------- getting something back ----------

// POST /trash/{id}/restore {name?}
func (a *App) handleTrashRestore(w http.ResponseWriter, r *http.Request, p *Principal) error {
	t, err := a.trashItemFor(p, r)
	if err != nil {
		return err
	}
	var in struct{ Name string }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	if err := t.refuseRestore(); err != nil {
		return err
	}
	if t.InTrash {
		return &apiErr{code: 409, why: "parent_deleted", msg: fmt.Sprintf("the project %s is in the trash too, restore it first", t.Project)}
	}
	k, name := trashKinds[t.Kind], t.Name
	if strings.TrimSpace(in.Name) != "" {
		if name = slugify(in.Name); name == "" || (t.Kind == "service" && name == "shared") {
			return errf(400, "choose another name than %q", clip(in.Name, 60))
		}
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var gone int64 // the project may have followed into the trash a moment ago
	if err := tx.QueryRow(`SELECT deleted_at FROM projects WHERE id=?`, t.projectID).Scan(&gone); err != nil && err != sql.ErrNoRows {
		return err
	} else if err != nil || (gone > 0 && t.Kind != "project") {
		return errf(409, "the project %s was deleted meanwhile", t.Project)
	}
	res, err := tx.Exec(fmt.Sprintf(`UPDATE %s SET %s=?,%s='',deleted_at=0,deleted_by='' WHERE id=? AND deleted_at>0`, k.table, k.name, k.old), name, t.ID)
	if isUnique(err) {
		return &apiErr{code: 409, why: "name_taken", msg: fmt.Sprintf("there is already another %s called %s. Restore this one under a different name", k.label, name)}
	} else if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errf(404, "this is not in the trash any more")
	}
	detail := []string{k.label}
	if name != t.Name {
		detail = append(detail, "was called "+t.Name)
		if t.Kind != "service" { // two projects or environments with the same title would be a riddle
			if _, err := tx.Exec(`UPDATE `+k.table+` SET name=? WHERE id=?`, clip(in.Name, map[string]int{"project": 80, "env": 40}[t.Kind]), t.ID); err != nil {
				return err
			}
		}
	}
	if t.Kind == "env" {
		if err := restorePlace(tx, t.projectID, t.ID); err != nil {
			return err
		}
		// "main always needs a second person" goes by the name; a new name must not be a way around it
		if e := t.envs[0]; t.acc.Org.needsApproval(e) && !t.acc.Org.needsApproval(&Env{Slug: name, Approval: e.Approval}) {
			if _, err := tx.Exec(`UPDATE environments SET approval=1 WHERE id=?`, t.ID); err != nil {
				return err
			}
			detail = append(detail, "still needs approval")
		}
	}
	tokens, err := revivedTokens(tx, t)
	if err != nil {
		return err
	}
	if tokens > 0 {
		detail = append(detail, fmt.Sprintf("%d service token(s) work again", tokens))
	}
	ev := newEvent(p, t.acc.Org.ID, t.projectID, "trash.restore", name, strings.Join(detail, ", "))
	if err := a.writeEvent(tx, ev, nil); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	a.alert(ev)
	a.catchUp(t)
	writeJSON(w, 200, map[string]any{"name": name, "kind": t.Kind, "tokens": tokens})
	return nil
}

// revivedTokens counts the service tokens that work again because of a restore.
func revivedTokens(tx *sql.Tx, t *trashItem) (n int, err error) {
	where, args := `t.project_id=?`, []any{now(), t.projectID}
	switch t.Kind {
	case "env":
		where, args = where+` AND t.env_id=?`, append(args, t.ID)
	case "service":
		where, args = where+` AND t.service_id=?`, append(args, t.ID)
	}
	err = tx.QueryRow(`SELECT COUNT(*) FROM tokens t WHERE t.kind='service' AND (t.expires_at=0 OR t.expires_at>?) AND `+where+` AND `+live("t"), args...).Scan(&n)
	return n, err
}

// restorePlace puts a restored environment back where it was in the order. Others may have been added since.
func restorePlace(tx *sql.Tx, projID, id string) error {
	rows, err := tx.Query(`SELECT id,position FROM environments WHERE project_id=? AND deleted_at=0 ORDER BY position,slug`, projID)
	if err != nil {
		return err
	}
	pos, order := map[string]int{}, []string{}
	for rows.Next() {
		var x string
		var at int
		if err := rows.Scan(&x, &at); err != nil {
			rows.Close()
			return err
		}
		pos[x], order = at, append(order, x)
	}
	rows.Close()
	out, placed := []string{}, false
	for _, x := range order {
		if x == id {
			continue
		}
		if !placed && pos[x] >= pos[id] {
			out, placed = append(out, id), true
		}
		out = append(out, x)
	}
	if !placed {
		out = append(out, id)
	}
	return setPositions(tx, out)
}

// catchUp sends restored variables to GitHub again: shared ones may have changed while this was in the trash.
func (a *App) catchUp(t *trashItem) {
	defer a.hosting.wake()
	defer a.sync.wake()
	for _, e := range t.envs {
		sc := &scopeCtx{acc: t.acc, env: e}
		if t.Kind == "service" {
			sc.svcID = t.ID
		}
		a.save(nil, func(tx *sql.Tx) error { return errors.Join(a.markSync(tx, sc), a.markHosting(tx, sc)) })
	}
}

// ---------- deleting for good ----------

// purgeSteps removes what no foreign key takes along. The first argument is the id, the second the project's id, the
// third the organization's.
var purgeSteps = map[string][]string{
	"project": {
		`DELETE FROM secret_versions WHERE project_id=?1`,
		`DELETE FROM tokens WHERE project_id=?1`,
		`DELETE FROM reads WHERE env_id IN (SELECT id FROM environments WHERE project_id=?1)`,
		`DELETE FROM usage_daily WHERE org_id=?3 AND project_id=?1`,
		`DELETE FROM projects WHERE id=?1`,
	},
	"env": {
		`DELETE FROM secret_versions WHERE env_id=?1`,
		`DELETE FROM tokens WHERE project_id=?2 AND env_id=?1`,
		`DELETE FROM reads WHERE env_id=?1`,
		`DELETE FROM usage_daily WHERE org_id=?3 AND project_id=?2 AND env_id=?1`,
		`DELETE FROM environments WHERE id=?1`,
	},
	"service": {
		`DELETE FROM secrets WHERE project_id=?2 AND service_id=?1`,
		`DELETE FROM secret_versions WHERE project_id=?2 AND service_id=?1`,
		`DELETE FROM tokens WHERE project_id=?2 AND service_id=?1`,
		`DELETE FROM sync_targets WHERE project_id=?2 AND service_id=?1`,
		`DELETE FROM hosting_targets WHERE project_id=?2 AND service_id=?1`,
		`DELETE FROM change_requests WHERE project_id=?2 AND service_id=?1`,
		`DELETE FROM trusts WHERE project_id=?2 AND service_id=?1`,
		`DELETE FROM personal_values WHERE project_id=?2 AND service_id=?1`,
		`DELETE FROM var_specs WHERE project_id=?2 AND service_id=?1`,
		`DELETE FROM reads WHERE service_id=?1 AND env_id IN (SELECT id FROM environments WHERE project_id=?2)`,
		`DELETE FROM services WHERE id=?1`,
	},
}

func (a *App) purge(p *Principal, orgID string, t *trashItem, why string) error {
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var at int64 // somebody may have restored it, or deleted its project for good
	if err := tx.QueryRow(`SELECT deleted_at FROM `+trashKinds[t.Kind].table+` WHERE id=?`, t.ID).Scan(&at); err != nil && err != sql.ErrNoRows {
		return err
	} else if err != nil || at != t.DeletedAt {
		return errf(404, "this is not in the trash any more")
	}
	detail := fmt.Sprintf("%s with %d variable(s)", trashKinds[t.Kind].label, t.Variables)
	if why != "" {
		detail += ", " + why
	}
	ev := newEvent(p, orgID, t.projectID, "trash.purge", t.Name, detail)
	if err := a.writeEvent(tx, ev, nil); err != nil { // first, while the project's name can still be looked up
		return err
	}
	for _, q := range purgeSteps[t.Kind] {
		if _, err := tx.Exec(q, t.ID, t.projectID, orgID); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	a.alert(ev)
	return nil
}

func (a *App) handleTrashPurge(w http.ResponseWriter, r *http.Request, p *Principal) error {
	t, err := a.trashItemFor(p, r)
	if err != nil {
		return err
	}
	if err := t.refusePurge(); err != nil {
		return err
	}
	if err := a.purge(p, t.acc.Org.ID, t, ""); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

// emptyTrash runs every hour: it deletes for good what has been in the trash long enough, and old values where an
// organization doesn't want to keep them.
func (a *App) emptyTrash() {
	items, orgs, err := a.scanTrash(`deleted_at<?`, now()-trashDays*86400)
	if err != nil {
		log.Printf("trash: %v", err)
	}
	for _, t := range items {
		if err := a.purge(systemActor(), orgs[t.ID], t, fmt.Sprintf("after %d days in the trash", trashDays)); err != nil {
			if _, known := err.(*apiErr); !known { // gone with its project, or restored meanwhile
				log.Printf("trash: %s %s: %v", t.Kind, t.ID, err)
			}
		}
		if !a.pause() {
			return
		}
	}
	if err := a.trimHistory(); err != nil {
		log.Printf("history: %v", err)
	}
}

// pause lets everybody else write between two steps of a clean-up. It reports false when the server is stopping.
func (a *App) pause() bool {
	select {
	case <-a.ctx.Done():
		return false
	case <-time.After(50 * time.Millisecond):
		return true
	}
}
