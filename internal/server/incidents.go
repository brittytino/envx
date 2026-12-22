package server

import (
	"cmp"
	"database/sql"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/brittytino/envx/internal/dotenv"
	"github.com/brittytino/envx/internal/hosting"
	"github.com/brittytino/envx/internal/vault"
)

// When a provider is broken into, the hard part is a complete list of what it had. envx knows which variables it
// sent where, so it can make that list, and it can tell which of them have a new value since.

func (a *App) routesIncidents(mux *http.ServeMux) {
	const o = "/api/orgs/{org}/incidents"
	mux.HandleFunc("GET "+o, a.api(true, a.handleIncidentList))
	mux.HandleFunc("POST "+o, a.api(true, a.handleIncidentOpen))
	mux.HandleFunc("GET "+o+"/{id}", a.api(true, a.handleIncidentGet))
	mux.HandleFunc("PATCH "+o+"/{id}", a.api(true, a.handleIncidentItems))
	mux.HandleFunc("POST "+o+"/{id}/close", a.api(true, a.handleIncidentClose))
}

// exposed is one variable that may have got out.
type exposed struct {
	ID      string `json:"id,omitempty"`
	Project string `json:"project"`
	Env     string `json:"env"`
	Service string `json:"service"`
	Key     string `json:"key"`
	Secret  bool   `json:"secret"`          // looks like something worth stealing
	State   string `json:"state,omitempty"` // open | done | skipped
	Gone    string `json:"gone,omitempty"`  // trash | deleted: it can't be replaced in envx, but the provider may still have it

	projID, envID, svcID string
	version              int
	print                string
}

const (
	printGone = ""    // there was no variable any more when the list was made
	printOld  = "old" // the provider had an older value
)

const viaGitHub = "github"

func sinkName(id string) string {
	if id == viaGitHub {
		return "GitHub Actions"
	}
	for _, p := range hosting.Providers {
		if p.ID == id {
			return p.Name
		}
	}
	return ""
}

// known is what the lists need of one variable.
type known struct {
	raw     string
	version int
}

// values reads variables for the lists, each scope once.
type values struct {
	a      *App
	deks   map[string][]byte
	scopes map[string]map[string]known  // env|service -> its own variables
	filled map[string]map[string]string // env|service -> as programs get them, with references filled in
}

func (a *App) newValues() (*values, error) {
	a.sync.mu.Lock()
	ready := a.sync.key != nil
	a.sync.mu.Unlock()
	if !ready { // without the key every fingerprint is a different one, and everything would look replaced
		key, err := a.serverKey("sync_hash")
		if err != nil {
			return nil, err
		}
		a.sync.mu.Lock()
		a.sync.key = key
		a.sync.mu.Unlock()
	}
	return &values{a, map[string][]byte{}, map[string]map[string]known{}, map[string]map[string]string{}}, nil
}

func (v *values) own(proj, env, svc string) (map[string]known, error) {
	id := env + "|" + svc
	if m, ok := v.scopes[id]; ok {
		return m, nil
	}
	rows, err := v.a.db.Query(`SELECT key,value,version FROM secrets WHERE env_id=? AND service_id=?`, env, svc)
	if err != nil {
		return nil, err
	}
	enc := map[string][]byte{}
	m := map[string]known{}
	for rows.Next() {
		var k string
		var b []byte
		var n int
		if err := rows.Scan(&k, &b, &n); err != nil {
			rows.Close()
			return nil, err
		}
		enc[k], m[k] = b, known{version: n}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for k, b := range enc {
		dek, err := v.a.dekOf(v.deks, proj)
		if err != nil {
			return nil, err
		}
		pt, err := vault.Open(dek, b, aad(proj, env, svc, k))
		if err != nil {
			return nil, err
		}
		m[k] = known{string(pt), m[k].version}
	}
	v.scopes[id] = m
	return m, nil
}

// all returns a scope the way programs get it.
func (v *values) all(proj, env, svc string) (map[string]string, error) {
	id := env + "|" + svc
	if m, ok := v.filled[id]; ok {
		return m, nil
	}
	raw := map[string]string{}
	for _, s := range slices.Compact([]string{"", svc}) {
		own, err := v.own(proj, env, s)
		if err != nil {
			return nil, err
		}
		for k, x := range own {
			raw[k] = x.raw
		}
	}
	v.filled[id] = expandRefs(raw)
	return v.filled[id], nil
}

// now returns the current value of a variable; ok is false when there is none.
func (v *values) now(x *exposed) (val string, version int, ok bool, err error) {
	own, err := v.own(x.projID, x.envID, x.svcID)
	if err != nil {
		return "", 0, false, err
	}
	k, ok := own[x.Key]
	if !ok {
		return "", 0, false, nil
	}
	m, err := v.all(x.projID, x.envID, x.svcID)
	return m[x.Key], k.version, true, err
}

func (v *values) printOf(x *exposed, val string) string {
	return v.a.fingerprint("incident", x.envID+"|"+x.svcID+"|"+x.Key, val)
}

// sentTo lists what a provider has from envx, as the variables it comes from: a value sent for one service may be a
// shared one, and then it is the shared one that needs replacing. When that isn't clear, both are on the list.
func (a *App) sentTo(orgID, provider string, vals *values) ([]*exposed, error) {
	rows, err := a.db.Query(`SELECT x.salt_id,x.name,x.prefix,x.print,x.project_id,x.env_id,x.service_id,`+placeCols+`
	  FROM sent_vars x `+placeJoin+` WHERE x.org_id=? AND x.provider=?`, orgID, provider)
	if err != nil {
		return nil, err
	}
	type row struct {
		exposed
		salt, name, prefix string
	}
	var sent []*row
	for rows.Next() {
		r := &row{}
		if err := rows.Scan(&r.salt, &r.name, &r.prefix, &r.print, &r.projID, &r.envID, &r.svcID, &r.Project, &r.Env, &r.Service, &r.Gone); err != nil {
			rows.Close()
			return nil, err
		}
		sent = append(sent, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	by := map[string]*exposed{}
	add := func(r *row, svcID, key, print string) error {
		x := r.exposed
		if x.svcID, x.Key = svcID, key; svcID == "" {
			x.Service = "shared"
		}
		if print == "" { // it is about the value of now
			val, version, _, err := vals.now(&x)
			if err != nil {
				return err
			}
			x.version, x.print = version, vals.printOf(&x, val)
		} else {
			x.print = print
		}
		id := x.envID + "|" + x.svcID + "|" + x.Key
		if had := by[id]; had == nil || had.print == printOld {
			by[id] = &x
		}
		return nil
	}
	for _, r := range sent {
		named := func(k string) bool {
			n := r.prefix + k
			if provider == viaGitHub {
				n = strings.ToUpper(n)
			}
			return n == r.name
		}
		type candidate struct{ svcID, key string }
		var may, same []candidate
		for _, svc := range slices.Compact([]string{r.svcID, ""}) {
			own, err := vals.own(r.projID, r.envID, svc)
			if err != nil {
				return nil, err
			}
			for _, k := range sorted(own) {
				if !named(k) {
					continue
				}
				c := candidate{svc, k}
				may = append(may, c)
				full, err := vals.all(r.projID, r.envID, r.svcID)
				if err != nil {
					return nil, err
				}
				val := full[k]
				if mine, err := vals.own(r.projID, r.envID, r.svcID); err != nil {
					return nil, err
				} else if _, covered := mine[k]; covered && svc != r.svcID {
					shared, err := vals.all(r.projID, r.envID, "")
					if err != nil {
						return nil, err
					}
					val = shared[k]
				}
				if r.print != "" && a.fingerprint(r.salt, r.name, val) == r.print {
					same = append(same, c)
				}
			}
		}
		switch {
		case len(may) == 0: // deleted in envx
			x := r.exposed
			x.Key, x.Gone, x.print = strings.TrimPrefix(r.name, r.prefix), orDefault(x.Gone, "deleted"), printGone
			if id := x.envID + "|" + x.svcID + "|" + x.Key; by[id] == nil {
				by[id] = &x
			}
		case len(same) > 0:
			for _, c := range same {
				if err := add(r, c.svcID, c.key, ""); err != nil {
					return nil, err
				}
			}
		case len(may) == 1 && r.print != "":
			if err := add(r, may[0].svcID, may[0].key, printOld); err != nil {
				return nil, err
			}
		default:
			for _, c := range may {
				if err := add(r, c.svcID, c.key, ""); err != nil {
					return nil, err
				}
			}
		}
	}
	out := make([]*exposed, 0, len(by))
	for _, x := range by {
		out = append(out, x)
	}
	return out, a.inOrder(out)
}

// placeCols and placeJoin name the place of x, with the names it has now or the last ones it had.
const (
	placeCols = `COALESCE(NULLIF(p.old_slug,''),p.slug,x.project),COALESCE(NULLIF(e.old_slug,''),e.slug,x.env),COALESCE(NULLIF(v.old_name,''),v.name,x.service),
	    CASE WHEN p.id IS NULL OR e.id IS NULL OR (x.service_id<>'' AND v.id IS NULL) THEN 'deleted' WHEN p.deleted_at>0 OR e.deleted_at>0 OR COALESCE(v.deleted_at,0)>0 THEN 'trash' ELSE '' END`
	placeJoin = `LEFT JOIN projects p ON p.id=x.project_id LEFT JOIN environments e ON e.id=x.env_id LEFT JOIN services v ON v.id=x.service_id`
)

// inOrder sorts by project, with main before dev.
func (a *App) inOrder(list []*exposed) error {
	pos := map[string]int{}
	for _, x := range list {
		if _, ok := pos[x.envID]; !ok {
			var n int
			if err := a.db.QueryRow(`SELECT position FROM environments WHERE id=?`, x.envID).Scan(&n); err != nil && err != sql.ErrNoRows {
				return err
			}
			pos[x.envID] = n
		}
	}
	slices.SortFunc(list, func(x, y *exposed) int {
		return cmp.Or(cmp.Compare(x.Project, y.Project), cmp.Compare(pos[y.envID], pos[x.envID]), cmp.Compare(x.Env, y.Env), cmp.Compare(x.Service, y.Service), cmp.Compare(x.Key, y.Key))
	})
	return nil
}

// named finds variables by words in their name or note, for a provider that envx doesn't send to: the variables hold
// keys that were made there.
func (a *App) named(orgID, words string, vals *values) ([]*exposed, error) {
	var cond []string
	var args []any
	esc := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	for _, w := range strings.FieldsFunc(words, func(r rune) bool { return r == ',' || r == ' ' }) {
		cond = append(cond, `s.key LIKE ? ESCAPE '\' OR s.note LIKE ? ESCAPE '\'`)
		args = append(args, "%"+esc.Replace(w)+"%", "%"+esc.Replace(w)+"%")
	}
	if len(cond) == 0 {
		return nil, nil
	}
	rows, err := a.db.Query(`SELECT s.key,s.version,s.project_id,s.env_id,s.service_id,`+strings.NewReplacer("x.project)", "'')", "x.env)", "'')", "x.service)", "'shared')", "x.", "s.").Replace(placeCols)+`
	  FROM secrets s `+strings.ReplaceAll(placeJoin, "x.", "s.")+` WHERE p.org_id=? AND (`+strings.Join(cond, " OR ")+`)`, append([]any{orgID}, args...)...)
	if err != nil {
		return nil, err
	}
	var out []*exposed
	for rows.Next() {
		x := &exposed{}
		if err := rows.Scan(&x.Key, &x.version, &x.projID, &x.envID, &x.svcID, &x.Project, &x.Env, &x.Service, &x.Gone); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, x := range out {
		val, _, _, err := vals.now(x)
		if err != nil {
			return nil, err
		}
		x.print = vals.printOf(x, val)
	}
	return out, a.inOrder(out)
}

// markSecret looks at the values, so that the list can start with those that matter.
func markSecret(list []*exposed, vals *values, reads func(*exposed) bool) error {
	for _, x := range list {
		v, _, ok, err := vals.now(x)
		if err != nil {
			return err
		}
		if !ok || !reads(x) { // by its name alone: the answer would say something about a value
			x.Secret = dotenv.SecretName(x.Key)
			continue
		}
		x.Secret = dotenv.SecretName(x.Key) && len(v) > 5 || dotenv.LooksSecret(dotenv.LongestLine(v))
	}
	return nil
}

// sight tells what an admin can open. Where the organization hides names, the lists only count the rest.
func (a *App) sight(p *Principal, org *Org, role string) (reads, names func(*exposed) bool, err error) {
	m, err := a.loadOrgMap(org)
	if err != nil {
		return nil, nil, err
	}
	open := map[string]bool{}
	for _, mp := range m.projects {
		if acc := m.access(mp, p.User.ID, role); acc != nil {
			for _, e := range mp.envs {
				open[e.ID] = acc.canRead(e, "")
			}
		}
	}
	reads = func(x *exposed) bool { return open[x.envID] || role == "owner" }
	return reads, func(x *exposed) bool { return !org.Policy.HideNames || reads(x) }, nil
}

func visible(list []*exposed, names func(*exposed) bool) (out []*exposed, hidden int) {
	out = []*exposed{}
	for _, x := range list {
		if names(x) {
			out = append(out, x)
		} else {
			hidden++
		}
	}
	return
}

func (a *App) dekOf(deks map[string][]byte, projID string) ([]byte, error) {
	if d, ok := deks[projID]; ok {
		return d, nil
	}
	pr := &Project{ID: projID}
	if err := a.db.QueryRow(`SELECT wrapped_dek FROM projects WHERE id=?`, projID).Scan(&pr.Wrapped); err != nil {
		return nil, err
	}
	d, err := a.v.UnwrapDEK(pr.Wrapped)
	if err == nil {
		deks[projID] = d
	}
	return d, err
}

// stateOf says whether a variable has another value than the one that got out, for the programs that read it: moving
// the same password into another variable doesn't count, and neither does setting the old value again.
func (v *values) stateOf(x *exposed) (string, error) {
	if x.print == printOld {
		return "done", nil
	}
	val, _, ok, err := v.now(x)
	switch {
	case err != nil:
		return "", err
	case !ok && x.print != printGone && x.Gone != "deleted": // somebody deleted it because of the list
		return "done", nil
	case ok && x.print != printGone && x.print != v.printOf(x, val):
		return "done", nil
	}
	if !ok {
		x.Gone = orDefault(x.Gone, "deleted")
	}
	return "open", nil
}

func (a *App) incidentItems(id string, vals *values) ([]*exposed, error) {
	rows, err := a.db.Query(`SELECT x.id,x.key,x.version,x.print,x.project_id,x.env_id,x.service_id,x.skipped_by<>'',`+placeCols+` FROM incident_items x `+placeJoin+` WHERE x.incident_id=?`, id)
	if err != nil {
		return nil, err
	}
	var out []*exposed
	skipped := map[string]bool{}
	for rows.Next() {
		x := &exposed{}
		var skip bool
		if err := rows.Scan(&x.ID, &x.Key, &x.version, &x.print, &x.projID, &x.envID, &x.svcID, &skip, &x.Project, &x.Env, &x.Service, &x.Gone); err != nil {
			rows.Close()
			return nil, err
		}
		skipped[x.ID] = skip
		out = append(out, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, x := range out {
		if x.State, err = vals.stateOf(x); err != nil {
			return nil, err
		}
		if x.State == "open" && skipped[x.ID] {
			x.State = "skipped"
		}
	}
	return out, a.inOrder(out)
}

type incident struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Provider string `json:"provider"`
	Words    string `json:"words"`
	Note     string `json:"note"`
	OpenedBy string `json:"opened_by"`
	OpenedAt int64  `json:"opened_at"`
	ClosedBy string `json:"closed_by"`
	ClosedAt int64  `json:"closed_at"`
	Open     int    `json:"open"`
	Done     int    `json:"done"`
	Skipped  int    `json:"skipped"`
}

func (a *App) incidents(where string, args ...any) ([]*incident, error) {
	rows, err := a.db.Query(`SELECT id,title,provider,words,note,opened_by,opened_at,closed_by,closed_at FROM incidents WHERE `+where+` ORDER BY closed_at>0,opened_at DESC LIMIT 100`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*incident{}
	for rows.Next() {
		x := &incident{}
		if err := rows.Scan(&x.ID, &x.Title, &x.Provider, &x.Words, &x.Note, &x.OpenedBy, &x.OpenedAt, &x.ClosedBy, &x.ClosedAt); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

func (x *incident) count(items []*exposed) {
	for _, i := range items {
		switch i.State {
		case "done":
			x.Done++
		case "skipped":
			x.Skipped++
		default:
			x.Open++
		}
	}
}

func (a *App) handleIncidentList(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	list, err := a.incidents(`org_id=?`, org.ID)
	if err != nil {
		return err
	}
	vals, err := a.newValues()
	if err != nil {
		return err
	}
	for _, x := range list {
		items, err := a.incidentItems(x.ID, vals)
		if err != nil {
			return err
		}
		x.count(items)
	}
	type source struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		N    int    `json:"variables"`
	}
	sources := []source{}
	for _, id := range append([]string{viaGitHub}, providerIDs()...) {
		sent, err := a.sentTo(org.ID, id, vals)
		if err != nil {
			return err
		}
		if len(sent) > 0 {
			sources = append(sources, source{id, sinkName(id), len(sent)})
		}
	}
	writeJSON(w, 200, map[string]any{"incidents": list, "sources": sources})
	return nil
}

func providerIDs() (out []string) {
	for _, p := range hosting.Providers {
		out = append(out, p.ID)
	}
	return
}

// POST /incidents {provider | words, title, note, preview}: with preview it only shows what would be on the list.
func (a *App) handleIncidentOpen(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, role, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	var in struct {
		Provider, Words, Title, Note string
		Preview                      bool
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	in.Words, in.Title, in.Note = clip(in.Words, 200), clip(in.Title, 100), clip(in.Note, 500)
	vals, err := a.newValues()
	if err != nil {
		return err
	}
	var list []*exposed
	if in.Provider != "" {
		if sinkName(in.Provider) == "" {
			return errf(400, "envx doesn't know the provider %q", clip(in.Provider, 40))
		}
		in.Words = ""
		list, err = a.sentTo(org.ID, in.Provider, vals)
	} else if in.Words != "" {
		list, err = a.named(org.ID, in.Words, vals)
	} else {
		return errf(400, "choose a provider, or a word to look for in the names of variables")
	}
	if err != nil {
		return err
	}
	if in.Preview {
		reads, names, err := a.sight(p, org, role)
		if err != nil {
			return err
		}
		if err := markSecret(list, vals, reads); err != nil {
			return err
		}
		items, hidden := visible(list, names)
		writeJSON(w, 200, map[string]any{"items": items, "hidden": hidden})
		return nil
	}
	if len(list) == 0 {
		return errf(400, "there is nothing to put on the list")
	}
	what := orDefault(sinkName(in.Provider), in.Words)
	if in.Title == "" {
		in.Title = what
	}
	id := newID()
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO incidents(id,org_id,title,provider,words,note,opened_by,opened_at) VALUES(?,?,?,?,?,?,?,?)`, id, org.ID, in.Title, in.Provider, in.Words, in.Note, p.User.Email, now()); err != nil {
		return err
	}
	n := 0
	for _, x := range list {
		if _, err := tx.Exec(`INSERT INTO incident_items(id,incident_id,project_id,env_id,service_id,project,env,service,key,version,print) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			newID(), id, x.projID, x.envID, x.svcID, x.Project, x.Env, x.Service, x.Key, x.version, x.print); err != nil {
			return err
		}
		if x.print == printOld {
			continue
		}
		n++
		if _, err := tx.Exec(`UPDATE secrets SET flagged=? WHERE env_id=? AND service_id=? AND key=? AND version=? AND flagged=''`, flagText(in.Title), x.envID, x.svcID, x.Key, x.version); err != nil {
			return err
		}
	}
	ev := newEvent(p, org.ID, "", "incident.open", in.Title, plural(n, "variable has", "variables have")+" to be replaced"+map[bool]string{true: ". " + in.Note}[in.Note != ""])
	if err := a.writeEvent(tx, ev, nil); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	a.alert(ev)
	writeJSON(w, 201, map[string]any{"id": id, "variables": n})
	return nil
}

func flagText(title string) string { return "may have got out: " + title }

func (a *App) incidentFor(p *Principal, r *http.Request) (*Org, string, *incident, error) {
	org, role, err := a.orgAdmin(p, r)
	if err != nil {
		return nil, "", nil, err
	}
	l, err := a.incidents(`org_id=? AND id=?`, org.ID, r.PathValue("id"))
	if err != nil {
		return nil, "", nil, err
	}
	if len(l) == 0 {
		return nil, "", nil, errNotFound
	}
	return org, role, l[0], nil
}

func (a *App) handleIncidentGet(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, role, x, err := a.incidentFor(p, r)
	if err != nil {
		return err
	}
	vals, err := a.newValues()
	if err != nil {
		return err
	}
	items, err := a.incidentItems(x.ID, vals)
	if err != nil {
		return err
	}
	x.count(items)
	open := slices.DeleteFunc(slices.Clone(items), func(i *exposed) bool { return i.State == "done" })
	reads, names, err := a.sight(p, org, role)
	if err != nil {
		return err
	}
	if err := markSecret(open, vals, reads); err != nil {
		return err
	}
	items, hidden := visible(items, names)
	writeJSON(w, 200, map[string]any{"incident": x, "items": items, "hidden": hidden})
	return nil
}

// PATCH /incidents/{id} {skip: [ids], back: [ids]}: some of what a provider had is no secret.
func (a *App) handleIncidentItems(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, role, x, err := a.incidentFor(p, r)
	if err != nil {
		return err
	}
	var in struct{ Skip, Back []string }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	if len(in.Skip)+len(in.Back) == 0 || len(in.Skip)+len(in.Back) > 5000 {
		return errf(400, "name the variables")
	}
	vals, err := a.newValues()
	if err != nil {
		return err
	}
	items, err := a.incidentItems(x.ID, vals)
	if err != nil {
		return err
	}
	_, names, err := a.sight(p, org, role)
	if err != nil {
		return err
	}
	items, _ = visible(items, names)
	byID := map[string]*exposed{}
	for _, i := range items {
		byID[i.ID] = i
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var said []string
	set := func(ids []string, by, from, to string) error {
		for _, id := range ids {
			i := byID[id]
			if i == nil {
				return errNotFound
			}
			if _, err := tx.Exec(`UPDATE incident_items SET skipped_by=? WHERE id=?`, by, id); err != nil {
				return err
			}
			if _, err := tx.Exec(`UPDATE secrets SET flagged=? WHERE env_id=? AND service_id=? AND key=? AND version=? AND flagged=?`, to, i.envID, i.svcID, i.Key, i.version, from); err != nil {
				return err
			}
			said = append(said, i.Project+"/"+i.Env+" "+i.Key)
		}
		return nil
	}
	if err := set(in.Skip, p.User.Email, flagText(x.Title), ""); err != nil {
		return err
	}
	if err := set(in.Back, "", "", flagText(x.Title)); err != nil {
		return err
	}
	detail := fmt.Sprintf("%d don't matter, %d back on the list: ", len(in.Skip), len(in.Back)) + strings.Join(said, ", ")
	if err := a.writeEvent(tx, newEvent(p, org.ID, "", "incident.skip", x.Title, detail), nil); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

// Closing keeps the marks on what is still open: the variables stay in "Values to replace".
func (a *App) handleIncidentClose(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, _, x, err := a.incidentFor(p, r)
	if err != nil {
		return err
	}
	if x.ClosedAt > 0 {
		return errf(409, "%s closed this list already", x.ClosedBy)
	}
	vals, err := a.newValues()
	if err != nil {
		return err
	}
	items, err := a.incidentItems(x.ID, vals)
	if err != nil {
		return err
	}
	x.count(items)
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE incidents SET closed_by=?,closed_at=? WHERE id=?`, p.User.Email, now(), x.ID); err != nil {
		return err
	}
	ev := newEvent(p, org.ID, "", "incident.close", x.Title, fmt.Sprintf("%d replaced, %d don't matter, %d still open", x.Done, x.Skipped, x.Open))
	if err := a.writeEvent(tx, ev, nil); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	a.alert(ev)
	writeJSON(w, 200, map[string]any{"ok": true, "open": x.Open})
	return nil
}
