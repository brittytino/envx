package server

import (
	"fmt"
	"log"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/brittytino/envx/internal/dotenv"
	"github.com/brittytino/envx/internal/vault"
)

// A developer's own values: "my DATABASE_URL points at my laptop", without touching the team's.
//
// They exist in one environment only, the one for local work (homeEnv), and only for the person who set them. Service
// tokens, GitHub sync, promoting, comparing and other people never see them, because the only place that applies them
// is the export for a signed-in person.
//
// An own value stands in for exactly the value it was set on, and then everything resolves as usual:
//
//	own value for the service  >  the service's value  >  own value for shared  >  the shared value
//
// So an own value for a shared variable also applies in every service that inherits the shared one. A service with a
// value of its own keeps it, just as it does when the team changes the shared value; to replace it there, set an own
// value on that service. ${REFERENCES} are filled in afterwards and pick up own values too: with HOST=localhost as
// your own, the team's URL=pg://${HOST} becomes pg://localhost for you.

const maxOwn = 500 // per person and project; they are meant for a handful

func personalAAD(userID, projID, envID, svcID, key string) []byte {
	return []byte("personal|" + projID + "|" + envID + "|" + svcID + "|" + userID + "|" + key)
}

func (a *App) routesPersonal(mux *http.ServeMux) {
	ss := "/api/orgs/{org}/projects/{proj}/secrets"
	mux.HandleFunc("GET "+ss+"/personal", a.api(true, a.handlePersonalGet))
	mux.HandleFunc("PUT "+ss+"/personal", a.api(true, a.handlePersonalPut))
}

// homeEnv is the environment for local work: the first one that needs no approval and isn't main. nil = none is.
// The organization's rule counts, not a temporary exception for one person.
func (a *App) homeEnv(acc *Access) (*Env, error) {
	envs, err := a.projectEnvs(acc.Proj.ID)
	if err != nil {
		return nil, err
	}
	for _, e := range envs {
		if e.Slug != "main" && e.Slug != "production" && !acc.Org.needsApproval(e) {
			return e, nil
		}
	}
	return nil, nil
}

// noOwn says why own values don't work in an environment, or "" if they do.
func (a *App) noOwn(acc *Access, e *Env) (string, error) {
	if acc.Org.Policy.NoPersonal {
		return acc.Org.Name + " has turned off own values: everybody works with the team's.", nil
	}
	home, err := a.homeEnv(acc)
	switch {
	case err != nil:
		return "", err
	case home == nil:
		return "Own values are for local work. Every environment here is main or needs approval.", nil
	case home.ID != e.ID:
		return fmt.Sprintf("Own values are for local work, so they only exist in %s.", home.Slug), nil
	}
	return "", nil
}

// ownValues returns a person's own values in one environment, by service id and name.
func (a *App) ownValues(userID string, acc *Access, envID string) (map[string]map[string]string, error) {
	rows, err := a.db.Query(`SELECT service_id,key,value FROM personal_values WHERE user_id=? AND env_id=?`, userID, envID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[string]string{}
	var dek []byte
	for rows.Next() {
		var svc, key string
		var enc []byte
		if err := rows.Scan(&svc, &key, &enc); err != nil {
			return nil, err
		}
		if dek == nil {
			if dek, err = a.dek(acc.Proj); err != nil {
				return nil, err
			}
		}
		pt, err := vault.Open(dek, enc, personalAAD(userID, acc.Proj.ID, envID, svc, key))
		if err != nil {
			log.Printf("decrypt own value of %s: %v", key, err)
			return nil, errf(500, "your own value for %s can't be decrypted. Delete it and set it again", clip(key, 60))
		}
		if out[svc] == nil {
			out[svc] = map[string]string{}
		}
		out[svc][key] = string(pt)
	}
	return out, rows.Err()
}

// ownFor returns the own values that count for the caller in this environment right now. The caller has checked that
// they may read it.
func (a *App) ownFor(p *Principal, sc *scopeCtx) (map[string]map[string]string, error) {
	if p.User == nil {
		return nil, nil
	}
	own, err := a.ownValues(p.User.ID, sc.acc, sc.env.ID)
	if err != nil || len(own) == 0 {
		return nil, err
	}
	if why, err := a.noOwn(sc.acc, sc.env); err != nil || why != "" {
		return nil, err
	}
	return own, nil
}

// layOver puts own values into m, the resolved values of a scope, and returns the names it touched.
func layOver(m map[string]string, items []item, own map[string]map[string]string, svcID string) []string {
	names := []string{}
	theirs := map[string]bool{} // the service has its own value, so the shared one doesn't matter here
	for _, it := range items {
		theirs[it.Key] = it.Scope != "shared"
	}
	for k, v := range own[""] {
		if _, closer := own[svcID][k]; !theirs[k] && (svcID == "" || !closer) {
			m[k], names = v, append(names, k)
		}
	}
	if svcID != "" {
		for k, v := range own[svcID] {
			m[k], names = v, append(names, k)
		}
	}
	sort.Strings(names)
	return names
}

// GET /secrets/personal?env=&service= shows the caller's own values set on exactly this scope. shared tells whether
// the team has a value for the same name here, which the own one stands in for. With resolved=1 it also lists own
// values for shared that apply in the service. It isn't logged as a look at the team's variables, because it isn't one.
func (a *App) handlePersonalGet(w http.ResponseWriter, r *http.Request, p *Principal) error {
	q := r.URL.Query()
	sc, err := a.scope(p, r, q.Get("env"), q.Get("service"))
	if err != nil {
		return err
	}
	if p.User == nil {
		return errForbidden
	}
	if !sc.acc.canRead(sc.env, sc.svcID) {
		return errf(403, "you don't have access to the %s environment", sc.env.Slug)
	}
	why, err := a.noOwn(sc.acc, sc.env)
	if err != nil {
		return err
	}
	type row struct {
		Key       string `json:"key"`
		Value     string `json:"value"`
		UpdatedAt int64  `json:"updated_at"`
		Shared    bool   `json:"shared"`
		Scope     string `json:"scope"` // "shared" or the service it was set on
	}
	out, ignored := []row{}, 0
	own, err := a.ownValues(p.User.ID, sc.acc, sc.env.ID)
	if err != nil {
		return err
	}
	if why != "" { // still there, and back in force when the rule changes, but not in use now
		for _, m := range own {
			ignored += len(m)
		}
		writeJSON(w, 200, map[string]any{"allowed": false, "why": why, "values": out, "ignored": ignored})
		return nil
	}
	at := map[string]int64{}
	if err := a.each(`SELECT service_id,key,updated_at FROM personal_values WHERE user_id=? AND env_id=?`, []any{p.User.ID, sc.env.ID}, func(svc, k string, n int) { at[svc+"|"+k] = int64(n) }); err != nil {
		return err
	}
	team := map[string]string{} // name -> scope
	if err := a.each(`SELECT key,service_id FROM secrets WHERE env_id=? AND service_id IN (?,'')`, []any{sc.env.ID, sc.svcID}, func(k, svc string, _ int) {
		if cur, ok := team[k]; !ok || cur == "" {
			team[k] = svc
		}
	}); err != nil {
		return err
	}
	add := func(svc, scope string) {
		for k, v := range own[svc] {
			_, has := team[k]
			out = append(out, row{k, v, at[svc+"|"+k], has, scope})
		}
	}
	add(sc.svcID, orDefault(sc.svcRaw, "shared"))
	if q.Get("resolved") == "1" && sc.svcID != "" {
		for k := range own[""] {
			if _, closer := own[sc.svcID][k]; closer || team[k] != "" {
				delete(own[""], k)
			}
		}
		add("", "shared")
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	writeJSON(w, 200, map[string]any{"allowed": true, "why": "", "values": out, "ignored": 0})
	return nil
}

// PUT /secrets/personal {env, service, set, delete}. Taking own values away always works, also where they no longer count.
func (a *App) handlePersonalPut(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Env, Service string
		Set          map[string]string
		Delete       []string
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	sc, err := a.scope(p, r, in.Env, in.Service)
	if err != nil {
		return err
	}
	if p.User == nil {
		return errForbidden
	}
	if !sc.acc.canRead(sc.env, sc.svcID) {
		return errf(403, "you don't have access to the %s environment", sc.env.Slug)
	}
	if err := validateChange(in.Set, in.Delete); err != nil {
		return err
	}
	if len(in.Set) > 0 {
		if why, err := a.noOwn(sc.acc, sc.env); err != nil {
			return err
		} else if why != "" {
			return &apiErr{code: 403, why: "no_personal", msg: why}
		}
	}
	for k := range in.Set { // somebody at your keyboard for a minute, or a stolen token, shouldn't get to run code later
		if dotenv.Loader(k) && !sc.acc.atLeast("admin") {
			return errf(403, "%s changes how programs start, so only an admin of this project can set it", k)
		}
	}
	dek, err := a.dek(sc.acc.Proj)
	if err != nil {
		return err
	}
	keys := make([]string, 0, len(in.Set))
	for k := range in.Set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := lockScope(tx, sc); err != nil {
		return err
	}
	for _, k := range keys {
		enc, err := vault.Seal(dek, []byte(in.Set[k]), personalAAD(p.User.ID, sc.acc.Proj.ID, sc.env.ID, sc.svcID, k))
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO personal_values(user_id,project_id,env_id,service_id,key,value,updated_at) VALUES(?,?,?,?,?,?,?)
		  ON CONFLICT DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`, p.User.ID, sc.acc.Proj.ID, sc.env.ID, sc.svcID, k, enc, now()); err != nil {
			return err
		}
	}
	gone := []string{}
	for _, k := range in.Delete {
		if _, both := in.Set[k]; both {
			continue
		}
		res, err := tx.Exec(`DELETE FROM personal_values WHERE user_id=? AND env_id=? AND service_id=? AND key=?`, p.User.ID, sc.env.ID, sc.svcID, k)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			gone = append(gone, k)
		}
	}
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM personal_values WHERE project_id=? AND user_id=?`, sc.acc.Proj.ID, p.User.ID).Scan(&n); err != nil {
		return err
	}
	if n > maxOwn && len(keys) > 0 {
		return errf(400, "you can have at most %d own values in a project", maxOwn)
	}
	if len(keys)+len(gone) > 0 {
		var what []string
		if len(keys) > 0 {
			what = append(what, "set "+strings.Join(keys, ", "))
		}
		if len(gone) > 0 {
			what = append(what, "removed "+strings.Join(gone, ", "))
		}
		if err := a.writeEvent(tx, newEvent(p, sc.acc.Org.ID, sc.acc.Proj.ID, "secrets.personal", scopeLabel(sc), "own values only: "+strings.Join(what, "; ")), nil); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"set": len(keys), "deleted": len(gone)})
	return nil
}

// ---------- own values must not reach the team by accident ----------

// leaveOwn takes the caller's own values out of a change to the team's. `envx pull` puts them into the .env file, so
// the next `envx push` of that file would hand them to everybody, or write a laptop's address into stage. The server
// can't see where a value comes from, so by default it leaves out every one that is, letter for letter, what the
// caller's own pull gives: an own value, or a team value that came out differently because it refers to one.
//
//	mode ""       as described; in the web app, where people type values for the team, it means "write"
//	mode "skip"   also leave out own variables whose value was edited in the file (what a push should send)
//	mode "write"  write everything: somebody wants to give their own value to the team
//
// file says that the values come from a file, also in the web app. The names come back as "personal" in the answer.
func (a *App) leaveOwn(p *Principal, sc *scopeCtx, ch *change, mode string, file bool) error {
	if mode != "" && mode != "skip" && mode != "write" {
		return errf(400, `personal must be "skip" or "write"`)
	}
	if p.User == nil || mode == "write" || len(ch.Set) == 0 || p.blind(sc.acc.Org) { // a blind app never saw them
		return nil
	}
	if mode == "" && p.Tok.Kind == "session" && !file {
		return nil
	}
	// in any environment: a file pulled from dev may be pushed to stage
	var envs []string
	if err := a.each(`SELECT DISTINCT env_id,'' FROM personal_values WHERE project_id=? AND user_id=?`, []any{sc.acc.Proj.ID, p.User.ID}, func(id, _ string, _ int) { envs = append(envs, id) }); err != nil || len(envs) == 0 {
		return err
	}
	mine, theirs, skip := pairs{}, pairs{}, map[string]bool{}
	all, err := a.projectEnvs(sc.acc.Proj.ID)
	if err != nil {
		return err
	}
	for _, id := range envs {
		own, err := a.ownValues(p.User.ID, sc.acc, id)
		if err != nil {
			return err
		}
		for svc, m := range own {
			for k, v := range m {
				mine.add(k, v)
				if mode == "skip" && id == sc.env.ID && (svc == "" || svc == sc.svcID) {
					skip[k] = true
				}
			}
		}
		i := slices.IndexFunc(all, func(e *Env) bool { return e.ID == id })
		if i < 0 || !sc.acc.canRead(all[i], "") {
			continue // comparing with the team's values would confirm a guess at them
		}
		for svc, name := range a.serviceNames(sc.acc.Proj.ID) {
			items, err := a.load(&scopeCtx{sc.acc, all[i], svc, name}, true)
			if err != nil {
				return err
			}
			m := itemMap(items)
			if svc == sc.svcID { // promoting a team value to the next environment is fine even if one's own is the same
				for k, v := range m {
					theirs.add(k, v)
				}
				for k, v := range expandRefs(m) {
					theirs.add(k, v)
				}
			}
			layOver(m, items, own, svc)
			for k, v := range expandRefs(m) {
				mine.add(k, v)
			}
		}
	}
	for k, v := range ch.Set {
		if skip[k] || (mine[k][v] && !theirs[k][v]) {
			ch.own = append(ch.own, k)
		}
	}
	if len(ch.own) == 0 {
		return nil
	}
	sort.Strings(ch.own)
	set := make(map[string]string, len(ch.Set)) // the request's own map stays as it was sent
	for k, v := range ch.Set {
		if !slices.Contains(ch.own, k) {
			set[k] = v
		}
	}
	ch.Set, ch.Keep = set, append(ch.Keep, ch.own...) // and "delete everything else" doesn't mean the team's value
	return nil
}

// pairs is a set of names with values.
type pairs map[string]map[string]bool

func (p pairs) add(k, v string) {
	if p[k] == nil {
		p[k] = map[string]bool{}
	}
	p[k][v] = true
}
