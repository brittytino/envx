package server

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/brittytino/envx/internal/vault"
)

// Going back in time. secret_versions has a row for every value a variable ever had and one without a value for every
// deletion, both since the first release, so the newest rows up to a moment are the scope as it was then.
//
// Rows only disappear in two ways: somebody forgets a variable's old values, or an organization doesn't keep replaced
// values for longer than so many days. Both leave the newest row of every variable, even if it only says "deleted".
// So a variable whose first row isn't version 1 has lost its past, and what it was before that row is unknown. envx
// says so and leaves such a variable alone instead of guessing.

func (a *App) routesRestore(mux *http.ServeMux) {
	ss := "/api/orgs/{org}/projects/{proj}/secrets"
	mux.HandleFunc("GET "+ss+"/deleted", a.api(true, a.handleSecretsDeleted))
	mux.HandleFunc("GET "+ss+"/timeline", a.api(true, a.handleSecretsTimeline))
	mux.HandleFunc("POST "+ss+"/restore", a.api(true, a.handleSecretsRestore))
	mux.HandleFunc("POST "+ss+"/forget", a.api(true, a.handleSecretsForget))
}

func moment(at int64) string {
	return time.Unix(at, 0).UTC().Format("2 January 2006 15:04:05") + " UTC"
}

// historyScope is scope for people who may see the past of a scope: the same people who may see its values.
func (a *App) historyScope(p *Principal, r *http.Request) (*scopeCtx, error) {
	q := r.URL.Query()
	sc, err := a.scope(p, r, q.Get("env"), q.Get("service"))
	if err != nil {
		return nil, err
	}
	if p.User == nil || !sc.acc.canRead(sc.env, sc.svcID) {
		return nil, errForbidden
	}
	return sc, nil
}

// GET /secrets/deleted?env=&service= lists deleted variables that can still be brought back with /secrets/rollback.
func (a *App) handleSecretsDeleted(w http.ResponseWriter, r *http.Request, p *Principal) error {
	sc, err := a.historyScope(p, r)
	if err != nil {
		return err
	}
	rows, err := a.db.Query(`SELECT d.key,d.by_user,d.at,
	    (SELECT MAX(v.version) FROM secret_versions v WHERE v.env_id=d.env_id AND v.service_id=d.service_id AND v.key=d.key AND v.value IS NOT NULL) AS last
	  FROM (SELECT key,MAX(version) AS version FROM secret_versions WHERE env_id=?1 AND service_id=?2 GROUP BY key) n
	  JOIN secret_versions d ON d.env_id=?1 AND d.service_id=?2 AND d.key=n.key AND d.version=n.version
	  WHERE d.value IS NULL AND last IS NOT NULL ORDER BY d.at DESC,d.key LIMIT 200`, sc.env.ID, sc.svcID)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var key, by string
		var at int64
		var last int
		if err := rows.Scan(&key, &by, &at, &last); err != nil {
			return err
		}
		out = append(out, map[string]any{"key": key, "version": last, "deleted_by": by, "deleted_at": at})
	}
	if err := rows.Err(); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"deleted": out})
	return nil
}

// GET /secrets/timeline?env=&service= lists the moments one can go back to. Everything written in one change has the
// same time, and going back to that time gives the state right after it.
func (a *App) handleSecretsTimeline(w http.ResponseWriter, r *http.Request, p *Principal) error {
	sc, err := a.historyScope(p, r)
	if err != nil {
		return err
	}
	_, since, err := a.lostPast(sc)
	if err != nil {
		return err
	}
	rows, err := a.db.Query(`SELECT at,GROUP_CONCAT(DISTINCT by_user),COUNT(DISTINCT key) FROM secret_versions WHERE env_id=? AND service_id=? GROUP BY at ORDER BY at DESC LIMIT 200`, sc.env.ID, sc.svcID)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var at int64
		var by string
		var n int
		if err := rows.Scan(&at, &by, &n); err != nil {
			return err
		}
		out = append(out, map[string]any{"at": at, "by": strings.ReplaceAll(by, ",", ", "), "changes": n})
	}
	if err := rows.Err(); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"moments": out, "since": since})
	return nil
}

// lostPast returns the variables whose older values are gone, with the time from which they are known, and the time
// from which everything in the scope is (0 = from the beginning).
func (a *App) lostPast(sc *scopeCtx) (map[string]int64, int64, error) {
	out, since := map[string]int64{}, int64(0)
	err := a.each(`SELECT f.key,'',f.at FROM (SELECT key,MIN(version) AS version FROM secret_versions WHERE env_id=?1 AND service_id=?2 GROUP BY key) n
	  JOIN secret_versions f ON f.env_id=?1 AND f.service_id=?2 AND f.key=n.key AND f.version=n.version WHERE f.version>1
	  UNION ALL SELECT s.key,'',s.updated_at FROM secrets s WHERE s.env_id=?1 AND s.service_id=?2 AND NOT EXISTS(SELECT 1 FROM secret_versions v WHERE v.env_id=?1 AND v.service_id=?2 AND v.key=s.key)`,
		[]any{sc.env.ID, sc.svcID}, func(k, _ string, at int) {
			out[k], since = int64(at), max(since, int64(at))
		})
	return out, since, err
}

type keyChange struct {
	Key    string `json:"key"`
	Action string `json:"action"` // add | change | remove
}

// goBack works out what has to change so that a scope is as it was at a moment.
func (a *App) goBack(sc *scopeCtx, at int64) (ch change, list []keyChange, same int, unknown []string, since int64, err error) {
	fail := func(err error) (change, []keyChange, int, []string, int64, error) {
		return change{}, nil, 0, nil, 0, err
	}
	dek, err := a.dek(sc.acc.Proj)
	if err != nil {
		return fail(err)
	}
	items, err := a.load(sc, false)
	if err != nil {
		return fail(err)
	}
	live := map[string]item{}
	for _, it := range items {
		live[it.Key] = it
	}
	lost, since, err := a.lostPast(sc)
	if err != nil {
		return fail(err)
	}
	rows, err := a.db.Query(`SELECT v.key,v.version,v.value FROM (SELECT key,MAX(version) AS version FROM secret_versions WHERE env_id=?1 AND service_id=?2 AND at<=?3 GROUP BY key) n
	  JOIN secret_versions v ON v.env_id=?1 AND v.service_id=?2 AND v.key=n.key AND v.version=n.version`, sc.env.ID, sc.svcID, at)
	if err != nil {
		return fail(err)
	}
	defer rows.Close()
	ch = change{Set: map[string]string{}, Exact: true, Back: at}
	list, unknown = []keyChange{}, []string{}
	seen := map[string]bool{} // existed then
	for rows.Next() {
		var key string
		var version int
		var enc []byte
		if err := rows.Scan(&key, &version, &enc); err != nil {
			return fail(err)
		}
		if enc == nil { // deleted by then
			continue
		}
		seen[key] = true
		cur, exists := live[key]
		if exists && cur.Version == version {
			same++
			continue
		}
		pt, err := vault.Open(dek, enc, aad(sc.acc.Proj.ID, sc.env.ID, sc.svcID, key))
		if err != nil {
			return fail(fmt.Errorf("decrypt version %d of %s: %w", version, key, err))
		}
		switch {
		case !exists:
			list = append(list, keyChange{key, "add"})
		case cur.Value != string(pt):
			list = append(list, keyChange{key, "change"})
		default:
			same++
			continue
		}
		ch.Set[key] = string(pt)
	}
	if err := rows.Err(); err != nil {
		return fail(err)
	}
	for key, from := range lost {
		if at < from {
			unknown = append(unknown, key)
		}
	}
	for key := range live {
		if !seen[key] && at >= lost[key] {
			list = append(list, keyChange{key, "remove"})
			ch.Delete = append(ch.Delete, key)
		}
	}
	sort.Strings(unknown)
	sort.Strings(ch.Delete)
	sort.Slice(list, func(i, j int) bool { return list[i].Key < list[j].Key })
	return ch, list, same, unknown, since, nil
}

// POST /secrets/restore {env, service, at, dry_run} brings one scope back to how it was. It is an ordinary change:
// approval, audit, GitHub sync and webhooks all apply, and it can itself be undone.
func (a *App) handleSecretsRestore(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Env, Service, Note string
		At                 int64
		DryRun             bool `json:"dry_run"`
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	sc, err := a.proposeScope(p, r, in.Env, in.Service)
	if err != nil {
		return err
	}
	if !sc.acc.canRead(sc.env, sc.svcID) { // old values would end up in a request its author can read
		return errf(403, "you don't have access to the %s environment", sc.env.Slug)
	}
	if in.At <= 0 || in.At > now() {
		return errf(400, "choose a moment in the past (at, in unix seconds)")
	}
	ch, list, same, unknown, since, err := a.goBack(sc, in.At)
	if err != nil {
		return err
	}
	if in.DryRun {
		writeJSON(w, 200, map[string]any{"at": in.At, "changes": list, "same": same, "unknown": unknown, "since": since})
		return nil
	}
	ch.Note = orDefault(clip(in.Note, 400), "Back to how it was on "+moment(in.At))
	return a.commit(w, p, sc, ch, "secrets.restore")
}

// POST /secrets/forget {env, service, key} removes every value a variable had before, for example one that leaked.
// The live value stays, and so does the note that a deleted variable was deleted. Requests that brought such a value
// are cleaned too. Copies of the database made earlier still have it.
func (a *App) handleSecretsForget(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct{ Env, Service, Key string }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	sc, err := a.scope(p, r, in.Env, in.Service)
	if err != nil {
		return err
	}
	if p.User == nil || !sc.acc.canManage(sc.env) {
		return errf(403, "only an admin of this project whose role covers %s can remove old values", sc.env.Slug)
	}
	if sc.acc.Org.needsApproval(sc.env) && !sc.acc.canWeaken() {
		return errf(403, "changes to %s need a second person, so only an owner of the organization can remove its history", sc.env.Slug)
	}
	dek, err := a.dek(sc.acc.Proj)
	if err != nil {
		return err
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := lockScope(tx, sc); err != nil {
		return err
	}
	var newest sql.NullInt64
	if err := tx.QueryRow(`SELECT MAX(version) FROM secret_versions WHERE env_id=? AND service_id=? AND key=?`, sc.env.ID, sc.svcID, in.Key).Scan(&newest); err != nil {
		return err
	}
	if !newest.Valid {
		return errf(404, "%s not found", clip(in.Key, 60))
	}
	res, err := tx.Exec(`DELETE FROM secret_versions WHERE env_id=? AND service_id=? AND key=? AND version<?`, sc.env.ID, sc.svcID, in.Key, newest.Int64)
	if err != nil {
		return err
	}
	removed, _ := res.RowsAffected()
	cleaned, err := forgetInRequests(tx, sc, dek, in.Key)
	if err != nil {
		return err
	}
	var ev *event
	if removed > 0 || cleaned > 0 {
		detail := fmt.Sprintf("%s: %d old version(s)", in.Key, removed)
		if cleaned > 0 {
			detail += fmt.Sprintf(", also from %d closed change request(s)", cleaned)
		}
		ev = newEvent(p, sc.acc.Org.ID, sc.acc.Proj.ID, "secrets.forget", scopeLabel(sc), detail)
		if err := a.writeEvent(tx, ev, nil); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if ev != nil {
		a.alert(ev)
	}
	writeJSON(w, 200, map[string]any{"removed": removed})
	return nil
}

// forgetInRequests takes a variable's value out of change requests that were already decided.
func forgetInRequests(tx *sql.Tx, sc *scopeCtx, dek []byte, key string) (n int, err error) {
	rows, err := tx.Query(`SELECT id,payload FROM change_requests WHERE project_id=? AND env_id=? AND service_id=? AND status<>'pending' AND length(payload)>0`, sc.acc.Proj.ID, sc.env.ID, sc.svcID)
	if err != nil {
		return 0, err
	}
	next := map[string][]byte{}
	for rows.Next() {
		var id string
		var enc []byte
		if err := rows.Scan(&id, &enc); err != nil {
			rows.Close()
			return 0, err
		}
		pt, err := vault.Open(dek, enc, payloadAAD(id))
		if err != nil {
			rows.Close()
			return 0, err
		}
		var ch change
		if err := json.Unmarshal(pt, &ch); err != nil {
			rows.Close()
			return 0, err
		}
		if _, has := ch.Set[key]; !has {
			continue
		}
		delete(ch.Set, key)
		b, _ := json.Marshal(ch)
		if next[id], err = vault.Seal(dek, b, payloadAAD(id)); err != nil {
			rows.Close()
			return 0, err
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for id, enc := range next {
		if _, err := tx.Exec(`UPDATE change_requests SET payload=? WHERE id=?`, enc, id); err != nil {
			return 0, err
		}
	}
	return len(next), nil
}

// ---------- not keeping old values for ever ----------

const trimBatch = 1000

// trimHistory applies the rule history_days: values that were replaced longer ago than that are removed, also in the
// trash. What was in use at any time within the last history_days days stays, so going back that far works fully.
func (a *App) trimHistory() error {
	days := map[string]int{}
	if err := a.each(`SELECT id,policy FROM orgs WHERE policy LIKE '%history_days%'`, nil, func(id, pol string, _ int) {
		if p := parsePolicy(pol); p.HistoryDays > 0 {
			days[id] = p.HistoryDays
		}
	}); err != nil {
		return err
	}
	for org, d := range days {
		cut := now() - int64(d)*86400
		var projects []string
		if err := a.each(`SELECT id,'' FROM projects WHERE org_id=?`, []any{org}, func(id, _ string, _ int) { projects = append(projects, id) }); err != nil {
			return err
		}
		for _, id := range projects {
			if err := a.trimProject(id, cut); err != nil {
				return err
			}
		}
		// decided change requests hold the values they brought
		for {
			res, err := a.db.Exec(`UPDATE change_requests SET payload=X'' WHERE id IN (SELECT c.id FROM change_requests c JOIN projects p ON p.id=c.project_id
			  WHERE p.org_id=? AND c.status<>'pending' AND c.reviewed_at<? AND length(c.payload)>0 LIMIT ?)`, org, cut, trimBatch)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n < trimBatch {
				break
			}
			if !a.pause() {
				return nil
			}
		}
	}
	return nil
}

// trimProject walks through a project's versions by id. Finding old ones only reads; the write lock is taken for each
// batch of deletions and no longer.
func (a *App) trimProject(projID string, cut int64) error {
	last := int64(0)
	for {
		rows, err := a.db.Query(`SELECT v.id,EXISTS(SELECT 1 FROM secret_versions n WHERE n.env_id=v.env_id AND n.service_id=v.service_id AND n.key=v.key AND n.version>v.version AND n.at<?)
		  FROM secret_versions v WHERE v.project_id=? AND v.id>? AND v.at<? ORDER BY v.id LIMIT ?`, cut, projID, last, cut, trimBatch)
		if err != nil {
			return err
		}
		var old []any
		n := 0
		for rows.Next() {
			var replaced bool
			if err := rows.Scan(&last, &replaced); err != nil {
				rows.Close()
				return err
			}
			if n++; replaced {
				old = append(old, last)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(old) > 0 {
			if _, err := a.db.Exec(`DELETE FROM secret_versions WHERE id IN (?`+strings.Repeat(",?", len(old)-1)+`)`, old...); err != nil {
				return err
			}
			if !a.pause() {
				return nil
			}
		}
		if n < trimBatch {
			return nil
		}
	}
}
