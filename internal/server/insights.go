package server

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/brittytino/envx/internal/vault"
)

// What the organization looks like: usage, a security checklist, and reminders. Usage comes from small daily
// counters, so the page stays quick however long the audit log gets.

func (a *App) routesInsights(mux *http.ServeMux) {
	const o = "/api/orgs/{org}"
	mux.HandleFunc("GET "+o+"/insights", a.api(true, a.handleInsights))
	mux.HandleFunc("GET "+o+"/due", a.api(true, a.handleDue))
	mux.HandleFunc("GET "+o+"/activity", a.api(true, a.handleActivity))
}

const day = int64(86400)

type dayUse struct {
	Day     int64 `json:"day"` // start of the day, UTC
	Human   int   `json:"human"`
	Machine int   `json:"machine"`
	Changes int   `json:"changes"`
}

type projectUse struct {
	Slug       string `json:"slug"`
	Name       string `json:"name"`
	Variables  int    `json:"variables"`
	Human      int    `json:"human"`
	Machine    int    `json:"machine"`
	Changes    int    `json:"changes"`
	LastRead   int64  `json:"last_read"`
	LastChange int64  `json:"last_change"`
}

func (a *App) handleInsights(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if days != 7 && days != 90 {
		days = 30
	}
	out := map[string]any{"days": days}
	today := now() / day
	from := today - int64(days) + 1
	daily := make([]dayUse, days)
	for i := range daily {
		daily[i].Day = (from + int64(i)) * day
	}
	projects, by, err := a.projectUse(org)
	if err != nil {
		return err
	}
	var reads, prevReads, changes, prevChanges int
	rows, err := a.db.Query(`SELECT day,project_id,kind='change',who='machine',SUM(n) FROM usage_daily WHERE org_id=? AND day>=? AND day<=? GROUP BY 1,2,3,4`, org.ID, from-int64(days), today)
	if err != nil {
		return err
	}
	for rows.Next() {
		var d int64
		var pid string
		var change, machine bool
		var n int
		if err := rows.Scan(&d, &pid, &change, &machine, &n); err != nil {
			rows.Close()
			return err
		}
		if d < from {
			if change {
				prevChanges += n
			} else {
				prevReads += n
			}
			continue
		}
		u, pr := &daily[d-from], by[pid]
		if pr == nil {
			pr = &projectUse{} // deleted meanwhile: still part of the totals
		}
		switch {
		case change:
			u.Changes, pr.Changes, changes = u.Changes+n, pr.Changes+n, changes+n
		case machine:
			u.Machine, pr.Machine, reads = u.Machine+n, pr.Machine+n, reads+n
		default:
			u.Human, pr.Human, reads = u.Human+n, pr.Human+n, reads+n
		}
	}
	rows.Close()
	sort.SliceStable(projects, func(i, j int) bool {
		x, y := projects[i], projects[j]
		return x.Human+x.Machine+x.Changes > y.Human+y.Machine+y.Changes
	})
	out["daily"], out["projects"] = daily, projects

	people, err := a.people(org)
	if err != nil {
		return err
	}
	active, variables := 0, 0
	for _, m := range people {
		if m.LastActive >= from*day && !m.Disabled {
			active++
		}
	}
	for _, pr := range projects {
		variables += pr.Variables
	}
	who := []map[string]any{}
	if err := a.each(`SELECT actor,'',COUNT(*) FROM audit WHERE org_id=? AND reads=0 AND at>=? AND action IN ('secrets.update','secrets.import','secrets.rollback','secrets.restore') GROUP BY actor ORDER BY 3 DESC LIMIT 8`,
		[]any{org.ID, from * day}, func(actor, _ string, n int) {
			who = append(who, map[string]any{"actor": actor, "changes": n})
		}); err != nil {
		return err
	}
	out["people"] = who
	toks, err := a.serviceTokens(org, `1`)
	if err != nil {
		return err
	}
	out["totals"] = map[string]any{"projects": len(projects), "variables": variables, "people": len(people), "active_people": active, "tokens": len(toks),
		"reads": reads, "reads_before": prevReads, "changes": changes, "changes_before": prevChanges}
	checks, err := a.checkup(org, people, toks, projects)
	if err != nil {
		return err
	}
	out["checks"] = checks
	writeJSON(w, 200, out)
	return nil
}

func (a *App) projectUse(org *Org) ([]*projectUse, map[string]*projectUse, error) {
	list, by := []*projectUse{}, map[string]*projectUse{}
	rows, err := a.db.Query(`SELECT id,slug,name FROM projects WHERE org_id=? AND deleted_at=0 ORDER BY name`, org.ID)
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		var id string
		p := &projectUse{}
		rows.Scan(&id, &p.Slug, &p.Name)
		list, by[id] = append(list, p), p
	}
	rows.Close()
	err = a.each(`SELECT s.project_id,CAST(MAX(s.updated_at) AS TEXT),COUNT(*) FROM secrets s JOIN projects p ON p.id=s.project_id JOIN environments e ON e.id=s.env_id
	  LEFT JOIN services v ON v.id=s.service_id WHERE p.org_id=? AND p.deleted_at=0 AND e.deleted_at=0 AND COALESCE(v.deleted_at,0)=0 GROUP BY 1`, []any{org.ID}, func(id, at string, n int) {
		if p := by[id]; p != nil {
			p.Variables = n
			p.LastChange, _ = strconv.ParseInt(at, 10, 64)
		}
	})
	if err != nil {
		return nil, nil, err
	}
	return list, by, a.each(`SELECT e.project_id,CAST(MAX(r.last_at) AS TEXT) FROM reads r JOIN environments e ON e.id=r.env_id JOIN projects p ON p.id=e.project_id WHERE p.org_id=? GROUP BY 1`, []any{org.ID}, func(id, at string, _ int) {
		if p := by[id]; p != nil {
			p.LastRead, _ = strconv.ParseInt(at, 10, 64)
		}
	})
}

// ---------- the security checklist ----------

// check is one line of the checklist. Items name what fails, never a value.
type check struct {
	ID    string   `json:"id"`
	OK    bool     `json:"ok"`
	Level string   `json:"level"` // high | medium | low
	Title string   `json:"title"` // what is wrong, or what is fine
	Text  string   `json:"text"`  // why it matters and what to do
	Count int      `json:"count"`
	Items []string `json:"items"`
}

const (
	idleAfter = 90 * day
	maxItems  = 50
)

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func (a *App) checkup(org *Org, people []*person, toks []*tokenRow, projects []*projectUse) ([]*check, error) {
	out := []*check{}
	add := func(id, level, good, bad, text string, items []string) {
		c := &check{ID: id, OK: len(items) == 0, Level: level, Title: good, Text: text, Count: len(items), Items: []string{}}
		if !c.OK {
			c.Title = bad
			c.Items = items[:min(len(items), maxItems)]
		}
		out = append(out, c)
	}
	n := now()
	var err error
	collect := func(q string, args ...any) (items []string) {
		if err == nil {
			err = a.each(q, args, func(x, y string, _ int) { items = append(items, strings.TrimSpace(x+" "+y)) })
		}
		return
	}

	if !org.Personal {
		var no2fa, idle []string
		owners, admins2fa := 0, true
		for _, m := range people {
			if m.Disabled {
				continue
			}
			if m.Role == "owner" {
				owners++
			}
			if !m.TwoFactor && !(len(m.SignIn) == 1 && m.SignIn[0] == "sso") {
				no2fa = append(no2fa, m.Email)
				admins2fa = admins2fa && rank[m.Role] < rank["admin"]
			}
			if m.Joined < n-idleAfter && m.LastActive < n-idleAfter {
				idle = append(idle, m.Email)
			}
		}
		add("two_factor", map[bool]string{true: "medium", false: "high"}[admins2fa], "Everybody uses two-factor", plural(len(no2fa), "person has no two-factor", "people have no two-factor"),
			"A stolen password is enough to sign in as them. You can require two-factor for everyone under Rules.", no2fa)
		var solo []string
		if owners == 1 && len(people) > 1 {
			solo = []string{"Only one owner"}
		}
		add("owners", "medium", "More than one owner", "There is only one owner", "If that person loses their account, nobody can manage owners or loosen protected environments. Make a second person owner.", solo)
		add("idle_people", "low", "Everybody was active in the last 90 days", plural(len(idle), "person hasn't been active for 90 days", "people haven't been active for 90 days"),
			"They still have access. Remove them if they don't need it.", idle)
	}

	issue := map[string][]string{}
	for _, t := range toks {
		for _, i := range t.Issues {
			issue[i] = append(issue[i], t.Project+": "+t.Name)
		}
	}
	add("token_owner", "high", "Every token has somebody who answers for it", plural(len(issue["owner_left"]), "token belongs to somebody who left", "tokens belong to people who left"),
		"They may still have a copy. Create a new token, replace it where it is used, then revoke this one.", issue["owner_left"])
	add("token_expiry", "medium", "Every token expires", plural(len(issue["no_expiry"]), "token never expires", "tokens never expire"),
		"A leaked token works until somebody notices. Give tokens an end date, or let CI sign in without one.", issue["no_expiry"])
	add("token_expiring", "medium", "No token expires in the next 14 days", plural(len(issue["expiring"]), "token expires within 14 days", "tokens expire within 14 days"),
		"Whatever uses it stops getting variables that day.", issue["expiring"])
	add("token_unused", "low", "Every token is in use", plural(len(issue["unused"]), "token isn't used", "tokens aren't used"), "Revoke what nobody needs.", issue["unused"])

	due, err2 := a.dueValues(org)
	if err2 != nil {
		return nil, err2
	}
	var flagged, late []string
	for _, d := range due {
		label := d.Project + "/" + d.Env + ": " + d.Key
		if d.Why != "" {
			flagged = append(flagged, label)
		} else if d.DueAt <= n {
			late = append(late, label)
		}
	}
	add("flagged", "high", "No value is marked for replacement", plural(len(flagged), "value should be replaced now", "values should be replaced now"), "Somebody who left knows them, or they were marked by hand. Create new ones at the provider and save them here.", flagged)
	add("rotation", "medium", "No value is overdue", plural(len(late), "value is overdue for replacement", "values are overdue for replacement"), "They are older than the limit set for them.", late)

	add("main_open", "medium", "Only admins can change main", "Members can change main directly", "One wrong save reaches production. Limit writing to admins, or ask for a second person.",
		collect(`SELECT p.slug,e.slug FROM environments e JOIN projects p ON p.id=e.project_id WHERE p.org_id=? AND p.deleted_at=0 AND e.deleted_at=0 AND e.slug IN ('main','production') AND e.write_role IN ('viewer','member') AND e.approval=0 AND ?=0 ORDER BY 1`, org.ID, org.Policy.MainApproval))
	add("missing", "medium", "Main has everything stage has", "Main is missing variables that stage has", "The next deploy may fail. Open the project and use Promote.",
		collect(`SELECT p.slug||':',GROUP_CONCAT(s.key,', ') FROM secrets s JOIN environments e ON e.id=s.env_id AND e.slug='stage' AND e.deleted_at=0 JOIN projects p ON p.id=e.project_id AND p.deleted_at=0
		    JOIN environments m ON m.project_id=p.id AND m.slug='main' AND m.deleted_at=0 LEFT JOIN services v ON v.id=s.service_id
		  WHERE p.org_id=? AND COALESCE(v.deleted_at,0)=0 AND NOT EXISTS(SELECT 1 FROM secrets x WHERE x.env_id=m.id AND x.key=s.key AND x.service_id IN (s.service_id,'')) GROUP BY p.id ORDER BY 1`, org.ID))
	same, err2 := a.sharedWithMain(org)
	if err2 != nil {
		return nil, err2
	}
	add("same_value", "high", "No password or key is shared between main and another environment", plural(len(same), "secret is the same in main and elsewhere", "secrets are the same in main and elsewhere"),
		"Whoever can open dev or stage also has the production value. Use a different one in each environment.", same)
	add("stale", "low", "Every project is in use", "Some projects haven't been read for 90 days", "Move what nobody needs to the trash. It can be restored for 30 days.", func() (items []string) {
		for _, pr := range projects {
			if pr.Variables > 0 && pr.LastRead < n-idleAfter && pr.LastChange < n-idleAfter {
				items = append(items, pr.Slug)
			}
		}
		return
	}())
	add("delivery", "medium", "Everything envx sends elsewhere arrives", "A sync to GitHub or a hosting provider, or a webhook, is failing", "The other side may have old values. Open Integrations to see the error.",
		append(collect(`SELECT p.slug||': GitHub',e.slug FROM sync_targets t JOIN projects p ON p.id=t.project_id JOIN environments e ON e.id=t.env_id WHERE p.org_id=? AND p.deleted_at=0 AND e.deleted_at=0 AND t.last_status LIKE 'error%'`, org.ID),
			append(append(collect(`SELECT p.slug||': '||h.label,e.slug FROM hosting_targets t JOIN hosting h ON h.id=t.hosting_id JOIN projects p ON p.id=t.project_id JOIN environments e ON e.id=t.env_id WHERE p.org_id=? AND p.deleted_at=0 AND e.deleted_at=0 AND t.last_status LIKE 'error%'`, org.ID),
				collect(`SELECT p.slug||': webhook',w.host FROM webhooks w JOIN projects p ON p.id=w.project_id WHERE p.org_id=? AND p.deleted_at=0 AND w.last_status LIKE 'error%'`, org.ID)...),
				collect(`SELECT 'Organization webhook:',host FROM org_hooks WHERE org_id=? AND last_status LIKE 'error%'`, org.ID)...)...))
	sort.SliceStable(out, func(i, j int) bool { return weight(out[i]) > weight(out[j]) })
	return out, err
}

func weight(c *check) int {
	if c.OK {
		return 0
	}
	return map[string]int{"high": 3, "medium": 2, "low": 1}[c.Level]
}

// secretLike picks the names that usually hold something worth stealing. Same LOG_LEVEL everywhere is fine.
const secretLike = `(m.key LIKE '%SECRET%' OR m.key LIKE '%PASSWORD%' OR m.key LIKE '%PASSWD%' OR m.key LIKE '%TOKEN%' OR m.key LIKE '%API_KEY%' OR m.key LIKE '%APIKEY%' OR m.key LIKE '%PRIVATE%' OR m.key LIKE '%CREDENTIAL%' OR m.key LIKE '%DATABASE_URL%' OR m.key LIKE '%DSN%')
  AND m.key NOT LIKE '%PUBLIC%' AND m.key NOT LIKE '%PUBLISHABLE%'`

// sharedWithMain finds secrets whose value in main is also used in another environment of the same project.
// It has to decrypt both sides, so it looks at no more than 5000 pairs.
func (a *App) sharedWithMain(org *Org) ([]string, error) {
	rows, err := a.db.Query(`SELECT p.id,p.slug,p.wrapped_dek,e.id,e.slug,o.id,o.slug,m.service_id,m.key,m.value,x.value
	  FROM projects p JOIN environments e ON e.project_id=p.id AND e.slug='main' AND e.deleted_at=0 JOIN secrets m ON m.env_id=e.id
	    JOIN environments o ON o.project_id=p.id AND o.id<>e.id AND o.deleted_at=0 JOIN secrets x ON x.env_id=o.id AND x.service_id=m.service_id AND x.key=m.key
	  WHERE p.org_id=? AND p.deleted_at=0 AND `+secretLike+` ORDER BY p.slug,m.key,o.position LIMIT 5000`, org.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	seen, deks := map[string]int{}, map[string][]byte{}
	for rows.Next() {
		var pid, slug, main, mainSlug, other, otherSlug, svc, key string
		var wrapped, x, y []byte
		if err := rows.Scan(&pid, &slug, &wrapped, &main, &mainSlug, &other, &otherSlug, &svc, &key, &x, &y); err != nil {
			return nil, err
		}
		dek := deks[pid]
		if dek == nil {
			if dek, err = a.v.UnwrapDEK(wrapped); err != nil {
				continue // damaged; the server's own checks report it, and the rest of the page is still true
			}
			deks[pid] = dek
		}
		v1, err := vault.Open(dek, x, aad(pid, main, svc, key))
		if err != nil {
			continue
		}
		v2, err := vault.Open(dek, y, aad(pid, other, svc, key))
		if err != nil {
			continue
		}
		if len(v1) < 6 || strings.Contains(string(v1), "${") || subtle.ConstantTimeCompare(v1, v2) != 1 {
			continue
		}
		id := pid + "|" + svc + "|" + key
		if i, ok := seen[id]; ok {
			out[i] += ", " + otherSlug
			continue
		}
		seen[id] = len(out)
		out = append(out, slug+": "+key+" in "+mainSlug+", "+otherSlug)
	}
	return out, rows.Err()
}

// ---------- values to replace ----------

type dueValue struct {
	Project string `json:"project"`
	Env     string `json:"env"`
	Service string `json:"service"`
	Key     string `json:"key"`
	DueAt   int64  `json:"due_at"`
	Why     string `json:"why"` // set when it should be replaced whatever its age
	SetAt   int64  `json:"set_at"`
	SetBy   string `json:"set_by"`
}

// dueValues lists values that are marked, or due within two weeks: by their own rule, or by the organization's.
func (a *App) dueValues(org *Org) ([]*dueValue, error) {
	rows, err := a.db.Query(`SELECT p.slug,e.slug,COALESCE(v.name,'shared'),s.key,CASE WHEN s.due_at>0 THEN s.due_at WHEN ?>0 THEN s.updated_at+?*86400 ELSE 0 END AS due,s.flagged,s.updated_at,s.updated_by
	  FROM secrets s JOIN projects p ON p.id=s.project_id JOIN environments e ON e.id=s.env_id LEFT JOIN services v ON v.id=s.service_id
	  WHERE p.org_id=? AND p.deleted_at=0 AND e.deleted_at=0 AND COALESCE(v.deleted_at,0)=0 AND (s.flagged<>'' OR (due>0 AND due<?)) ORDER BY s.flagged='',due,p.slug,s.key LIMIT 5000`,
		org.Policy.RotateDays, org.Policy.RotateDays, org.ID, now()+14*day)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*dueValue{}
	for rows.Next() {
		d := &dueValue{}
		if err := rows.Scan(&d.Project, &d.Env, &d.Service, &d.Key, &d.DueAt, &d.Why, &d.SetAt, &d.SetBy); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (a *App) handleDue(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	out, err := a.dueValues(org)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"values": out})
	return nil
}

// ---------- reminders and retention, once a day ----------

func (a *App) remind() {
	var last int64
	if b, ok, err := a.setting("reminded_at"); err != nil {
		return
	} else if ok {
		last, _ = strconv.ParseInt(string(b), 10, 64)
	}
	n := now()
	if n-last < day-600 {
		return
	}
	if last < n-7*day { // first run, or the server was off for long: don't dig up old news
		last = n - day
	}
	if err := a.setSetting("reminded_at", []byte(strconv.FormatInt(n, 10))); err != nil {
		log.Printf("reminders: %v", err)
		return
	}
	rows, err := a.db.Query(`SELECT id,name,slug,personal,policy FROM orgs`)
	if err != nil {
		return
	}
	var orgs []*Org
	for rows.Next() {
		if o, err := scanOrg(rows); err == nil {
			orgs = append(orgs, o)
		}
	}
	rows.Close()
	for _, o := range orgs {
		if err := a.remindOrg(o, last, n); err != nil {
			log.Printf("reminders for %s: %v", o.Slug, err)
		}
		if err := a.trimAudit(o.ID, true, o.Policy.readDays()); err != nil {
			log.Printf("audit retention for %s: %v", o.Slug, err)
		}
		if d := o.Policy.AuditDays; d > 0 {
			if err := a.trimAudit(o.ID, false, d); err != nil {
				log.Printf("audit retention for %s: %v", o.Slug, err)
			}
		}
	}
}

// envx itself, as it appears in the audit log.
var system = &Principal{Tok: &Token{Name: "envx"}, System: true}

// remindOrg reports what became due between the last run and now, so nothing is announced twice.
func (a *App) remindOrg(o *Org, last, n int64) error {
	due, err := a.dueValues(o)
	if err != nil {
		return err
	}
	scopes, order := map[string][]string{}, []string{}
	for _, d := range due {
		if d.Why == "" && d.DueAt > last && d.DueAt <= n {
			k := d.Project + "/" + d.Env
			if scopes[k] == nil {
				order = append(order, k)
			}
			scopes[k] = append(scopes[k], d.Key)
		}
	}
	var lines []string
	for _, k := range order {
		a.audit(system, o.ID, "", "rotation.due", k, strings.Join(scopes[k], ", "))
		lines = append(lines, "Replace in "+k+": "+strings.Join(scopes[k], ", "))
	}
	toks, err := a.serviceTokens(o, `t.expires_at>?`, n)
	if err != nil {
		return err
	}
	for _, t := range toks {
		for _, d := range []int64{14, 1} {
			if at := t.ExpiresAt - d*day; at > last && at <= n {
				when := time.Unix(t.ExpiresAt, 0).UTC().Format("2 January 2006")
				a.audit(system, o.ID, "", "token.expiring", t.Name, t.Project+", on "+when)
				lines = append(lines, "The token "+t.Name+" of "+t.Project+" expires on "+when)
				break
			}
		}
	}
	if len(lines) == 0 {
		return nil
	}
	var ids []string
	if err := a.each(`SELECT user_id,'' FROM members WHERE org_id=? AND role IN ('admin','owner')`, []any{o.ID}, func(id, _ string, _ int) { ids = append(ids, id) }); err != nil {
		return err
	}
	a.mailUsers(ids, fmt.Sprintf("%s: %s to look at", o.Name, plural(len(lines), "thing", "things")), strings.Join(lines, "\n")+"\n")
	return nil
}

func jsonText(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
