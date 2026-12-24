package server

import (
	"net/http"
	"sort"
	"strconv"
	"strings"
)

// The numbers above the activity log. Reads come from the small daily counters, everything else from the log itself,
// which has an index without the reads.

// activityKinds are the kinds of work that the page compares. kindPrefixes says which events belong to them; what
// is in none of them is "setup".
var activityKinds = []string{"reads", "changes", "approvals", "people", "signins", "tokens", "connections", "setup"}

var kindPrefixes = map[string][]string{
	"changes":     {"secrets"},
	"approvals":   {"change", "access"},
	"people":      {"member", "group", "review"},
	"signins":     {"user", "cli"},
	"tokens":      {"token", "trust", "app"},
	"connections": {"github", "hosting", "webhook", "hook"},
}

var kindOfPrefix = func() map[string]string {
	m := map[string]string{}
	for k, l := range kindPrefixes {
		for _, p := range l {
			m[p] = k
		}
	}
	return m
}()

func kindOf(action string) string {
	p, _, _ := strings.Cut(action, ".")
	return orDefault(kindOfPrefix[p], "setup")
}

// kindFilter is the same rule for the log.
func kindFilter(kind string) (string, []any, bool) {
	if kind == "reads" {
		return `a.reads=1`, nil, true
	}
	list, not := kindPrefixes[kind], ""
	if kind == "setup" {
		not = "NOT "
		for _, k := range activityKinds {
			list = append(list, kindPrefixes[k]...)
		}
	}
	if len(list) == 0 {
		return "", nil, false
	}
	args := make([]any, len(list))
	for i, p := range list {
		args[i] = p + ".%"
	}
	return `a.reads=0 AND ` + not + `(a.action LIKE ?` + strings.Repeat(` OR a.action LIKE ?`, len(list)-1) + `)`, args, true
}

type kindCount struct {
	Kind   string `json:"kind"`
	Now    int    `json:"now"`
	Before int    `json:"before"`
}

type nameCount struct {
	Name string `json:"name"`
	N    int    `json:"n"`
}

func topCounts(m map[string]int, max int) []nameCount {
	out := []nameCount{}
	for k, n := range m {
		out = append(out, nameCount{k, n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].N != out[j].N {
			return out[i].N > out[j].N
		}
		return out[i].Name < out[j].Name
	})
	if len(out) > max {
		out = out[:max]
	}
	return out
}

// GET /api/orgs/{org}/activity?days=7|30|90
func (a *App) handleActivity(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if days != 7 && days != 90 {
		days = 30
	}
	today := now() / day
	from := today - int64(days) + 1
	before := from - int64(days)

	type dayActivity struct {
		Day     int64 `json:"day"`
		Human   int   `json:"human"`
		Machine int   `json:"machine"`
	}
	daily := make([]dayActivity, days)
	for i := range daily {
		daily[i].Day = (from + int64(i)) * day
	}
	kinds, by := make([]kindCount, len(activityKinds)), map[string]*kindCount{}
	for i, k := range activityKinds {
		kinds[i].Kind = k
		by[k] = &kinds[i]
	}
	count := func(kind string, d int64, human bool, n int) {
		if d < from {
			by[kind].Before += n
			return
		}
		by[kind].Now += n
		if u := &daily[min(d, today)-from]; human {
			u.Human += n
		} else {
			u.Machine += n
		}
	}

	rows, err := a.db.Query(`SELECT day,who='machine',SUM(n) FROM usage_daily WHERE org_id=? AND day>=? AND day<=? AND kind<>'change' GROUP BY 1,2`, org.ID, before, today)
	if err != nil {
		return err
	}
	for rows.Next() {
		var d int64
		var machine bool
		var n int
		if err := rows.Scan(&d, &machine, &n); err != nil {
			rows.Close()
			return err
		}
		count("reads", d, !machine, n)
	}
	rows.Close()

	people, projects, slots := map[string]int{}, map[string]int{}, map[int64]int{}
	failed, failedBefore := 0, 0
	rows, err = a.db.Query(`SELECT at,action,actor,actor_id,project FROM audit WHERE org_id=? AND reads=0 ORDER BY id DESC`, org.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var at int64
		var action, actor, actorID, project string
		if err := rows.Scan(&at, &action, &actor, &actorID, &project); err != nil {
			return err
		}
		d := at / day
		if d < before { // newest first: the rest is older still
			break
		}
		human := actorID != "" && !strings.HasPrefix(actorID, "token:")
		count(kindOf(action), d, human, 1)
		if action == "user.login.failed" { // may well be somebody else
			if d < from {
				failedBefore++
			} else {
				failed++
			}
			continue
		}
		if d < from {
			continue
		}
		if project != "" {
			projects[project]++
		}
		if human {
			people[actor]++
			slots[at-at%1800]++ // half hours, so that the browser can show them in any time zone
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()

	// Without a full period before this one, a comparison would only say that envx is new here.
	var first int64
	a.db.QueryRow(`SELECT at FROM audit WHERE org_id=? ORDER BY id LIMIT 1`, org.ID).Scan(&first)
	times := make([][2]int64, 0, len(slots))
	for t, n := range slots {
		times = append(times, [2]int64{t, int64(n)})
	}
	sort.Slice(times, func(i, j int) bool { return times[i][0] < times[j][0] })
	writeJSON(w, 200, map[string]any{"days": days, "compare": first > 0 && first/day <= before, "kinds": kinds, "daily": daily, "times": times,
		"people": topCounts(people, 6), "active": len(people), "projects": topCounts(projects, 6), "failed": failed, "failed_before": failedBefore})
	return nil
}
