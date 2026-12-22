package cli

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// readPairs turns KEY=VALUE arguments into a map. A KEY alone is asked for, or read from standard input.
func readPairs(args []string) map[string]string {
	set, ask := map[string]string{}, []string{}
	for _, a := range args {
		k, v, ok := strings.Cut(a, "=")
		checkKey(k)
		if _, twice := set[k]; twice || slices.Contains(ask, k) {
			misuse("%s is there twice", k)
		}
		if ok {
			set[k] = v
		} else {
			ask = append(ask, k)
		}
	}
	if len(ask) > 1 && !isTTY() {
		misuse("only one value can come from standard input, but %s have none", strings.Join(ask, " and "))
	}
	for _, k := range ask {
		set[k] = promptSecret("Value for "+k+" (hidden): ", "value for "+k)
		if set[k] == "" {
			fail("no value for %s. To make it empty, write %s=", k, k)
		}
	}
	return set
}

type metaFlags struct{ note, rotate string }

func (m *metaFlags) declare(c *common) {
	m.note, m.rotate = "\x00", "\x00" // tells "not given" from "empty"
	c.opt(&m.note, "note", "text", "what the variable is for (empty removes it)")
	c.opt(&m.rotate, "rotate", "days", "remind the team to replace the value after this many days (0 turns it off)")
}

func (m *metaFlags) body(p *project, key string) map[string]any {
	b := map[string]any{"env": p.env, "service": p.svc, "key": key}
	if m.note != "\x00" {
		b["note"] = m.note
	}
	if m.rotate != "\x00" {
		b["rotate_days"] = parseDays("--rotate", m.rotate)
	}
	return b
}

func (m *metaFlags) given() bool { return m.note != "\x00" || m.rotate != "\x00" }

// randomValue is 32 random bytes in letters that are safe in URLs, shells and .env files.
func randomValue() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func cmdSet(args []string) {
	c, m := newScoped(), &metaFlags{}
	var reason string
	var random bool
	m.declare(c)
	c.opt(&random, "random", "", "make a random value, for a new password or signing key")
	c.opt(&reason, "reason", "text", "why, shown to whoever approves the change")
	yes := c.yesFlag()
	pos := c.parse(args)
	if len(pos) == 0 {
		misuse("name a variable")
	}
	if m.rotate != "\x00" {
		parseDays("--rotate", m.rotate)
	}
	p := c.project()
	if random {
		for i, k := range pos {
			if strings.Contains(k, "=") {
				checkKey(strings.SplitN(k, "=", 2)[0])
				misuse("%s has a value already, so --random has nothing to do", strings.SplitN(k, "=", 2)[0])
			}
			checkKey(k)
			pos[i] = k + "=" + randomValue()
		}
	}
	set := readPairs(pos)
	guardProd(p, *yes, fmt.Sprintf("Set %s in %s?", plural(len(set), "variable"), p.describe()))
	res := p.put(changes{set: set, reason: reason})
	fmt.Printf("%s  [%s]\n", res, p.describe())
	if !m.given() {
		return
	}
	var later []string
	for _, k := range mapKeys(set) {
		err := p.cl.do("PATCH", p.path("/secrets/meta"), m.body(p, k), nil)
		if res.Pending && status(err) == 404 {
			later = append(later, k)
			continue
		}
		check(err)
	}
	if len(later) > 0 {
		note("%s doesn't exist until the change is approved. Add the note then: envx meta %s ...", strings.Join(later, ", "), later[0])
	}
}

func cmdUnset(args []string) {
	c := newScoped()
	var reason string
	c.opt(&reason, "reason", "text", "why, shown to whoever approves the change")
	yes := c.yesFlag()
	pos := c.parse(args)
	if len(pos) == 0 {
		misuse("name a variable")
	}
	for _, k := range pos {
		checkKey(k)
	}
	p := c.project()
	guardProd(p, *yes, fmt.Sprintf("Delete %s from %s?", plural(len(pos), "variable"), p.describe()))
	res := p.put(changes{del: pos, reason: reason})
	fmt.Printf("%s  [%s]\n", res, p.describe())
	if len(res.Deleted) > 0 {
		note("to bring one back: envx deleted")
	}
}

func cmdGet(args []string) {
	c := newScoped()
	var team bool
	c.opt(&team, "no-personal", "", "the team's value, not your own")
	pos := c.parse(args)
	if len(pos) != 1 {
		misuse("name one variable")
	}
	checkKey(pos[0])
	p := c.project()
	m, _ := p.export(p.env, p.svc, team)
	v, ok := m[pos[0]]
	if !ok {
		fail("%s is not set in %s", pos[0], p.describe())
	}
	fmt.Println(v)
}

// shown is a value for a table: on one line, whatever is in it.
func shown(v string, reveal bool) string {
	switch {
	case !reveal:
		return "••••••••"
	case v == "" || clean(v) != v || strings.TrimSpace(v) != v:
		return strconv.Quote(v)
	}
	return v
}

func cmdLs(args []string) {
	c := newScoped()
	var reveal, due bool
	c.opt(&reveal, "reveal", "", "show the values")
	c.opt(&due, "due", "", "only variables whose value should be replaced")
	asJSON := c.jsonFlag()
	c.none(args)
	p := c.project()
	names := "1" // without values, so nothing is written down as seen
	if reveal {
		names = ""
	}
	list := p.cl.get(p.path("/secrets" + q("env", p.env, "service", p.svc, "resolved", "1", "names", names))).rows("secrets")
	out, lines := []row{}, [][]string{}
	for _, s := range list {
		todo := ""
		switch at := s.num("due_at"); {
		case s.str("flagged") != "":
			todo = "replace now: " + s.str("flagged")
		case at > 0 && at <= now().Unix():
			todo = "replace now: older than " + plural(int(s.num("rotate_days")), "day")
		}
		if due && todo == "" {
			continue
		}
		value, _ := s["value"].(string)
		if !reveal {
			delete(s, "value")
		}
		out = append(out, s)
		lines = append(lines, []string{s.str("key"), s.str("scope"), "v" + s.str("version"), shown(value, reveal), s.str("note"), todo})
	}
	if *asJSON {
		printJSON(out)
		return
	}
	fmt.Printf("%s: %s\n", p.describe(), plural(len(out), "variable"))
	for i := range lines {
		lines[i][0] = "  " + lines[i][0]
	}
	printTable(nil, lines)
}

func cmdMeta(args []string) {
	c, m := newScoped(), &metaFlags{}
	m.declare(c)
	asJSON := c.jsonFlag()
	pos := c.parse(args)
	if len(pos) != 1 {
		misuse("name one variable")
	}
	checkKey(pos[0])
	p := c.project()
	var out row
	if m.given() {
		check(p.cl.do("PATCH", p.path("/secrets/meta"), m.body(p, pos[0]), &out))
	} else {
		for _, s := range p.cl.get(p.path("/secrets" + q("env", p.env, "service", p.svc, "names", "1"))).rows("secrets") {
			if s.str("key") == pos[0] {
				out = row{"note": s["note"], "rotate_days": s["rotate_days"], "due_at": s["due_at"], "flagged": s["flagged"]}
			}
		}
		if out == nil {
			fail("%s is not set in %s", pos[0], p.describe())
		}
	}
	if *asJSON {
		printJSON(out)
		return
	}
	fmt.Printf("%s  [%s]\n  note      %s\n", pos[0], p.describe(), firstNonEmpty(out.str("note"), "none"))
	if d := out.num("rotate_days"); d > 0 {
		fmt.Printf("  replace   every %s, next by %s\n", plural(int(d), "day"), day(out.num("due_at")))
	} else {
		fmt.Println("  replace   no reminder")
	}
	if s := out.str("flagged"); s != "" {
		fmt.Printf("  marked    replace now: %s\n", s)
	}
}

func day(unix int64) string {
	if unix == 0 {
		return "never"
	}
	return time.Unix(unix, 0).Format("2006-01-02")
}

// mayExport reads the team's values of an environment. ok is false when it is closed to this person.
func (p *project) mayExport(env string) (m map[string]string, ok bool) {
	err := p.cl.do("GET", p.path("/secrets/export"+q("env", env, "service", p.svc, "format", "json", "personal", "0")), nil, &m)
	if status(err) == 403 && why(err) == "" {
		return nil, false
	}
	check(err)
	return m, true
}

// names lists the variables of an environment without their values. It works for closed environments too, unless the
// organization hides them.
func (p *project) names(env string) map[string]string {
	d := p.cl.get(p.path("/secrets/drift" + q("service", p.svc)))
	known := false
	list, _ := d["envs"].([]any)
	for _, e := range list {
		known = known || e == env
	}
	if !known {
		fail("you can't open %s, and your organization hides the names in it", env)
	}
	out := map[string]string{}
	for _, k := range d.rows("keys") {
		if at, _ := k["present"].(map[string]any); at[env] == true {
			out[k.str("key")] = ""
		}
	}
	return out
}

func cmdDiff(args []string) {
	c := newScoped()
	asJSON := c.jsonFlag()
	pos := c.parse(args)
	if len(pos) != 2 {
		misuse("name two environments")
	}
	p := c.project()
	a, seeA := p.mayExport(pos[0])
	b, seeB := p.mayExport(pos[1])
	if !seeA || !seeB { // closed: the names are still worth comparing before a release
		a, b = p.names(pos[0]), p.names(pos[1])
		note("you can't open %s, so this compares the names and not the values", strings.Join(slices.DeleteFunc([]string{map[bool]string{false: pos[0]}[seeA], map[bool]string{false: pos[1]}[seeB]}, func(s string) bool { return s == "" }), " and "))
	}
	all := map[string]bool{}
	for _, m := range []map[string]string{a, b} {
		for k := range m {
			all[k] = true
		}
	}
	out, lines, missing := []row{}, [][]string{}, 0
	for _, k := range mapKeys(all) {
		va, ina := a[k]
		vb, inb := b[k]
		what := ""
		switch {
		case !inb:
			what = "only in " + pos[0]
			missing++
		case !ina:
			what = "only in " + pos[1]
			missing++
		case va != vb:
			what = "different"
		default:
			continue
		}
		out = append(out, row{"key": k, pos[0]: ina, pos[1]: inb, "different": ina && inb})
		lines = append(lines, []string{"  " + clean(what), k})
	}
	if *asJSON {
		printJSON(out)
		return
	}
	printTable(nil, lines)
	if missing == 0 {
		fmt.Println("Both environments have the same names.")
	}
}

// ---------- going back ----------

func (p *project) history(svc, key string) []row {
	return p.cl.get(p.path("/secrets/history" + q("env", p.env, "service", svc, "key", key))).rows("versions")
}

func cmdHistory(args []string) {
	c := newScoped()
	var reveal bool
	c.opt(&reveal, "reveal", "", "show the values")
	asJSON := c.jsonFlag()
	pos := c.parse(args)
	if len(pos) != 1 {
		misuse("name one variable")
	}
	checkKey(pos[0])
	p := c.project()
	list := p.history(p.svc, pos[0])
	if len(list) == 0 && p.svc != "" {
		if list = p.history("", pos[0]); len(list) > 0 {
			note("%s is a shared variable, %s has none of its own", pos[0], p.scopeName())
			p.svc = ""
		}
	}
	if len(list) == 0 {
		fail("%s was never set in %s", pos[0], p.describe())
	}
	lines := [][]string{}
	for _, v := range list {
		value, has := v["value"].(string)
		text := shown(value, reveal)
		if !has {
			text = "" // a deletion, or forgotten
		}
		if !reveal {
			delete(v, "value")
		}
		lines = append(lines, []string{"  v" + v.str("version"), v.str("action"), when(v.num("at")), v.str("by"), text})
	}
	if *asJSON {
		printJSON(list)
		return
	}
	fmt.Printf("%s  [%s]\n", pos[0], p.describe())
	printTable(nil, lines)
	fmt.Printf("Bring one back with: envx rollback %s <version>\n", pos[0])
}

func cmdRollback(args []string) {
	c := newScoped()
	yes := c.yesFlag()
	pos := c.parse(args)
	if len(pos) != 2 {
		misuse("name a variable and a version. `envx history KEY` lists them")
	}
	checkKey(pos[0])
	ver, err := strconv.Atoi(strings.TrimPrefix(pos[1], "v"))
	if err != nil || ver < 1 {
		misuse("a version is a number such as 3")
	}
	p := c.project()
	guardProd(p, *yes, fmt.Sprintf("Bring back version %d of %s in %s?", ver, pos[0], p.describe()))
	var res changeResult
	err = p.cl.do("POST", p.path("/secrets/rollback"), map[string]any{"env": p.env, "service": p.svc, "key": pos[0], "version": ver}, &res)
	if status(err) == 404 && p.svc != "" && len(p.history("", pos[0])) > 0 && len(p.history(p.svc, pos[0])) == 0 {
		fail("%s is a shared variable. To change it for every service, add: -s shared", pos[0])
	}
	check(err)
	fmt.Printf("%s  [%s]\n", res, p.describe())
}

func cmdDeleted(args []string) {
	c := newScoped()
	asJSON := c.jsonFlag()
	c.none(args)
	p := c.project()
	var out struct{ Deleted []row }
	check(p.cl.newer(p.cl.do("GET", p.path("/secrets/deleted"+q("env", p.env, "service", p.svc)), nil, &out)))
	if *asJSON {
		printJSON(append([]row{}, out.Deleted...))
		return
	}
	if len(out.Deleted) == 0 {
		fmt.Printf("Nothing was deleted in %s.\n", p.describe())
		return
	}
	fmt.Println(p.describe())
	lines := [][]string{}
	for _, d := range out.Deleted {
		lines = append(lines, []string{"  " + d.str("key"), when(d.num("deleted_at")), d.str("deleted_by"), "envx rollback " + d.str("key") + " " + d.str("version")})
	}
	printTable(nil, lines)
}

func cmdRestore(args []string) {
	c := newScoped()
	var at string
	var dry bool
	c.opt(&at, "at", "time", "the moment to go back to")
	c.opt(&dry, "dry-run", "", "only show what would change")
	yes := c.yesFlag()
	asJSON := c.jsonFlag()
	c.none(args)
	var t time.Time
	if at != "" {
		t = parseTime(at)
	}
	p := c.project()
	if at == "" {
		p.moments(*asJSON)
		return
	}
	body := map[string]any{"env": p.env, "service": p.svc, "at": t.Unix(), "dry_run": true}
	var plan row
	check(p.cl.newer(p.cl.do("POST", p.path("/secrets/restore"), body, &plan)))
	list := plan.rows("changes")
	if !*asJSON {
		fmt.Printf("%s as it was on %s\n", p.describe(), t.Format("2006-01-02 15:04:05"))
		lines := [][]string{}
		for _, ch := range list {
			lines = append(lines, []string{"  " + ch.str("action"), ch.str("key")})
		}
		printTable(nil, lines)
	}
	switch {
	case *asJSON && (dry || len(list) == 0):
		printJSON(plan)
		return
	case len(list) == 0:
		fmt.Println("Nothing is different, so there is nothing to do.")
		return
	case dry:
		fmt.Printf("%s would change. Leave out --dry-run to do it.\n", plural(len(list), "variable"))
		return
	}
	mustConfirm(*yes, fmt.Sprintf("Change %s in %s?", plural(len(list), "variable"), p.describe()))
	body["dry_run"] = false
	var res changeResult
	check(p.cl.do("POST", p.path("/secrets/restore"), body, &res))
	if *asJSON {
		printJSON(res.asRow())
		return
	}
	fmt.Println(res)
}

func (r changeResult) asRow() row {
	list := func(s []string) []string { return append([]string{}, s...) }
	return row{"created": list(r.Created), "updated": list(r.Updated), "deleted": list(r.Deleted), "unchanged": r.Unchanged, "skipped": r.Skipped, "pending": r.Pending, "id": r.ID}
}

func (p *project) moments(asJSON bool) {
	var out struct{ Moments []row }
	check(p.cl.newer(p.cl.do("GET", p.path("/secrets/timeline"+q("env", p.env, "service", p.svc)), nil, &out)))
	if asJSON {
		printJSON(append([]row{}, out.Moments...))
		return
	}
	if len(out.Moments) == 0 {
		fmt.Printf("Nothing was ever changed in %s.\n", p.describe())
		return
	}
	fmt.Println(p.describe())
	lines := [][]string{}
	for i, m := range out.Moments {
		if i == 20 {
			break
		}
		lines = append(lines, []string{"  " + time.Unix(m.num("at"), 0).UTC().Format(time.RFC3339), when(m.num("at")), plural(int(m.num("changes")), "change"), m.str("by")})
	}
	printTable(nil, lines)
	fmt.Println("Each line is a change. To see what going back would do: envx restore --at <time> --dry-run")
}

func cmdTrashList(args []string) {
	c := newCommon()
	org := c.orgFlag()
	asJSON := c.jsonFlag()
	c.none(args)
	cl := c.client()
	name := *org
	var out struct{ Items []row }
	pf, _, _ := here()
	if name == "" && pf != nil && pf.Project != "" { // project admins see their project's, organization admins everything
		name = pf.Org
		if err := cl.do("GET", "/api/orgs/"+name+"/trash", nil, &out); status(err) == 403 && why(err) == "" {
			check(cl.do("GET", "/api/orgs/"+name+"/projects/"+pf.Project+"/trash", nil, &out))
		} else {
			check(cl.newer(err))
		}
	} else {
		name = cl.oneOrg(name)
		check(cl.newer(cl.do("GET", "/api/orgs/"+name+"/trash", nil, &out)))
	}
	if *asJSON {
		printJSON(append([]row{}, out.Items...))
		return
	}
	if len(out.Items) == 0 {
		fmt.Println("The trash is empty.")
		return
	}
	lines := [][]string{}
	for _, t := range out.Items {
		what := t.str("name")
		if t.str("project") != "" && t.str("kind") != "project" {
			what = t.str("project") + "/" + what
		}
		kind := t.str("kind")
		if kind == "env" {
			kind = "environment"
		}
		lines = append(lines, []string{t.str("id"), kind, what, plural(int(t.num("variables")), "variable"), when(t.num("deleted_at")), t.str("deleted_by"), day(t.num("purge_at"))})
	}
	printTable([]string{"ID", "KIND", "NAME", "HOLDS", "DELETED", "BY", "GONE FOR GOOD"}, lines)
}

func cmdTrashRestore(args []string) {
	c := newCommon()
	org := c.orgFlag()
	var name string
	c.opt(&name, "name", "name", "a new name, if the old one is taken again")
	pos := c.parse(args)
	if len(pos) != 1 {
		misuse("name one entry. `envx trash` lists them")
	}
	cl := c.client()
	var out row
	body := map[string]any{}
	if name != "" {
		body["name"] = name
	}
	check(cl.newer(cl.do("POST", "/api/orgs/"+cl.oneOrg(*org)+"/trash/"+esc(pos[0])+"/restore", body, &out)))
	fmt.Printf("Brought back %s.\n", firstNonEmpty(out.str("name"), clean(pos[0])))
}

// ---------- a person's own values ----------

func (p *project) personal() row {
	var out row
	check(p.cl.newer(p.cl.do("GET", p.path("/secrets/personal"+q("env", p.env, "service", p.svc)), nil, &out)))
	return out
}

func cmdPersonalList(args []string) {
	c := newScoped()
	var reveal bool
	c.opt(&reveal, "reveal", "", "show the values")
	asJSON := c.jsonFlag()
	c.none(args)
	p := c.project()
	d := p.personal()
	list, lines := d.rows("values"), [][]string{}
	for _, v := range list {
		value, _ := v["value"].(string)
		if !reveal {
			delete(v, "value")
		}
		from := "only you have this one"
		if v.is("shared") {
			from = "instead of the team's value"
		}
		lines = append(lines, []string{"  " + v.str("key"), shown(value, reveal), when(v.num("updated_at")), from})
	}
	if *asJSON {
		printJSON(list)
		return
	}
	if !d.is("allowed") {
		fmt.Printf("You can't have your own values in %s. %s\n", p.describe(), d.str("why"))
	}
	if len(list) == 0 {
		if d.is("allowed") {
			fmt.Printf("You have no values of your own in %s. Add one: envx personal set KEY\n", p.describe())
		}
		return
	}
	fmt.Println(p.describe())
	printTable(nil, lines)
}

func cmdPersonalSet(args []string) {
	c := newScoped()
	pos := c.parse(args)
	if len(pos) == 0 {
		misuse("name a variable")
	}
	p := c.project()
	set := readPairs(pos)
	check(p.cl.newer(p.cl.do("PUT", p.path("/secrets/personal"), map[string]any{"env": p.env, "service": p.svc, "set": set, "delete": []string{}}, nil)))
	fmt.Printf("%s used for you only  [%s]\n", strings.Join(mapKeys(set), ", "), p.describe())
}

func cmdPersonalUnset(args []string) {
	c := newScoped()
	pos := c.parse(args)
	if len(pos) == 0 {
		misuse("name a variable")
	}
	for _, k := range pos {
		checkKey(k)
	}
	p := c.project()
	check(p.cl.newer(p.cl.do("PUT", p.path("/secrets/personal"), map[string]any{"env": p.env, "service": p.svc, "set": map[string]string{}, "delete": pos}, nil)))
	fmt.Printf("%s: the team's value is used again  [%s]\n", strings.Join(pos, ", "), p.describe())
}
