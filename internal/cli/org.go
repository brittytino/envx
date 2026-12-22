package cli

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

func esc(s string) string { return url.PathEscape(s) }

func (c *common) orgFlag() *string {
	s := new(string)
	c.opt(s, "org", "name", "the organization (default: the one in .envx.json)")
	return s
}

// orgs lists the organizations a command is about: the one named, the one of this folder, or all of them.
func (c *client) orgs(name string) []string {
	if name != "" {
		if !slugOK.MatchString(name) {
			misuse("%q is not the short name of an organization. `envx orgs` lists them", clean(name))
		}
		return []string{name}
	}
	if pf, _, _ := here(); pf != nil && pf.Org != "" {
		return []string{pf.Org}
	}
	var out []string
	for _, o := range c.get("/api/me").rows("orgs") {
		out = append(out, o.str("slug"))
	}
	return out
}

// oneOrg is orgs for commands that can only be about one.
func (c *client) oneOrg(name string) string {
	list := c.orgs(name)
	if len(list) == 1 {
		return list[0]
	}
	var teams []string
	for _, o := range c.get("/api/me").rows("orgs") {
		if !o.is("personal") {
			teams = append(teams, o.str("slug"))
		}
	}
	if len(teams) != 1 {
		fail("which organization? Add --org with one of: %s", strings.Join(list, ", "))
	}
	return teams[0]
}

// newer explains a missing page: the server may be older than the command.
func (c *client) newer(err error) error {
	if status(err) != 404 {
		return err
	}
	var cfg row
	if c.do("GET", "/api/config", nil, &cfg) == nil && olderThan(cfg.str("version"), 0, 3) {
		return fmt.Errorf("%s runs envx %s, which can't do this yet. It needs 0.3", c.base, cfg.str("version"))
	}
	return err
}

func olderThan(version string, major, minor int) bool {
	var a, b int
	if n, _ := fmt.Sscanf(strings.TrimPrefix(version, "v"), "%d.%d", &a, &b); n != 2 {
		return false
	}
	return a < major || (a == major && b < minor)
}

func cmdWhoami(args []string) {
	c := newCommon()
	asJSON := c.jsonFlag()
	c.none(args)
	cl := c.client()
	var me row
	err := cl.do("GET", "/api/me", nil, &me)
	if status(err) == 403 && cl.fromEnv {
		fail("ENVX_TOKEN is a project's token for %s, not a person. It can read variables: envx run, envx pull", cl.base)
	}
	check(err)
	if *asJSON {
		me["server"] = cl.base
		printJSON(me)
		return
	}
	u, _ := me["user"].(map[string]any)
	fmt.Printf("%s <%s> on %s\n", row(u).str("name"), row(u).str("email"), cl.base)
	if cl.fromEnv {
		fmt.Println("(from ENVX_TOKEN)")
	}
	lines := [][]string{}
	for _, o := range me.rows("orgs") {
		lines = append(lines, []string{"  " + o.str("slug"), o.str("role")})
	}
	printTable(nil, lines)
}

func cmdOrgs(args []string) {
	c := newCommon()
	asJSON := c.jsonFlag()
	c.none(args)
	list := c.client().get("/api/me").rows("orgs")
	if *asJSON {
		printJSON(list)
		return
	}
	lines := [][]string{}
	for _, o := range list {
		kind := ""
		if o.is("personal") {
			kind = "your own workspace"
		}
		lines = append(lines, []string{o.str("slug"), o.str("name"), o.str("role"), kind})
	}
	printTable([]string{"ORGANIZATION", "NAME", "YOUR ROLE", ""}, lines)
}

func cmdProjects(args []string) {
	c := newCommon()
	org := c.orgFlag()
	asJSON := c.jsonFlag()
	c.none(args)
	cl := c.client()
	orgs := []string{*org}
	if *org == "" { // all of them, wherever this is run
		orgs = nil
		for _, o := range cl.get("/api/me").rows("orgs") {
			orgs = append(orgs, o.str("slug"))
		}
	}
	all, lines := []row{}, [][]string{}
	for _, o := range orgs {
		var out row
		if err := cl.do("GET", "/api/orgs/"+esc(o)+"/projects", nil, &out); why(err) != "" && len(orgs) > 1 {
			note("%s: %v", o, err) // one organization's rules shouldn't hide the others
			continue
		} else {
			check(err)
		}
		for _, p := range out.rows("projects") {
			p["org"] = o
			all = append(all, p)
			lines = append(lines, []string{o + "/" + p.str("slug"), p.str("role"), plural(int(p.num("services")), "service"), plural(int(p.num("variables")), "variable")})
		}
	}
	if *asJSON {
		printJSON(all)
		return
	}
	printTable([]string{"PROJECT", "YOUR ROLE", "SERVICES", "VARIABLES"}, lines)
}

func cmdMembers(args []string) {
	c := newCommon()
	org := c.orgFlag()
	asJSON := c.jsonFlag()
	c.none(args)
	cl := c.client()
	d := cl.get("/api/orgs/" + esc(cl.oneOrg(*org)))
	list := d.rows("members")
	if *asJSON {
		printJSON(list)
		return
	}
	admin := false
	for _, m := range list {
		_, ok := m["last_active"]
		admin = admin || ok
	}
	lines := [][]string{}
	for _, m := range list {
		l := []string{m.str("email"), m.str("name"), m.str("role")}
		if admin {
			state := ""
			if m.is("disabled") {
				state = "turned off"
			}
			l = append(l, m.str("two_factor"), when(m.num("last_active")), m.str("groups"), state)
		}
		lines = append(lines, l)
	}
	head := []string{"EMAIL", "NAME", "ROLE"}
	if admin {
		head = append(head, "TWO-FACTOR", "LAST SEEN", "GROUPS", "")
	}
	printTable(head, lines)
	if inv := d.rows("invites"); len(inv) > 0 {
		fmt.Println("\nInvited:")
		lines = nil
		for _, i := range inv {
			lines = append(lines, []string{"  " + i.str("email"), i.str("role"), "until " + day(i.num("expires_at"))})
		}
		printTable(nil, lines)
	}
}

func cmdInvite(args []string) {
	c := newCommon()
	role, link := "member", false
	org := c.orgFlag()
	c.opt(&role, "role", "role", "guest, viewer, member, admin or owner")
	c.opt(&link, "link", "", "print the link instead of sending an email")
	pos := c.parse(args)
	if len(pos) != 1 {
		misuse("name one email address")
	}
	cl := c.client()
	var out row
	check(cl.do("POST", "/api/orgs/"+esc(cl.oneOrg(*org))+"/invites", map[string]any{"email": pos[0], "role": role, "link": link}, &out))
	if l := out.str("link"); l != "" {
		fmt.Println(l)
		note("send this link to %s. It works once", clean(pos[0]))
		return
	}
	fmt.Printf("An invitation is on its way to %s.\n", clean(pos[0]))
}

func cmdAudit(args []string) {
	c := newCommon()
	org := c.orgFlag()
	var since, until, action, actor, project, search string
	limit := 50
	c.opt(&since, "since", "time", "from then on: 7d, \"2 hours ago\", 2026-05-31")
	c.opt(&until, "until", "time", "up to then")
	c.opt(&action, "action", "name", "for example secrets.update, or secrets for all of them")
	c.opt(&actor, "actor", "email", "a person, or token:<name>")
	c.opt(&project, "project", "name", "one project")
	c.opt(&search, "search", "text", "in names and details")
	c.opt(&limit, "limit", "number", "newest first; 0 for all (default 50)")
	asJSON := c.jsonFlag()
	c.none(args)
	unix := func(s string) string {
		if s == "" {
			return ""
		}
		return strconv.FormatInt(parseTime(s).Unix(), 10)
	}
	from, to := unix(since), unix(until)
	cl := c.client()
	base := "/api/orgs/" + esc(cl.oneOrg(*org)) + "/audit"
	all, before, more := []row{}, "", true
	for more {
		n := 500
		if limit > 0 {
			n = min(n, limit-len(all))
		}
		out := cl.get(base + q("from", from, "to", to, "action", action, "actor", actor, "project", project, "q", search, "limit", strconv.Itoa(n), "before", before))
		list := out.rows("events")
		all = append(all, list...)
		more = out.is("more") && len(list) > 0 && (limit <= 0 || len(all) < limit)
		if more {
			before = list[len(list)-1].str("id")
		}
	}
	if *asJSON {
		printJSON(all)
		return
	}
	lines := [][]string{}
	for _, e := range all {
		what := strings.TrimSpace(e.str("project") + " " + e.str("target"))
		detail := e.str("detail")
		if r := []rune(detail); len(r) > 80 {
			detail = string(r[:79]) + "…"
		}
		lines = append(lines, []string{when(e.num("at")), e.str("actor"), e.str("action"), what, detail})
	}
	if len(lines) == 0 {
		fmt.Println("Nothing matches.")
		return
	}
	printTable([]string{"WHEN", "WHO", "WHAT", "WHERE", "DETAILS"}, lines)
}

// cmdInsights shows whatever the server counts. It knows no field by name except a few that are nicer first, so a
// newer server's numbers appear without a new program.
func cmdInsights(args []string) {
	c := newCommon()
	org := c.orgFlag()
	days := 30
	c.opt(&days, "days", "number", "7, 30 or 90 (default 30)")
	asJSON := c.jsonFlag()
	c.none(args)
	if days != 7 && days != 30 && days != 90 {
		misuse("--days is 7, 30 or 90")
	}
	cl := c.client()
	name := cl.oneOrg(*org)
	var out row
	check(cl.newer(cl.do("GET", "/api/orgs/"+esc(name)+"/insights?days="+strconv.Itoa(days), nil, &out)))
	if *asJSON {
		printJSON(out)
		return
	}
	fmt.Printf("%s, last %d days\n", name, days)
	delete(out, "days")
	summary(out, "  ")
}

func words(k string) string { return clean(strings.ReplaceAll(k, "_", " ")) }

func summary(r row, indent string) {
	var groups []string
	lines := [][]string{}
	for _, k := range mapKeys(r) {
		switch v := r[k].(type) {
		case nil:
		case map[string]any, []any:
			groups = append(groups, k)
		default:
			_ = v
			text := r.str(k)
			if strings.HasSuffix(k, "_at") {
				text = when(r.num(k))
			}
			lines = append(lines, []string{indent + words(k), text})
		}
	}
	printTable(nil, lines)
	for _, k := range groups {
		if m, ok := r[k].(map[string]any); ok {
			if len(m) > 0 {
				fmt.Println(indent + words(k))
				summary(m, indent+"  ")
			}
			continue
		}
		list := r[k].([]any)
		fmt.Printf("%s%s: %d\n", indent, words(k), len(list))
		if len(list) > 5 && isSeries(k) {
			continue
		}
		for i, x := range list {
			if i == 5 {
				fmt.Printf("%s  … and %d more (--json shows all)\n", indent, len(list)-i)
				break
			}
			fmt.Printf("%s  %s\n", indent, oneLine(x))
		}
	}
}

// isSeries: a number per day is for a chart, not for a terminal.
func isSeries(k string) bool {
	return strings.Contains(k, "day") || strings.Contains(k, "daily") || strings.Contains(k, "series") || strings.Contains(k, "activity")
}

func oneLine(x any) string {
	m, ok := x.(map[string]any)
	if !ok {
		return row{"": x}.str("")
	}
	r := row(m)
	var out []string
	for _, k := range mapKeys(m) {
		if s := r.str(k); s != "" && k != "id" {
			if strings.HasSuffix(k, "_at") {
				s = when(r.num(k))
			}
			out = append(out, words(k)+" "+s)
		}
	}
	return strings.Join(out, ", ")
}

func cmdOpen(args []string) {
	c := newScoped()
	var only bool
	c.opt(&only, "print", "", "print the address, don't open it")
	c.none(args)
	pf, _, _ := here()
	uc := loadUserConfig()
	t := chooseServer(c.server, pf, uc)
	if t.url == "" {
		fail("no server configured. Run: envx login")
	}
	check(checkServer(t.url))
	page := t.url + "/#/"
	if pf != nil && pf.Org != "" && pf.Project != "" {
		page += "o/" + pf.Org + "/p/" + pf.Project
		if e := firstNonEmpty(c.env, pf.Environment); e == "auto" {
			page += "/" + envForBranch()
		} else if e != "" {
			page += "/" + esc(e)
		}
		if c.svc != "" && c.svc != "shared" {
			page += "?service=" + url.QueryEscape(c.svc)
		}
	}
	fmt.Println(page)
	if only || !isTTY() {
		return
	}
	if !uc.knows(t) && !confirm(fmt.Sprintf("%s in this folder names that server, and you haven't used it before. Open it?", projectFileName)) {
		return
	}
	if !openBrowser(t.url, page) {
		note("no browser could be opened, use the address above")
	}
}
