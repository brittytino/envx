package cli

import (
	"fmt"
	"os"
	"slices"
	"strings"
)

// ---------- temporary access ----------

func cmdAccessRequest(args []string) {
	c := newScoped()
	var reason string
	var hours int
	var write, emergency bool
	c.opt(&reason, "reason", "text", "why you need it")
	c.opt(&hours, "hours", "number", "for how long (default 8, or what the organization allows)")
	c.opt(&write, "write", "", "also change variables")
	c.opt(&emergency, "emergency", "", "open it now for one hour; every admin is told")
	c.none(args)
	if strings.TrimSpace(reason) == "" {
		misuse("add --reason \"...\": the person who decides needs to know why")
	}
	if c.env == "" && os.Getenv("ENVX_ENV") == "" {
		c.env = "main" // dev is open to everybody anyway
	}
	p := c.project()
	level := "read"
	if write {
		level = "write"
	}
	var out row
	check(p.cl.do("POST", p.path("/grants"), map[string]any{"env": p.env, "level": level, "reason": reason, "hours": hours, "emergency": emergency}, &out))
	if out.str("status") == "active" {
		fmt.Printf("%s of %s/%s is open to you until %s. The admins were told why.\n", p.env, p.pf.Org, p.pf.Project, when(out.num("expires_at")))
		return
	}
	fmt.Printf("Asked for %s access to %s of %s/%s. An admin can allow it: envx access approve %s\n", level, p.env, p.pf.Org, p.pf.Project, out.str("id"))
}

func grantLine(g row) []string {
	left := when(g.num("created_at"))
	if g.str("status") == "active" {
		left = "until " + when(g.num("expires_at"))
	}
	level := g.str("level")
	if g.is("emergency") {
		level += " (emergency)"
	}
	return []string{g.str("id"), g.str("status"), g.str("user"), g.str("project") + "/" + g.str("env"), level, g.str("hours") + "h", left, g.str("reason")}
}

var grantHead = []string{"ID", "STATUS", "WHO", "WHERE", "ACCESS", "FOR", "WHEN", "WHY"}

func cmdAccessList(args []string) {
	c := newCommon()
	org := c.orgFlag()
	var all bool
	c.opt(&all, "all", "", "also those that are over")
	asJSON := c.jsonFlag()
	c.none(args)
	cl := c.client()
	list, lines := []row{}, [][]string{}
	for _, g := range cl.get("/api/orgs/" + esc(cl.oneOrg(*org)) + "/grants").rows("grants") {
		if s := g.str("status"); all || s == "pending" || s == "active" {
			list = append(list, g)
			lines = append(lines, grantLine(g))
		}
	}
	if *asJSON {
		printJSON(list)
		return
	}
	if len(list) == 0 {
		fmt.Println("Nobody is asking for access, and nobody has temporary access.")
		return
	}
	printTable(grantHead, lines)
}

func cmdAccessDecide(verb string, args []string) {
	c := newCommon()
	org := c.orgFlag()
	pos := c.parse(args)
	if len(pos) != 1 {
		misuse("name one request. `envx access` lists them")
	}
	cl := c.client()
	check(cl.do("POST", "/api/orgs/"+esc(cl.oneOrg(*org))+"/grants/"+esc(pos[0])+"/"+verb, nil, nil))
	fmt.Println(map[string]string{"approve": "Allowed.", "deny": "Refused.", "revoke": "Ended."}[verb])
}

// ---------- what waits for me ----------

func cmdApprovals(args []string) {
	c := newCommon()
	org := c.orgFlag()
	asJSON := c.jsonFlag()
	c.none(args)
	cl := c.client()
	changes, access, todo := []row{}, []row{}, int64(0)
	orgs := cl.orgs(*org)
	for _, o := range orgs {
		var box row
		if err := cl.do("GET", "/api/orgs/"+esc(o)+"/inbox", nil, &box); why(err) != "" && len(orgs) > 1 {
			note("%s: %v", o, err)
			continue
		} else {
			check(err)
		}
		for _, x := range box.rows("changes") {
			x["org"] = o
			changes = append(changes, x)
		}
		for _, x := range box.rows("access") {
			x["org"] = o
			access = append(access, x)
		}
		todo += box.num("todo")
	}
	if *asJSON {
		printJSON(row{"changes": changes, "access": access, "todo": todo})
		return
	}
	if todo == 0 {
		fmt.Println("Nothing waits for you.")
	}
	where := func(x row) string {
		s := x.str("project") + "/" + x.str("env")
		if len(orgs) > 1 {
			s = x.str("org") + "/" + s
		}
		return s
	}
	var ask, own [][]string
	for _, x := range changes {
		l := []string{"  " + x.str("id"), where(x) + " · " + firstNonEmpty(x.str("service"), "shared"), x.str("summary"), "by " + x.str("created_by"), when(x.num("created_at")), x.str("note")}
		if x.is("can_review") {
			ask = append(ask, l)
		} else {
			own = append(own, l)
		}
	}
	if len(ask) > 0 {
		fmt.Println("Changes   (envx changes show|approve|reject <id>, in the project's folder)")
		printTable(nil, ask)
	}
	ask = nil
	for _, x := range access {
		l := []string{"  " + x.str("id"), where(x), x.str("level") + " for " + x.str("hours") + "h", "by " + x.str("user"), when(x.num("created_at")), x.str("reason")}
		if x.is("can_decide") {
			ask = append(ask, l)
		} else {
			own = append(own, l)
		}
	}
	if len(ask) > 0 {
		fmt.Println("Access   (envx access approve|deny <id>)")
		printTable(nil, ask)
	}
	if len(own) > 0 {
		fmt.Println("Yours, waiting for somebody else")
		printTable(nil, own)
	}
}

// ---------- change requests ----------

func cmdChangesList(args []string) {
	c := newScoped()
	var all bool
	c.opt(&all, "all", "", "also those that were decided")
	asJSON := c.jsonFlag()
	c.none(args)
	p := c.project()
	list, lines := []row{}, [][]string{}
	for _, x := range p.cl.get(p.path("/changes")).rows("changes") {
		if x.str("status") != "pending" && !all {
			continue
		}
		list = append(list, x)
		lines = append(lines, []string{x.str("id"), x.str("status"), x.str("env") + " · " + firstNonEmpty(x.str("service"), "shared"), x.str("summary"), "by " + x.str("created_by"), when(x.num("created_at")), x.str("note")})
	}
	if *asJSON {
		printJSON(list)
		return
	}
	if len(list) == 0 {
		fmt.Println("No changes are waiting for approval.")
		return
	}
	printTable(nil, lines)
}

func cmdChangesShow(args []string) {
	c := newScoped()
	var reveal bool
	c.opt(&reveal, "reveal", "", "show the values")
	asJSON := c.jsonFlag()
	pos := c.parse(args)
	if len(pos) != 1 {
		misuse("name one change. `envx changes` lists them")
	}
	p := c.project()
	d := p.cl.get(p.path("/changes/" + esc(pos[0])))
	set, _ := d["set"].(map[string]any)
	cur, canSee := d["current"].(map[string]any)
	if *asJSON {
		if !reveal {
			d["set"] = mapKeys(set)
			if canSee {
				d["current"] = mapKeys(cur)
			}
		}
		printJSON(d)
		return
	}
	fmt.Printf("%s, requested by %s\n", d.str("status"), d.str("created_by"))
	if n := d.str("note"); n != "" {
		fmt.Printf("Why: %s\n", n)
	}
	stale := strings.Split(d.str("stale"), ", ")
	lines := [][]string{}
	text := func(v any) string { s, _ := v.(string); return shown(s, reveal) }
	for _, k := range mapKeys(set) {
		what, was := "set", ""
		if canSee {
			what = "add"
			if old, ok := cur[k]; ok {
				what, was = "change", "was "+text(old)
				if old == set[k] {
					what = "same"
				}
			}
		}
		warn := ""
		if slices.Contains(stale, k) {
			warn = "changed again since"
		}
		if !reveal {
			was = ""
		}
		lines = append(lines, []string{"  " + what, clean(k), text(set[k]), was, warn})
	}
	del, _ := d["delete"].([]any)
	for _, k := range del {
		lines = append(lines, []string{"  delete", row{"": k}.str("")})
	}
	for _, k := range strings.Split(d.str("also_deletes"), ", ") {
		if k != "" {
			lines = append(lines, []string{"  delete", k})
		}
	}
	printTable(nil, lines)
	if d.is("replace") {
		fmt.Println("  and delete everything else in this scope")
	}
}

func cmdChangesDecide(verb string, args []string) {
	c := newScoped()
	var text string
	var force bool
	c.opt(&text, "note", "text", "a word to the person who asked")
	if verb == "approve" {
		c.opt(&force, "force", "", "even if a newer value would be overwritten")
	}
	pos := c.parse(args)
	if len(pos) != 1 {
		misuse("name one change. `envx changes` lists them")
	}
	p := c.project()
	err := p.cl.do("POST", p.path("/changes/"+esc(pos[0])+"/"+verb), map[string]any{"note": text, "force": force}, nil)
	if why(err) == "stale" {
		fail("%v.\nLook at it first: envx changes show %s. To approve it anyway, add --force", err, clean(pos[0]))
	}
	check(err)
	fmt.Println(map[string]string{"approve": "Approved and applied.", "reject": "Rejected."}[verb])
}
