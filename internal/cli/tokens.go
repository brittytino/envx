package cli

import (
	"fmt"
	"strings"
)

func cmdTokenCreate(args []string) {
	c := newScoped()
	var name, expires, ips string
	var days int
	c.opt(&name, "name", "name", "what it is for")
	c.opt(&expires, "expires", "days", "stop working after this many days (default never)")
	c.opt(&ips, "ips", "list", "only from these addresses or ranges, separated by commas")
	c.opt(&days, "expires-days", "days", "the same as --expires")
	asJSON := c.jsonFlag()
	c.none(args)
	if name == "" {
		misuse("add --name")
	}
	if expires != "" {
		days = parseDays("--expires", expires)
	}
	var allowed []string
	for _, s := range strings.FieldsFunc(ips, func(r rune) bool { return r == ',' || r == ' ' }) {
		allowed = append(allowed, s)
	}
	p := c.project()
	var out row // limited to an environment or a service only if they were named, not by the folder this is run in
	check(p.cl.do("POST", p.path("/tokens"), map[string]any{"name": name, "env": c.env, "service": c.svc, "expires_days": days, "allowed_ips": allowed}, &out))
	if *asJSON {
		printJSON(out)
		return
	}
	fmt.Println(out.str("token"))
	note("save it now, it isn't shown again. In CI, set it as ENVX_TOKEN together with ENVX_SERVER=%s", p.cl.base)
	if c.env == "" {
		note("it can read every environment. Add -e to limit it to one")
	}
	if days == 0 {
		note("it never expires. Add --expires 90 to change that")
	}
}

var issues = map[string]string{"expired": "expired", "expiring": "expires soon", "no_expiry": "never expires", "unused": "not used", "owner_left": "its owner left", "too_long": "lasts longer than allowed"}

func cmdTokenList(args []string) {
	c := newScoped()
	var all bool
	c.opt(&all, "all", "", "every project of the organization")
	asJSON := c.jsonFlag()
	c.none(args)
	p := c.project()
	list, lines := p.tokens(all), [][]string{}
	if *asJSON {
		printJSON(list)
		return
	}
	if len(list) == 0 {
		fmt.Println("No tokens. Create one: envx token create --name ci -e main --expires 90")
		return
	}
	for _, t := range list {
		var todo []string
		known, _ := t["issues"].([]any)
		for _, i := range known {
			s := row{"": i}.str("")
			todo = append(todo, firstNonEmpty(issues[s], words(s)))
		}
		where := firstNonEmpty(t.str("env"), "every environment") + " · " + firstNonEmpty(t.str("service"), "every service")
		if all {
			where = t.str("project") + " · " + where
		}
		lines = append(lines, []string{t.str("id"), t.str("name"), where, when(t.num("last_used")), day(t.num("expires_at")), t.str("allowed_ips"), firstNonEmpty(t.str("owner"), t.str("created_by")), strings.Join(todo, ", ")})
	}
	printTable([]string{"ID", "NAME", "READS", "LAST USED", "EXPIRES", "FROM", "OWNER", ""}, lines)
}

func (p *project) tokens(all bool) []row {
	path := p.path("/tokens")
	if all {
		path = "/api/orgs/" + p.pf.Org + "/tokens"
	}
	return p.cl.get(path).rows("tokens")
}

// pick finds an entry by id, or by name if only one has it.
func pick(list []row, what, word string) row {
	var found []row
	for _, x := range list {
		if x.str("id") == word {
			return x
		}
		if x.str("name") == word {
			found = append(found, x)
		}
	}
	switch len(found) {
	case 0:
		fail("there is no %s %q here", what, clean(word))
	case 1:
		return found[0]
	}
	var ids []string
	for _, x := range found {
		ids = append(ids, x.str("id"))
	}
	fail("%d of them are called %q. Name one by its id: %s", len(found), clean(word), strings.Join(ids, ", "))
	return nil
}

func cmdTokenRevoke(args []string) {
	c := newScoped()
	yes := c.yesFlag()
	pos := c.parse(args)
	if len(pos) != 1 {
		misuse("name one token. `envx token` lists them")
	}
	p := c.project()
	t := pick(p.tokens(false), "token", pos[0])
	if !*yes && isTTY() && !confirm(fmt.Sprintf("Stop the token %s (last used %s)?", t.str("name"), when(t.num("last_used")))) {
		fail("stopped, nothing was changed")
	}
	check(p.cl.do("DELETE", p.path("/tokens/"+esc(t.str("id"))), nil, nil))
	fmt.Printf("The token %s no longer works.\n", t.str("name"))
}

// ---------- CI without stored tokens ----------

func (p *project) trusts() row {
	var out row
	check(p.cl.newer(p.cl.do("GET", p.path("/trusts"), nil, &out)))
	return out
}

func cmdTrustList(args []string) {
	c := newScoped()
	asJSON := c.jsonFlag()
	c.none(args)
	p := c.project()
	d := p.trusts()
	list, lines := d.rows("trusts"), [][]string{}
	if *asJSON {
		printJSON(list)
		return
	}
	if len(list) == 0 {
		fmt.Println("No CI job gets in without a token. Trust one: envx trust add github <owner/repo> -e main")
		return
	}
	for _, t := range list {
		lines = append(lines, []string{t.str("id"), t.str("name"), t.str("provider"), t.str("repo"), firstNonEmpty(t.str("ref"), "every branch"),
			firstNonEmpty(t.str("env"), "every environment") + " · " + firstNonEmpty(t.str("service"), "every service"), when(t.num("last_used"))})
	}
	printTable([]string{"ID", "NAME", "WITH", "REPOSITORY", "FROM", "READS", "LAST USED"}, lines)
	if a := d.str("audience"); a != "" {
		fmt.Printf("Audience of the identity token: %s\n", a)
	}
}

func cmdTrustAdd(args []string) {
	c := newScoped()
	var name, ref, issuer string
	c.opt(&ref, "ref", "ref", "only this branch or tag, for example main, tag:v* or pull_request")
	c.opt(&name, "name", "name", "what to call it")
	c.opt(&issuer, "issuer", "url", "who signs the identity tokens (GitHub or GitLab on your own server, or custom)")
	asJSON := c.jsonFlag()
	pos := c.parse(args)
	if len(pos) != 2 || (pos[0] != "github" && pos[0] != "gitlab" && pos[0] != "custom") {
		misuse("name the kind and the repository")
	}
	if pos[0] == "custom" && issuer == "" {
		misuse("custom needs --issuer")
	}
	if c.env == "" {
		misuse("add -e: which environment may these jobs read?")
	}
	p := c.project()
	body := map[string]any{"provider": pos[0], "repo": pos[1], "env": c.env}
	for k, v := range map[string]string{"name": name, "ref": ref, "issuer": issuer, "service": c.svc} {
		if v != "" {
			body[k] = v
		}
	}
	var out row
	check(p.cl.newer(p.cl.do("POST", p.path("/trusts"), body, &out)))
	if *asJSON {
		printJSON(out)
		return
	}
	fmt.Printf("Jobs of %s can now read %s of %s/%s without a token.\n", clean(pos[1]), clean(c.env), p.pf.Org, p.pf.Project)
	if ref == "" {
		note("every branch can, also one that somebody pushes to try something. Add --ref main to limit it")
	}
}

func cmdTrustRemove(args []string) {
	c := newScoped()
	pos := c.parse(args)
	if len(pos) != 1 {
		misuse("name one entry. `envx trust` lists them")
	}
	p := c.project()
	t := pick(p.trusts().rows("trusts"), "trust", pos[0])
	check(p.cl.do("DELETE", p.path("/trusts/"+esc(t.str("id"))), nil, nil))
	fmt.Printf("%s is no longer trusted.\n", firstNonEmpty(t.str("name"), t.str("repo")))
}
