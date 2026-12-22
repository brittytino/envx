package cli

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// envForBranch implements `-e auto`. Pull requests always get dev, whatever they target.
func envForBranch() string {
	branch := ""
	switch {
	case os.Getenv("GITHUB_ACTIONS") == "true":
		if os.Getenv("GITHUB_REF_TYPE") == "tag" {
			fail("-e auto can't choose for a tag, name the environment (for example -e main)")
		}
		if strings.HasPrefix(os.Getenv("GITHUB_EVENT_NAME"), "pull_request") {
			return "dev"
		}
		branch = os.Getenv("GITHUB_REF_NAME")
	case os.Getenv("CI_COMMIT_BRANCH") != "": // GitLab
		branch = os.Getenv("CI_COMMIT_BRANCH")
	default:
		b, err := exec.Command("git", "symbolic-ref", "--short", "-q", "HEAD").Output()
		if err != nil {
			fail("-e auto needs a git branch, name the environment instead (for example -e dev)")
		}
		branch = strings.TrimSpace(string(b))
	}
	switch branch {
	case "main", "master", "production":
		return "main"
	case "stage", "staging":
		return "stage"
	}
	return "dev"
}

func cmdPromote(args []string) {
	c := newScoped()
	var changed, ask bool
	var reason string
	c.opt(&changed, "changed", "", "also variables that have a different value there")
	c.opt(&ask, "ask", "", "ask for each new value instead of copying it")
	c.opt(&reason, "reason", "text", "why, shown to whoever approves the change")
	yes := c.yesFlag()
	pos := c.parse(args)
	if len(pos) < 2 || pos[0] == pos[1] {
		misuse("name two different environments")
	}
	p := c.project()
	// the stored values of exactly this scope, so ${REFERENCES} are carried over as references
	hidden := false
	read := func(env string, target bool) map[string]string {
		var out struct {
			Secrets []struct{ Key, Value string }
		}
		err := p.cl.do("GET", p.path("/secrets"+q("env", env, "service", p.svc)), nil, &out)
		if target && status(err) == 403 && why(err) == "" {
			hidden = true // may still be allowed to propose; the server decides
			return nil
		}
		check(err)
		m := map[string]string{}
		for _, s := range out.Secrets {
			m[s.Key] = s.Value
		}
		return m
	}
	from, to := read(pos[0], false), read(pos[1], true)
	if hidden { // closed, but the names show what is missing there
		if len(pos) == 2 {
			to = p.names(pos[1])
		}
		if changed {
			fail("you can't open %s, so envx can't tell which values are different there. Name them: envx promote %s %s KEY ...", pos[1], pos[0], pos[1])
		}
	}
	set := map[string]string{}
	if keys := pos[2:]; len(keys) > 0 {
		for _, k := range keys {
			v, ok := from[k]
			if !ok {
				fail("%s is not set in %s", k, pos[0])
			}
			set[k] = v
		}
	} else {
		for k, v := range from {
			if old, ok := to[k]; !ok || (changed && old != v) {
				set[k] = v
			}
		}
	}
	skipped := 0
	for _, k := range mapKeys(from) {
		old, exists := to[k]
		_, picked := set[k]
		switch {
		case picked && !exists:
			if hidden {
				fmt.Printf("  propose %s\n", k)
			} else {
				fmt.Printf("  add     %s\n", k)
			}
		case picked && old != from[k]:
			fmt.Printf("  change  %s\n", k)
		case picked:
			delete(set, k)
		case exists && !hidden && old != from[k]:
			skipped++
		}
	}
	p.env = pos[1]
	if skipped > 0 {
		fmt.Printf("%d with a different value in %s left alone (use --changed, or name them).\n", skipped, pos[1])
	}
	if len(set) == 0 {
		fmt.Printf("Nothing to promote  [%s]\n", p.describe())
		return
	}
	if ask {
		if !isTTY() {
			fail("--ask needs a terminal. In a script use envx set KEY=VALUE")
		}
		fmt.Printf("Type the value for %s. Press Enter to leave one out.\n", p.describe())
		for _, k := range mapKeys(set) {
			if set[k] = promptSecret("  "+k+": ", k); set[k] == "" {
				delete(set, k)
			}
		}
		if len(set) == 0 {
			fmt.Println("Nothing to promote")
			return
		}
	}
	guardProd(p, *yes, fmt.Sprintf("Write %s to %s?", plural(len(set), "variable"), p.describe()))
	res, err := p.upload(changes{set: set, reason: reason})
	check(err)
	fmt.Printf("%s  [%s]\n", res, p.describe())
}
