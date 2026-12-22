package cli

import (
	"fmt"
	"os"
	"os/exec"
	"sort"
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
	c := newCommon("promote")
	var yes, changed bool
	c.fs.BoolVar(&yes, "yes", false, "")
	c.fs.BoolVar(&changed, "changed", false, "")
	pos := c.parse(args)
	if len(pos) < 2 || pos[0] == pos[1] {
		fail("usage: envx promote <from> <to> [KEY ...] [-s service] [--changed]   e.g. envx promote dev stage")
	}
	p := c.project()
	// the stored values of exactly this scope, so ${REFERENCES} are carried over as references
	hidden := false
	read := func(env string, target bool) map[string]string {
		var out struct {
			Secrets []struct{ Key, Value string }
		}
		err := p.cl.do("GET", p.path("/secrets"+q("env", env, "service", p.svc)), nil, &out)
		if ae, ok := err.(*apiError); target && ok && ae.Status == 403 {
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
	if hidden && len(pos) == 2 {
		fail("you can't open %s, so name what you want to promote: envx promote %s %s KEY ...", pos[1], pos[0], pos[1])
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
	names := make([]string, 0, len(from))
	for k := range from {
		names = append(names, k)
	}
	sort.Strings(names)
	skipped := 0
	for _, k := range names {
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
		case exists && old != from[k]:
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
	guardProd(p, yes, fmt.Sprintf("Write these %d variable(s) to %s?", len(set), p.describe()))
	fmt.Printf("%s  [%s]\n", p.put(set, nil, false), p.describe())
}
