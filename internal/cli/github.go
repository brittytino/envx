package cli

import (
	"fmt"
	"os"
	"strings"
	"time"
)

// ---------- envx github ... ----------

func cmdGitHubConnect(args []string) {
	c := newScoped()
	var token string
	c.opt(&token, "token", "token", "the GitHub token; better leave this out and paste it when asked")
	pos := c.parse(args)
	if len(pos) != 1 {
		misuse("name the repository")
	}
	p := c.project()
	if token = firstNonEmpty(token, os.Getenv("ENVX_GITHUB_TOKEN")); token == "" {
		token = promptSecret("GitHub token (fine-grained, Secrets: read and write; hidden): ", "GitHub token")
	}
	var out row
	check(p.cl.do("PUT", p.path("/github"), map[string]string{"repo": pos[0], "token": token}, &out))
	vis := "public"
	if out.is("private") {
		vis = "private"
	}
	fmt.Printf("Connected to %s (%s repository).\nNext: envx github add -e main [-s api] [--environment production]\n", out.str("repo"), vis)
}

func cmdGitHubAdd(args []string) {
	c := newScoped()
	var ghEnv, prefix string
	var noAuto bool
	c.opt(&ghEnv, "environment", "name", "a GitHub environment instead of the repository's own secrets")
	c.opt(&prefix, "prefix", "text", "put this before every name")
	c.opt(&noAuto, "no-auto", "", "only update when told to, not on every change")
	c.none(args)
	p := c.project()
	check(p.cl.do("POST", p.path("/github/targets"), map[string]any{"env": p.env, "service": p.svc, "github_environment": ghEnv, "prefix": prefix, "auto": !noAuto}, nil))
	dest, auto := "repository secrets", " (updated on every change)"
	if ghEnv != "" {
		dest = "GitHub environment " + ghEnv
	}
	if noAuto {
		auto = ""
	}
	fmt.Printf("%s → %s%s. To send it now: envx github sync\n", p.describe(), dest, auto)
}

func githubDest(t row) string {
	if e := t.str("github_environment"); e != "" {
		return "environment " + e
	}
	return "repository secrets"
}

func cmdGitHubSync(args []string) {
	c := newScoped()
	var noWait bool
	c.opt(&noWait, "no-wait", "", "don't wait for the result")
	c.none(args)
	p := c.project()
	var out row
	check(p.cl.do("POST", p.path("/github/sync"), map[string]string{}, &out))
	bad := false
	if _, queued := out["queued"]; queued {
		if noWait {
			fmt.Printf("%s will be updated in a moment. See: envx github\n", plural(int(out.num("queued")), "target"))
			return
		}
		for waited := time.Duration(0); ; waited += time.Second {
			targets := p.cl.get(p.path("/github")).rows("targets")
			busy := 0
			for _, t := range targets {
				if s := t.str("state"); s == "queued" || s == "running" {
					busy++
				}
			}
			if busy > 0 && waited < 2*time.Minute {
				pause(time.Second)
				continue
			}
			for _, t := range targets {
				line := fmt.Sprintf("%s · %s → %s", t.str("env"), firstNonEmpty(t.str("service"), "shared"), githubDest(t))
				switch t.str("state") {
				case "error":
					bad = true
					fmt.Printf("failed  %s: %s\n", line, t.str("last_status"))
				case "queued", "running":
					bad = true
					fmt.Printf("busy    %s: still working, see envx github\n", line)
				default:
					fmt.Printf("ok      %s: %s\n", line, plural(int(t.num("synced")), "secret"))
				}
			}
			break
		}
	}
	for _, r := range out.rows("results") { // servers before 0.3 answer when they are done
		if e := r.str("error"); e != "" {
			bad = true
			fmt.Printf("failed  %s: %s\n", r.str("target"), e)
			continue
		}
		line := fmt.Sprintf("ok      %s: %s set, %s removed", r.str("target"), r.str("set"), r.str("deleted"))
		if s := r.str("skipped"); s != "" {
			line += "; left out, GitHub doesn't allow these names: " + s
		}
		fmt.Println(line)
	}
	if bad {
		exit(1)
	}
}

func cmdGitHubStatus(args []string) {
	c := newScoped()
	asJSON := c.jsonFlag()
	c.none(args)
	p := c.project()
	st := p.cl.get(p.path("/github"))
	if *asJSON {
		printJSON(st)
		return
	}
	if !st.is("connected") {
		fmt.Println("GitHub is not connected. Run: envx github connect <owner/repo>")
		return
	}
	fmt.Printf("Repository: %s\n", st.str("repo"))
	if by := st.str("token_by"); by != "" {
		fmt.Printf("GitHub token: from %s, %s\n", by, when(st.num("token_at")))
	}
	lines := [][]string{}
	for _, t := range st.rows("targets") {
		auto := "on every change"
		if !t.is("auto") {
			auto = "when told to"
		}
		lines = append(lines, []string{t.str("id"), t.str("env") + " · " + firstNonEmpty(t.str("service"), "shared"), githubDest(t), t.str("prefix"), auto,
			plural(int(t.num("synced")), "secret"), when(t.num("last_sync_at")), strings.TrimSpace(t.str("state") + " " + t.str("last_status"))})
	}
	printTable([]string{"ID", "FROM", "TO", "PREFIX", "UPDATED", "HOLDS", "LAST", "STATUS"}, lines)
}

func cmdGitHubRemove(args []string) {
	c := newScoped()
	var purge bool
	c.opt(&purge, "purge", "", "also delete the secrets that envx created there")
	pos := c.parse(args)
	if len(pos) != 1 {
		misuse("name one entry. `envx github` lists them")
	}
	p := c.project()
	check(p.cl.do("DELETE", p.path("/github/targets/"+esc(pos[0])+purgeQuery(purge)), nil, nil))
	fmt.Println("Removed. " + purgeText(purge))
}

func cmdGitHubDisconnect(args []string) {
	c := newScoped()
	var purge bool
	c.opt(&purge, "purge", "", "also delete the secrets that envx created there")
	c.none(args)
	p := c.project()
	check(p.cl.do("DELETE", p.path("/github"+purgeQuery(purge)), nil, nil))
	fmt.Println("Disconnected. " + purgeText(purge))
}

func purgeQuery(purge bool) string {
	if purge {
		return "?purge=1"
	}
	return ""
}

func purgeText(purge bool) string {
	if purge {
		return "The secrets that envx created in GitHub are deleted."
	}
	return "The secrets in GitHub stay as they are."
}
