package cli

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// ---------- browser-approved login (works for GitHub-only accounts too) ----------

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start() // best effort; the URL is printed anyway
}

func webLogin(srv string) string {
	cl := newClient(srv, "")
	host, _ := os.Hostname()
	var st struct {
		Code     string `json:"code"`
		UserCode string `json:"user_code"`
		URL      string `json:"url"`
		Interval int    `json:"interval"`
	}
	check(cl.do("POST", "/api/auth/cli/start", map[string]string{"device": host}, &st))
	fmt.Fprintf(os.Stderr, "\nOpen this page and sign in (GitHub or password):\n\n  %s\n\nConfirm that it shows this code:  %s\n\nWaiting for approval…\n", st.URL, st.UserCode)
	openBrowser(st.URL)
	if st.Interval < 1 {
		st.Interval = 2
	}
	deadline := time.Now().Add(10 * time.Minute)
	for time.Now().Before(deadline) {
		time.Sleep(time.Duration(st.Interval) * time.Second)
		b, err := cl.req("POST", "/api/auth/cli/poll", map[string]string{"code": st.Code})
		if err != nil {
			fail("%v", err)
		}
		var out struct{ Token string }
		if jsonUnmarshal(b, &out); out.Token != "" {
			return out.Token
		}
	}
	fail("timed out waiting for approval")
	return ""
}

// ---------- envx github ... ----------

type ghTarget struct {
	ID                string
	Env, Service      string
	GitHubEnvironment string `json:"github_environment"`
	Prefix            string
	Auto              bool
	Synced            int
	LastSyncAt        int64  `json:"last_sync_at"`
	LastStatus        string `json:"last_status"`
}

type ghStatus struct {
	Connected bool
	Repo      string
	Targets   []ghTarget
}

func cmdGitHub(args []string) {
	if len(args) == 0 {
		fail("usage: envx github <connect|add|sync|status|disconnect>")
	}
	sub, rest := args[0], args[1:]
	c := newCommon("github")
	switch sub {
	case "connect":
		var token string
		c.fs.StringVar(&token, "token", "", "")
		pos := c.parse(rest)
		if len(pos) != 1 {
			fail("usage: envx github connect <owner/repo> [--token <fine-grained token>]\n  The token needs 'Secrets: Read and write' (and 'Administration: write' only if you use GitHub environments).")
		}
		p := c.project()
		if token == "" {
			token = os.Getenv("ENVX_GITHUB_TOKEN")
		}
		if token == "" {
			token = promptSecret("GitHub token (fine-grained, Secrets: read & write): ")
		}
		var out struct {
			Repo    string
			Private bool
		}
		check(p.cl.do("PUT", p.path("/github"), map[string]string{"repo": pos[0], "token": token}, &out))
		vis := "public"
		if out.Private {
			vis = "private"
		}
		fmt.Printf("Connected to %s (%s repository).\nNext: envx github add -e production [-s api] [--environment production]\n", out.Repo, vis)

	case "add":
		var ghEnv, prefix string
		var noAuto bool
		c.fs.StringVar(&ghEnv, "environment", "", "")
		c.fs.StringVar(&prefix, "prefix", "", "")
		c.fs.BoolVar(&noAuto, "no-auto", false, "")
		c.parse(rest)
		p := c.project()
		auto := !noAuto
		check(p.cl.do("POST", p.path("/github/targets"), map[string]any{"env": p.env, "service": p.svc, "github_environment": ghEnv, "prefix": prefix, "auto": auto}, nil))
		dest := "repository secrets"
		if ghEnv != "" {
			dest = "GitHub environment " + ghEnv
		}
		fmt.Printf("%s → %s%s. Run `envx github sync` to push now.\n", p.describe(), dest, map[bool]string{true: " (auto-sync on every change)", false: ""}[auto])

	case "sync":
		c.parse(rest)
		p := c.project()
		var out struct {
			Results []struct {
				Target       string
				Set, Deleted int
				Skipped      []string
				Error        string
			}
		}
		check(p.cl.do("POST", p.path("/github/sync"), map[string]string{}, &out))
		bad := false
		for _, r := range out.Results {
			if r.Error != "" {
				bad = true
				fmt.Printf("✗ %s: %s\n", r.Target, r.Error)
				continue
			}
			line := fmt.Sprintf("✓ %s: %d set, %d removed", r.Target, r.Set, r.Deleted)
			if len(r.Skipped) > 0 {
				line += " — skipped (invalid GitHub secret name): " + strings.Join(r.Skipped, ", ")
			}
			fmt.Println(line)
		}
		if bad {
			os.Exit(1)
		}

	case "status", "ls":
		c.parse(rest)
		p := c.project()
		var st ghStatus
		check(p.cl.do("GET", p.path("/github"), nil, &st))
		if !st.Connected {
			fmt.Println("GitHub is not connected. Run: envx github connect <owner/repo>")
			return
		}
		fmt.Printf("Repository: %s\n", st.Repo)
		for _, t := range st.Targets {
			svc := t.Service
			if svc == "" {
				svc = "shared"
			}
			dest := "repo secrets"
			if t.GitHubEnvironment != "" {
				dest = "env " + t.GitHubEnvironment
			}
			when := "never"
			if t.LastSyncAt > 0 {
				when = time.Unix(t.LastSyncAt, 0).Format("2006-01-02 15:04")
			}
			fmt.Printf("  %-12s %-10s → %-18s auto=%-5v %d synced · %s · %s\n", t.Env, svc, dest, t.Auto, t.Synced, when, t.LastStatus)
		}

	case "disconnect":
		c.parse(rest)
		p := c.project()
		check(p.cl.do("DELETE", p.path("/github"), nil, nil))
		fmt.Println("Disconnected. Secrets already created in GitHub were left in place.")

	default:
		fail("unknown github command %q", sub)
	}
}

// githubEnv renders the $GITHUB_ENV file format and masks every value in the job log (masks go to stderr,
// which the runner also reads). The delimiter is random so a value can't inject extra variables.
func githubEnv(m map[string]string) string {
	esc := strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A")
	rnd := make([]byte, 16)
	rand.Read(rnd)
	delim := "envx_" + hex.EncodeToString(rnd)
	var b strings.Builder
	for k, v := range m {
		if strings.HasPrefix(k, "GITHUB_") || strings.HasPrefix(k, "RUNNER_") || k == "NODE_OPTIONS" {
			fmt.Fprintf(os.Stderr, "envx: skipping %s (reserved by GitHub)\n", k)
			continue
		}
		if len(v) > 3 { // masking "1" or "on" would garble the whole log
			fmt.Fprintf(os.Stderr, "::add-mask::%s\n", esc.Replace(v))
			for _, line := range strings.Split(v, "\n") {
				if strings.Contains(v, "\n") && len(line) > 3 {
					fmt.Fprintf(os.Stderr, "::add-mask::%s\n", esc.Replace(line))
				}
			}
		}
		fmt.Fprintf(&b, "%s<<%s\n%s\n%s\n", k, delim, v, delim)
	}
	return b.String()
}
