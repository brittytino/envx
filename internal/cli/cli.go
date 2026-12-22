// Package cli implements the envx command-line client.
package cli

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/brittytino/envx/internal/brand"
	"github.com/brittytino/envx/internal/dotenv"
	"golang.org/x/term"
)

const usage = `envx — share environment variables with your whole team, everywhere.

Usage: envx <command> [flags]

Getting started
  login [--web]         sign in (password, or --web for GitHub / browser approval)
  init                  link this folder to a project (writes .envx.json — safe to commit)
  init --scan           monorepo: find every .env* in sub-folders, create services, upload them

Everyday
  run -- <cmd>          run a command with variables injected (nothing written to disk)
  pull                  write variables to .env   (--all: every service folder in a monorepo)
  push [file]           upload a .env file (default .env)
  set KEY=VALUE ...     set variables              unset KEY ...   delete variables
  get KEY               print one variable         ls              list keys (--reveal for values)
  diff <envA> <envB>    show keys missing / different between environments
  promote <from> <to>   move variables along dev -> stage -> main (adds what is missing;
                        name keys to choose, or --changed to include different values)
  services              list / add (services add <name> <path>) monorepo services

Safety
  scan [--history]      find real secret values leaked into this git repo (exit code 1 if any)
  changes               list change requests; changes show|approve|reject <id>

Admin
  token create          create a read-only token for CI / servers
  github connect|add|sync|status   sync variables to GitHub Actions secrets
  invite <email>        create an invite link for an organization
  whoami | logout | projects | keygen | server
  admin reset-password|backup|test-email   (run on the server itself)

Common flags: -e/--env dev|stage|main   -s/--service <service>
              -e auto picks by git branch: main -> main, stage -> stage, anything else -> dev
Environment:  ENVX_SERVER, ENVX_TOKEN, ENVX_ENV, ENVX_SERVICE
`

func Run(args []string) (code int) {
	defer func() {
		if r := recover(); r != nil {
			if e, ok := r.(cliError); ok {
				fmt.Fprintln(os.Stderr, brand.Name+": "+e.msg)
				code = 1
				return
			}
			panic(r)
		}
	}()
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Print(usage)
		return 0
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "version", "--version", "-v":
		fmt.Println(brand.Name, brand.Version)
	case "login":
		cmdLogin(rest)
	case "logout":
		cmdLogout()
	case "whoami":
		cmdWhoami()
	case "projects":
		cmdProjects()
	case "init":
		cmdInit(rest)
	case "pull":
		cmdPull(rest)
	case "push":
		cmdPush(rest)
	case "run":
		return cmdRun(rest)
	case "set":
		cmdSet(rest)
	case "unset":
		cmdUnset(rest)
	case "get":
		cmdGet(rest)
	case "ls", "list":
		cmdLs(rest)
	case "diff":
		cmdDiff(rest)
	case "services":
		cmdServices(rest)
	case "token":
		cmdToken(rest)
	case "github", "gh":
		cmdGitHub(rest)
	case "promote":
		cmdPromote(rest)
	case "changes":
		cmdChanges(rest)
	case "scan":
		return cmdScan(rest)
	case "invite":
		cmdInvite(rest)
	default:
		fmt.Fprintf(os.Stderr, "%s: unknown command %q\n\n%s", brand.Name, cmd, usage)
		return 2
	}
	return 0
}

type cliError struct{ msg string }

func fail(f string, a ...any) { panic(cliError{fmt.Sprintf(f, a...)}) }
func check(err error) {
	if err != nil {
		fail("%v", err)
	}
}

// ---------- shared context ----------

type common struct {
	env, svc, server string
	fs               *flag.FlagSet
}

func newCommon(name string) *common {
	c := &common{fs: flag.NewFlagSet(name, flag.ContinueOnError)}
	c.fs.SetOutput(io.Discard)
	c.fs.StringVar(&c.env, "e", "", "")
	c.fs.StringVar(&c.env, "env", "", "")
	c.fs.StringVar(&c.svc, "s", "", "")
	c.fs.StringVar(&c.svc, "service", "", "")
	c.fs.StringVar(&c.server, "server", "", "")
	return c
}

func (c *common) parse(args []string) []string {
	// allow flags after positional args (envx set KEY=1 -e prod)
	var pos []string
	for {
		if err := c.fs.Parse(args); err != nil {
			fail("%v", err)
		}
		rest := c.fs.Args()
		if len(rest) == 0 {
			return pos
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

type project struct {
	cl       *client
	pf       *projectFile
	root     string
	env, svc string
}

func (p *project) path(suffix string) string {
	return "/api/orgs/" + p.pf.Org + "/projects/" + p.pf.Project + suffix
}

func serverURL(flagVal string, pf *projectFile, uc *userConfig) string {
	for _, s := range []string{flagVal, os.Getenv("ENVX_SERVER")} {
		if s != "" {
			return s
		}
	}
	if pf != nil && pf.Server != "" {
		return pf.Server
	}
	return uc.Server
}

func tokenFor(server string, uc *userConfig) string {
	if t := os.Getenv("ENVX_TOKEN"); t != "" {
		return t
	}
	return uc.Tokens[strings.TrimRight(server, "/")]
}

func (c *common) project() *project {
	cwd, err := os.Getwd()
	check(err)
	pf, root, err := findProjectFile(cwd)
	check(err)
	if pf == nil {
		fail("no %s found here or in a parent folder — run `envx init` in your repo root first", projectFileName)
	}
	uc := loadUserConfig()
	srv := serverURL(c.server, pf, uc)
	if srv == "" {
		fail("no server configured — run `envx login`")
	}
	tok := tokenFor(srv, uc)
	if tok == "" {
		fail("not logged in to %s — run `envx login` (or set ENVX_TOKEN)", srv)
	}
	p := &project{cl: newClient(srv, tok), pf: pf, root: root}
	p.env = firstNonEmpty(c.env, os.Getenv("ENVX_ENV"), pf.Environment, "dev")
	if p.env == "auto" {
		p.env = envForBranch()
	}
	switch {
	case c.svc != "":
		p.svc = c.svc
	case os.Getenv("ENVX_SERVICE") != "":
		p.svc = os.Getenv("ENVX_SERVICE")
	default:
		if rel, err := filepath.Rel(root, cwd); err == nil {
			p.svc = pf.serviceForDir(rel)
		}
	}
	if p.svc == "shared" {
		p.svc = ""
	}
	return p
}

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}

func (p *project) describe() string {
	s := p.svc
	if s == "" {
		s = "shared"
	}
	return p.pf.Org + "/" + p.pf.Project + " · " + p.env + " · " + s
}

func (p *project) export(env, svc string) map[string]string {
	m := map[string]string{}
	check(p.cl.do("GET", p.path("/secrets/export"+q("env", env, "service", svc, "format", "json")), nil, &m))
	return m
}

type changeResult struct {
	Created, Updated, Deleted []string
	Unchanged, Skipped        int
	Pending                   bool
	ID                        string
}

func (r changeResult) String() string {
	if r.Pending {
		return "Sent for approval — a teammate must run `envx changes approve " + r.ID + "` (or use the web UI)"
	}
	return fmt.Sprintf("%d added, %d updated, %d deleted, %d unchanged", len(r.Created), len(r.Updated), len(r.Deleted), r.Unchanged)
}

func (p *project) put(set map[string]string, del []string, replace bool) changeResult {
	var res changeResult
	check(p.cl.do("PUT", p.path("/secrets"), map[string]any{"env": p.env, "service": p.svc, "set": set, "delete": del, "replace": replace}, &res))
	return res
}

// ---------- prompts ----------

var stdin = bufio.NewReader(os.Stdin)

func isTTY() bool { return term.IsTerminal(int(os.Stdin.Fd())) }

func prompt(label string) string {
	fmt.Fprint(os.Stderr, label)
	s, _ := stdin.ReadString('\n')
	return strings.TrimSpace(s)
}

func promptSecret(label string) string {
	fmt.Fprint(os.Stderr, label)
	if isTTY() {
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		check(err)
		return string(b)
	}
	s, _ := stdin.ReadString('\n')
	return strings.TrimRight(s, "\r\n")
}

func confirm(label string) bool {
	if !isTTY() {
		return false
	}
	a := strings.ToLower(prompt(label + " [y/N] "))
	return a == "y" || a == "yes"
}

// ---------- auth commands ----------

func cmdLogin(args []string) {
	c := newCommon("login")
	var email, password, token string
	var web bool
	c.fs.BoolVar(&web, "web", false, "")
	c.fs.StringVar(&email, "email", "", "")
	c.fs.StringVar(&password, "password", "", "")
	c.fs.StringVar(&token, "token", "", "")
	c.parse(args)
	uc := loadUserConfig()
	cwd, _ := os.Getwd()
	pf, _, _ := findProjectFile(cwd)
	srv := serverURL(c.server, pf, uc)
	if srv == "" {
		srv = prompt("Server URL (e.g. https://env.example.com): ")
	}
	srv = strings.TrimRight(srv, "/")
	if srv == "" {
		fail("server URL required")
	}
	if !strings.HasPrefix(srv, "http") {
		srv = "https://" + srv
	}
	if token == "" && !web && email == "" && password == "" {
		email = prompt("Email (leave empty to sign in with your browser / GitHub): ")
		web = email == ""
	}
	if web && token == "" {
		token = webLogin(srv)
	}
	if token == "" {
		if email == "" {
			email = prompt("Email: ")
		}
		if password == "" {
			password = promptSecret("Password: ")
		}
		host, _ := os.Hostname()
		var out struct {
			Token string
			User  struct{ Email string }
		}
		body := map[string]string{"email": email, "password": password, "client": "cli", "device": host}
		err := newClient(srv, "").do("POST", "/api/auth/login", body, &out)
		if ae, ok := err.(*apiError); ok && ae.OTP {
			body["otp"] = prompt("Two-factor code: ")
			err = newClient(srv, "").do("POST", "/api/auth/login", body, &out)
		}
		check(err)
		token = out.Token
	}
	uc.Server = srv
	uc.Tokens[srv] = token
	check(uc.save())
	fmt.Printf("Logged in to %s\n", srv)
}

func cmdLogout() {
	uc := loadUserConfig()
	srv := serverURL("", nil, uc)
	if t, ok := uc.Tokens[srv]; ok {
		newClient(srv, t).req("POST", "/api/auth/logout", nil)
		delete(uc.Tokens, srv)
		check(uc.save())
	}
	fmt.Println("Logged out.")
}

func authedClient(c *common) *client {
	cwd, _ := os.Getwd()
	pf, _, _ := findProjectFile(cwd)
	uc := loadUserConfig()
	srv := serverURL(c.server, pf, uc)
	if srv == "" {
		fail("no server configured — run `envx login`")
	}
	tok := tokenFor(srv, uc)
	if tok == "" {
		fail("not logged in to %s — run `envx login`", srv)
	}
	return newClient(srv, tok)
}

type meResp struct {
	User struct{ Email, Name string }
	Orgs []struct {
		Slug, Name string
		Personal   bool
		Role       string
	}
}

func cmdWhoami() {
	c := newCommon("whoami")
	var me meResp
	cl := authedClient(c)
	check(cl.do("GET", "/api/me", nil, &me))
	fmt.Printf("%s <%s> on %s\n", me.User.Name, me.User.Email, cl.base)
	for _, o := range me.Orgs {
		fmt.Printf("  %-24s %s\n", o.Slug, o.Role)
	}
}

func cmdProjects() {
	c := newCommon("projects")
	cl := authedClient(c)
	var me meResp
	check(cl.do("GET", "/api/me", nil, &me))
	for _, o := range me.Orgs {
		var out struct {
			Projects []struct {
				Slug      string
				Services  int
				Variables int
			}
		}
		check(cl.do("GET", "/api/orgs/"+o.Slug+"/projects", nil, &out))
		for _, p := range out.Projects {
			fmt.Printf("%s/%s  (%d services, %d variables)\n", o.Slug, p.Slug, p.Services, p.Variables)
		}
	}
}

// ---------- pull / push / run ----------

func cmdPull(args []string) {
	c := newCommon("pull")
	var out, format string
	var all, stdout bool
	c.fs.StringVar(&out, "o", "", "")
	c.fs.StringVar(&out, "output", "", "")
	c.fs.StringVar(&format, "format", "env", "")
	c.fs.BoolVar(&all, "all", false, "")
	c.fs.BoolVar(&stdout, "stdout", false, "")
	c.parse(args)
	p := c.project()

	render := func(m map[string]string) string {
		switch format {
		case "json":
			return jsonString(m)
		case "shell":
			return dotenv.FormatShell(m)
		case "github":
			return githubEnv(m)
		}
		return dotenv.Format(m)
	}
	if all {
		if len(p.pf.Services) == 0 {
			fail("no services defined in %s — nothing to pull with --all", projectFileName)
		}
		names := make([]string, 0, len(p.pf.Services))
		for n := range p.pf.Services {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			dir := filepath.Join(p.root, filepath.FromSlash(p.pf.Services[n]))
			if p.pf.Services[n] == "" {
				continue
			}
			m := p.export(p.env, n)
			writeEnvFile(filepath.Join(dir, ".env"), render(m))
			fmt.Printf("%-12s → %s (%d variables)\n", n, filepath.Join(p.pf.Services[n], ".env"), len(m))
		}
		return
	}
	m := p.export(p.env, p.svc)
	if stdout {
		fmt.Print(render(m))
		return
	}
	if out == "" {
		out = ".env"
	}
	writeEnvFile(out, render(m))
	fmt.Printf("Wrote %d variables to %s  [%s]\n", len(m), out, p.describe())
}

func writeEnvFile(path, content string) {
	check(os.MkdirAll(filepath.Dir(path), 0o755))
	check(os.WriteFile(path, []byte(content), 0o600))
	os.Chmod(path, 0o600) // WriteFile keeps the old mode on existing files
	// warn if the file would be committed
	cmd := exec.Command("git", "check-ignore", "-q", filepath.Base(path))
	cmd.Dir = filepath.Dir(path)
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 1 {
			fmt.Fprintf(os.Stderr, "warning: %s is NOT in .gitignore — add `.env` to it so secrets are never committed\n", path)
		}
	}
}

func cmdPush(args []string) {
	c := newCommon("push")
	var replace, yes bool
	c.fs.BoolVar(&replace, "replace", false, "")
	c.fs.BoolVar(&yes, "yes", false, "")
	pos := c.parse(args)
	p := c.project()
	file := ".env"
	if len(pos) > 0 {
		file = pos[0]
	}
	b, err := os.ReadFile(file)
	check(err)
	pairs, err := dotenv.Parse(string(b))
	check(err)
	set := map[string]string{}
	for _, kv := range pairs {
		set[kv.Key] = kv.Value
	}
	guardProd(p, yes, fmt.Sprintf("Push %d variables from %s to %s?", len(set), file, p.describe()))
	res := p.put(set, nil, replace)
	fmt.Printf("%s  [%s]\n", res, p.describe())
}

func guardProd(p *project, yes bool, msg string) {
	if (p.env == "main" || p.env == "production" || p.env == "prod") && !yes && isTTY() && !confirm(msg) {
		fail("aborted")
	}
}

func cmdRun(args []string) int {
	// split at "--"
	var cmdArgs []string
	for i, a := range args {
		if a == "--" {
			cmdArgs = args[i+1:]
			args = args[:i]
			break
		}
	}
	c := newCommon("run")
	var noOverride bool
	c.fs.BoolVar(&noOverride, "no-override", false, "")
	pos := c.parse(args)
	if cmdArgs == nil {
		cmdArgs = pos
	}
	if len(cmdArgs) == 0 {
		fail("usage: envx run [-e env] [-s service] -- <command> [args...]")
	}
	p := c.project()
	m := p.export(p.env, p.svc)

	env := os.Environ()
	if noOverride {
		have := map[string]bool{}
		for _, e := range env {
			if i := strings.IndexByte(e, '='); i > 0 {
				have[e[:i]] = true
			}
		}
		for k, v := range m {
			if !have[k] {
				env = append(env, k+"="+v)
			}
		}
	} else {
		env = append(env, mapToEnv(m)...) // later entries win
	}
	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	cmd.Env = env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		fail("%v", err)
	}
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		for s := range sig {
			cmd.Process.Signal(s)
		}
	}()
	err := cmd.Wait()
	signal.Stop(sig)
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode()
		}
		fail("%v", err)
	}
	return 0
}

func mapToEnv(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k, v := range m {
		out = append(out, k+"="+v)
	}
	return out
}

// ---------- single-variable commands ----------

func cmdSet(args []string) {
	c := newCommon("set")
	var yes bool
	c.fs.BoolVar(&yes, "yes", false, "")
	pos := c.parse(args)
	if len(pos) == 0 {
		fail("usage: envx set KEY=VALUE [KEY=VALUE ...]   (or `envx set KEY` to be prompted — keeps values out of shell history)")
	}
	p := c.project()
	set := map[string]string{}
	for _, a := range pos {
		if i := strings.IndexByte(a, '='); i > 0 {
			set[a[:i]] = a[i+1:]
		} else {
			set[a] = promptSecret("Value for " + a + ": ")
		}
	}
	guardProd(p, yes, fmt.Sprintf("Set %d variable(s) in %s?", len(set), p.describe()))
	fmt.Printf("%s  [%s]\n", p.put(set, nil, false), p.describe())
}

func cmdUnset(args []string) {
	c := newCommon("unset")
	var yes bool
	c.fs.BoolVar(&yes, "yes", false, "")
	pos := c.parse(args)
	if len(pos) == 0 {
		fail("usage: envx unset KEY [KEY ...]")
	}
	p := c.project()
	guardProd(p, yes, fmt.Sprintf("Delete %d variable(s) from %s?", len(pos), p.describe()))
	fmt.Printf("%s  [%s]\n", p.put(nil, pos, false), p.describe())
}

func cmdGet(args []string) {
	c := newCommon("get")
	pos := c.parse(args)
	if len(pos) != 1 {
		fail("usage: envx get KEY")
	}
	p := c.project()
	m := p.export(p.env, p.svc)
	v, ok := m[pos[0]]
	if !ok {
		fail("%s is not set in %s", pos[0], p.describe())
	}
	fmt.Println(v)
}

func cmdLs(args []string) {
	c := newCommon("ls")
	var reveal bool
	c.fs.BoolVar(&reveal, "reveal", false, "")
	c.parse(args)
	p := c.project()
	var out struct {
		Secrets []struct {
			Key, Value, Scope, UpdatedBy string
			Version                      int
		}
	}
	check(p.cl.do("GET", p.path("/secrets"+q("env", p.env, "service", p.svc, "resolved", "1")), nil, &out))
	fmt.Printf("%s — %d variables\n", p.describe(), len(out.Secrets))
	for _, s := range out.Secrets {
		val := "••••••••"
		if reveal {
			val = s.Value
		}
		fmt.Printf("  %-32s %-10s v%-3d %s\n", s.Key, s.Scope, s.Version, val)
	}
}

func cmdDiff(args []string) {
	c := newCommon("diff")
	pos := c.parse(args)
	if len(pos) != 2 {
		fail("usage: envx diff <envA> <envB> [-s service]")
	}
	p := c.project()
	a, b := p.export(pos[0], p.svc), p.export(pos[1], p.svc)
	keys := map[string]bool{}
	for k := range a {
		keys[k] = true
	}
	for k := range b {
		keys[k] = true
	}
	sorted := make([]string, 0, len(keys))
	for k := range keys {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	issues := 0
	for _, k := range sorted {
		va, oka := a[k]
		vb, okb := b[k]
		switch {
		case oka && !okb:
			fmt.Printf("  only in %-12s %s\n", pos[0], k)
			issues++
		case !oka && okb:
			fmt.Printf("  only in %-12s %s\n", pos[1], k)
			issues++
		case va != vb:
			fmt.Printf("  differs             %s\n", k)
		}
	}
	if issues == 0 {
		fmt.Println("Both environments define the same keys.")
	}
}

// ---------- services (monorepo) ----------

func cmdServices(args []string) {
	c := newCommon("services")
	pos := c.parse(args)
	p := c.project()
	if len(pos) >= 1 && pos[0] == "add" {
		if len(pos) < 3 {
			fail("usage: envx services add <name> <path-from-repo-root>")
		}
		name, path := pos[1], strings.Trim(filepath.ToSlash(pos[2]), "/")
		var out struct{ Name string }
		check(p.cl.do("POST", p.path("/services"), map[string]string{"name": name, "path": path}, &out))
		if p.pf.Services == nil {
			p.pf.Services = map[string]string{}
		}
		p.pf.Services[out.Name] = path
		check(p.pf.save(p.root))
		fmt.Printf("Added service %q → %s\n", out.Name, path)
		return
	}
	names := make([]string, 0, len(p.pf.Services))
	for n := range p.pf.Services {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Printf("%-16s %s\n", n, p.pf.Services[n])
	}
	if len(names) == 0 {
		fmt.Println("No services — this project uses shared variables only.")
	}
}

// ---------- admin ----------

func cmdToken(args []string) {
	if len(args) == 0 || args[0] != "create" {
		fail("usage: envx token create --name ci [-e main] [-s api] [--expires-days 90]")
	}
	c := newCommon("token")
	var name string
	var days int
	c.fs.StringVar(&name, "name", "", "")
	c.fs.IntVar(&days, "expires-days", 0, "")
	c.parse(args[1:])
	if name == "" {
		fail("--name is required")
	}
	p := c.project()
	envArg := c.env // only scope to an env if explicitly asked
	var out struct{ Token string }
	check(p.cl.do("POST", p.path("/tokens"), map[string]any{"name": name, "env": envArg, "service": c.svc, "expires_days": days}, &out))
	fmt.Println(out.Token)
	fmt.Fprintln(os.Stderr, "\nStore this now — it won't be shown again. In CI set ENVX_TOKEN (and ENVX_SERVER) and run `envx run -- <cmd>`.")
}

func cmdInvite(args []string) {
	c := newCommon("invite")
	var role, org string
	c.fs.StringVar(&role, "role", "member", "")
	c.fs.StringVar(&org, "org", "", "")
	pos := c.parse(args)
	if len(pos) != 1 {
		fail("usage: envx invite <email> [--role member|admin|viewer] [--org slug]")
	}
	if org == "" {
		cwd, _ := os.Getwd()
		if pf, _, _ := findProjectFile(cwd); pf != nil {
			org = pf.Org
		}
	}
	if org == "" {
		fail("--org is required outside a project folder")
	}
	var out struct{ Link string }
	check(authedClient(c).do("POST", "/api/orgs/"+org+"/invites", map[string]string{"email": pos[0], "role": role}, &out))
	fmt.Println(out.Link)
}

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }
