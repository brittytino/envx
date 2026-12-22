// Package cli implements the envx command-line client.
package cli

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/brittytino/envx/internal/brand"
	"github.com/brittytino/envx/internal/dotenv"
)

// Run executes one command and returns the exit code: 0 fine, 1 failed, 2 used wrongly.
func Run(args []string) (code int) {
	defer func() {
		switch r := recover().(type) {
		case nil:
		case cliError:
			fmt.Fprintln(os.Stderr, brand.Name+": "+r.msg)
			code = 1
		case usageError:
			fmt.Fprintln(os.Stderr, brand.Name+": "+r.msg)
			code = 2
		case exitCode:
			code = int(r)
		default:
			panic(r)
		}
	}()
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		args = []string{"help"}
	}
	if args[0] == "--version" || args[0] == "-v" {
		args[0] = "version"
	}
	c, rest := find(args)
	if c == nil {
		unknown(args)
	}
	for _, a := range rest {
		if a == "--" {
			break
		}
		if a == "-h" || a == "--help" {
			fmt.Print(c.help())
			return 0
		}
	}
	running = c
	c.run(rest)
	return 0
}

type (
	cliError   struct{ msg string }
	usageError struct{ msg string }
	exitCode   int
)

func fail(f string, a ...any) { panic(cliError{fmt.Sprintf(f, a...)}) }
func exit(code int)           { panic(exitCode(code)) }

// misuse explains how the running command is meant to be written.
func misuse(f string, a ...any) {
	msg := fmt.Sprintf(f, a...)
	if running != nil {
		msg = strings.TrimSpace(msg + "\nUsage: " + running.usage() + "\nMore:  envx help " + running.name)
	}
	panic(usageError{msg})
}

func check(err error) {
	if err != nil {
		fail("%v", err)
	}
}

var running *command

// ---------- flags ----------

type flagDoc struct{ names, arg, usage string }

// common holds a command's flags. Everything is declared through opt, so that help, completion and docs/CLI.md
// are made from the same place.
type common struct {
	env, svc, server string
	keyless          bool // only a token of this CI job will do
	fs               *flag.FlagSet
	flags            []flagDoc
}

// newCommon is for commands about the server or an organization.
func newCommon() *common {
	c := &common{fs: flag.NewFlagSet("", flag.ContinueOnError)}
	c.fs.SetOutput(io.Discard)
	c.opt(&c.server, "server", "url", "the envx server, if not the one you signed in to last")
	return c
}

// newScoped is for commands about the variables of one environment and service.
func newScoped() *common {
	c := newCommon()
	c.opt(&c.env, "e env", "name", "environment: dev, stage, main, or auto to choose by git branch (default dev)")
	c.opt(&c.svc, "s service", "name", "service of a monorepo, or shared (default: the one whose folder you are in)")
	return c
}

// opt declares a flag. The pointer's current value is the default.
func (c *common) opt(p any, names, arg, usage string) {
	for _, n := range strings.Fields(names) {
		switch v := p.(type) {
		case *string:
			c.fs.StringVar(v, n, *v, "")
		case *bool:
			c.fs.BoolVar(v, n, *v, "")
		case *int:
			c.fs.IntVar(v, n, *v, "")
		}
	}
	c.flags = append(c.flags, flagDoc{names, arg, usage})
}

func (c *common) jsonFlag() *bool {
	b := new(bool)
	c.opt(b, "json", "", "print JSON for other programs")
	return b
}

func (c *common) yesFlag() *bool {
	b := new(bool)
	c.opt(b, "y yes", "", "don't ask")
	return b
}

// inspect, when set, receives a command's flags instead of the command running.
var inspect func(*common)

type inspected struct{}

// parse reads flags wherever they stand (envx set KEY=1 -e stage) and returns the rest.
func (c *common) parse(args []string) []string {
	if inspect != nil {
		inspect(c)
		panic(inspected{})
	}
	var pos []string
	for {
		if err := c.fs.Parse(args); err != nil {
			misuse("%s", strings.Replace(err.Error(), "flag provided but not defined: -", "unknown flag: -", 1))
		}
		rest := c.fs.Args()
		if len(rest) == 0 {
			return pos
		}
		if n := len(args) - len(rest); n > 0 && args[n-1] == "--" { // everything after it is meant literally
			return append(pos, rest...)
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

// none is parse for commands that take flags only.
func (c *common) none(args []string) {
	if pos := c.parse(args); len(pos) > 0 {
		misuse("%s takes no %q", running.name, clean(pos[0]))
	}
}

// ---------- the project of this folder ----------

type project struct {
	cl       *client
	pf       *projectFile
	root     string
	env, svc string
	role     string // filled in by detail
}

func (p *project) path(suffix string) string {
	return "/api/orgs/" + p.pf.Org + "/projects/" + p.pf.Project + suffix
}

// here loads the project file of the working directory, if there is one.
func here() (pf *projectFile, root, cwd string) {
	cwd, err := os.Getwd()
	check(err)
	pf, root, err = findProjectFile(cwd)
	check(err)
	return pf, root, cwd
}

func (c *common) project() *project {
	pf, root, cwd := here()
	if named := os.Getenv("ENVX_PROJECT"); named != "" { // a pipeline can do without the file
		org, proj, _ := strings.Cut(named, "/")
		if !slugOK.MatchString(org) || !slugOK.MatchString(proj) {
			fail("ENVX_PROJECT has to look like organization/project")
		}
		if pf == nil || pf.Org != org || pf.Project != proj {
			pf, root = &projectFile{Org: org, Project: proj}, cwd
		}
	}
	if pf == nil {
		fail("no %s here or in a parent folder. Run `envx init` in the top folder of your repository first", projectFileName)
	}
	if pf.Org == "" || pf.Project == "" {
		fail("%s names no organization or project. Run: envx init", filepath.Join(root, projectFileName))
	}
	p := &project{pf: pf, root: root}
	p.env = firstNonEmpty(c.env, os.Getenv("ENVX_ENV"), pf.Environment, "dev")
	if p.env == "auto" {
		p.env = envForBranch()
	}
	p.svc = firstNonEmpty(c.svc, os.Getenv("ENVX_SERVICE"))
	if p.svc == "" {
		if rel, err := filepath.Rel(root, cwd); err == nil {
			p.svc = pf.serviceForDir(rel)
		}
	}
	if p.svc == "shared" {
		p.svc = ""
	}
	uc := loadUserConfig()
	if c.keyless {
		uc.Tokens = nil
	}
	p.cl = uc.connect(chooseServer(c.server, pf, uc), pf.Org+"/"+pf.Project, p.env, p.svc)
	return p
}

// client is for commands that work without a project.
func (c *common) client() *client {
	pf, _, _ := here()
	uc := loadUserConfig()
	return uc.connect(chooseServer(c.server, pf, uc), "", "", "")
}

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}

func (p *project) scopeName() string { return clean(firstNonEmpty(p.svc, "shared")) }

func (p *project) describe() string {
	return p.pf.Org + "/" + p.pf.Project + " · " + clean(p.env) + " · " + p.scopeName()
}

// detail loads what the project looks like to the person asking: environments with rights, services, their role.
func (p *project) detail() row {
	d := p.cl.get(p.path(""))
	p.role = d.str("role")
	return d
}

// export returns the finished values of an environment. mine counts the person's own values among them; team
// leaves those out.
func (p *project) export(env, svc string, team bool) (m map[string]string, mine int) {
	own := ""
	if team {
		own = "0"
	}
	check(p.cl.do("GET", p.path("/secrets/export"+q("env", env, "service", svc, "format", "json", "personal", own)), nil, &m))
	for k := range m {
		if !dotenv.KeyRe.MatchString(k) { // names go into files and shells unquoted
			fail("%s sent a variable with an impossible name, so nothing was used", p.cl.base)
		}
	}
	fmt.Sscan(p.cl.head.Get("X-Envx-Personal"), &mine)
	return m, mine
}

type changeResult struct {
	Created, Updated, Deleted []string
	Unchanged, Skipped        int
	Pending                   bool
	ID                        string
}

func (r changeResult) String() string {
	if r.Pending {
		return "Sent for approval. A teammate has to agree: envx changes approve " + r.ID + "   (or in the inbox of the web app)"
	}
	s := fmt.Sprintf("%d added, %d updated, %d deleted, %d unchanged", len(r.Created), len(r.Updated), len(r.Deleted), r.Unchanged)
	if r.Skipped > 0 {
		s += fmt.Sprintf(", %d skipped", r.Skipped)
	}
	return s
}

type changes struct {
	set     map[string]string
	del     []string
	replace bool
	reason  string
}

func (p *project) tryPut(ch changes) (res changeResult, err error) {
	err = p.cl.do("PUT", p.path("/secrets"), map[string]any{"env": p.env, "service": p.svc, "set": ch.set, "delete": ch.del, "replace": ch.replace, "note": ch.reason}, &res)
	return res, err
}

func (p *project) put(ch changes) changeResult {
	res, err := p.tryPut(ch)
	check(err)
	return res
}

func isMain(env string) bool { return env == "main" || env == "production" || env == "prod" }

func guardProd(p *project, yes bool, msg string) {
	if isMain(p.env) && !yes && isTTY() && !confirm(msg) {
		fail("stopped, nothing was changed")
	}
}

// checkKey stops a mistyped name before it is sent. What was typed isn't repeated: it may be the value.
func checkKey(k string) {
	if !dotenv.KeyRe.MatchString(k) {
		misuse("a variable name has only letters, digits and underscores, and doesn't start with a digit")
	}
}
