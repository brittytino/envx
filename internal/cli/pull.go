package cli

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/brittytino/envx/internal/dotenv"
)

var formats = []string{"dotenv", "json", "yaml", "shell", "github", "docker", "k8s"}

// mapKeys returns the names in m, sorted.
func mapKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// withoutLoaders leaves out variables that make a program run code or load files just by being set. Somebody who may
// edit an environment shouldn't get to run commands on everybody's computer that way.
func withoutLoaders(m map[string]string, allow bool) map[string]string {
	if allow {
		return m
	}
	out, left := make(map[string]string, len(m)), []string{}
	for _, k := range mapKeys(m) {
		if dotenv.Loader(k) {
			left = append(left, k)
			continue
		}
		out[k] = m[k]
	}
	if len(left) > 0 {
		note("left out %s: setting it changes how programs start, which could run somebody else's code here. Add --allow-unsafe if you expect it", strings.Join(left, ", "))
	}
	return out
}

func tellMine(n int) {
	if n > 0 {
		note("%s your own (envx personal; --no-personal leaves them out)", map[bool]string{true: "1 value is", false: fmt.Sprintf("%d values are", n)}[n == 1])
	}
}

type outputFlags struct {
	format, file, name, namespace string
	stdout, all, unsafe, team     bool
}

func (o *outputFlags) declare(c *common) {
	o.format = "dotenv"
	c.opt(&o.format, "format", "format", strings.Join(formats, ", "))
	c.opt(&o.file, "o output", "file", "write to this file (- for standard output)")
	c.opt(&o.unsafe, "allow-unsafe", "", "keep variables that change how programs start (shell and github formats)")
	c.opt(&o.team, "no-personal", "", "leave out your own values")
	c.opt(&o.name, "name", "name", "k8s: name of the Secret (default project-service-environment)")
	c.opt(&o.namespace, "namespace", "name", "k8s: its namespace")
}

func (o *outputFlags) finish() {
	switch o.format {
	case "env":
		o.format = "dotenv"
	case "yml":
		o.format = "yaml"
	}
	if !slices.Contains(formats, o.format) {
		misuse("unknown format %q. There are: %s", clean(o.format), strings.Join(formats, ", "))
	}
	if o.file == "-" {
		o.file, o.stdout = "", true
	}
	if o.stdout && o.file != "" {
		misuse("choose either --stdout or -o")
	}
}

func cmdPull(args []string) {
	c, o := newScoped(), &outputFlags{}
	o.declare(c)
	c.opt(&o.stdout, "stdout", "", "print instead of writing a file")
	c.opt(&o.all, "all", "", "every service of a monorepo, each into its own folder")
	c.none(args)
	o.finish()
	p := c.project()
	if o.all {
		p.pullAll(o)
		return
	}
	m, mine := p.export(p.env, p.svc, o.team)
	p.gapNote(false)
	text := o.render(p, m)
	if !o.stdout && o.file == "" {
		if o.format == "dotenv" {
			o.file = ".env"
		} else if isTerm(os.Stdout) {
			fail("this would print the values on your screen. Add --stdout if you want that, or -o <file>")
		}
	}
	if o.file == "" {
		tellMine(mine)
		fmt.Print(text)
		return
	}
	gone := p.lostNames(o, o.file, m)
	writeSecrets(p.root, o.file, []byte(text))
	fmt.Printf("Wrote %s to %s  [%s]\n", plural(len(m), "variable"), o.file, p.describe())
	tellMine(mine)
	if len(gone) > 0 {
		note("no longer in %s, because envx doesn't have them here: %s", o.file, strings.Join(gone, ", "))
	}
}

func cmdExport(args []string) {
	c, o := newScoped(), &outputFlags{stdout: true}
	o.declare(c)
	c.none(args)
	if o.file != "" && o.file != "-" {
		o.stdout = false
	}
	o.finish()
	p := c.project()
	m, mine := p.export(p.env, p.svc, o.team)
	p.gapNote(false)
	text := o.render(p, m)
	tellMine(mine)
	if o.file == "" {
		fmt.Print(text)
		return
	}
	writeSecrets(p.root, o.file, []byte(text))
}

// lostNames lists variables that stand in the old file and not in the new one.
func (p *project) lostNames(o *outputFlags, file string, m map[string]string) (gone []string) {
	if o.format != "dotenv" {
		return nil
	}
	old, err := readEnv(file)
	if err != nil {
		return nil
	}
	for _, k := range mapKeys(old) {
		if _, ok := m[k]; !ok {
			gone = append(gone, k)
		}
	}
	return gone
}

func (p *project) pullAll(o *outputFlags) {
	if len(p.pf.Services) == 0 {
		fail("%s lists no services, so there is nothing to pull with --all", projectFileName)
	}
	if o.stdout && o.format != "k8s" {
		misuse("--all writes one file per service. Name one service with -s, or use --format k8s")
	}
	file := firstNonEmpty(o.file, ".env")
	if !filepath.IsLocal(file) {
		misuse("with --all, -o names a file inside every service's folder")
	}
	print := o.stdout || (o.format == "k8s" && o.file == "")
	if print && !o.stdout && isTerm(os.Stdout) {
		fail("this would print the values on your screen. Add --stdout if you want that, or -o <file>")
	}
	if o.name != "" {
		misuse("--name can't be used with --all: every service needs its own")
	}
	dirs := map[string]string{}
	for _, n := range p.pf.names() { // look at every folder before the first file is written
		d, err := p.pf.dir(n)
		check(err)
		dirs[n] = d
	}
	total := 0
	for i, n := range p.pf.names() {
		if dirs[n] == "" && !print {
			note("%s has no folder in %s, skipped", clean(n), projectFileName)
			continue
		}
		m, mine := p.export(p.env, n, o.team)
		total += mine
		one := *p
		one.svc = n
		text := o.render(&one, m)
		if print {
			if i > 0 {
				fmt.Println("---")
			}
			fmt.Print(text)
			continue
		}
		rel := filepath.Join(dirs[n], file)
		check(writeInside(p.root, rel, []byte(text), 0o600))
		warnIfCommitted(filepath.Join(p.root, rel))
		fmt.Printf("%-12s → %s (%s)\n", clean(n), clean(rel), plural(len(m), "variable"))
	}
	tellMine(total)
}

// ---------- formats ----------

func (o *outputFlags) render(p *project, m map[string]string) string {
	switch o.format {
	case "json":
		return jsonString(m)
	case "yaml":
		return dotenv.FormatYAML(m, "")
	case "shell":
		return dotenv.FormatShell(withoutLoaders(m, o.unsafe))
	case "github":
		return githubEnv(withoutLoaders(m, o.unsafe))
	case "docker":
		text, left := dotenv.FormatDocker(m)
		if len(left) > 0 {
			note("left out %s: a docker env file can't hold values with more than one line. Use `envx run -- docker run -e NAME ...` for those", strings.Join(left, ", "))
		}
		return text
	case "k8s":
		return o.secret(p, m)
	}
	return dotenv.Format(m)
}

var dnsName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)

func (o *outputFlags) secret(p *project, m map[string]string) string {
	name := o.name
	if name == "" {
		name = slug(strings.Join([]string{p.pf.Project, p.svc, p.env}, "-"))
	}
	for _, n := range []string{name, o.namespace} {
		if n != "" && (len(n) > 253 || !dnsName.MatchString(n)) {
			misuse("%q can't be a name in Kubernetes: use lower-case letters, digits and dashes", clean(n))
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "apiVersion: v1\nkind: Secret\nmetadata:\n  name: %s\n", dotenv.YAMLString(name))
	if o.namespace != "" {
		fmt.Fprintf(&b, "  namespace: %s\n", dotenv.YAMLString(o.namespace))
	}
	b.WriteString("  labels:\n    app.kubernetes.io/managed-by: envx\ntype: Opaque\n")
	if len(m) == 0 {
		return b.String() + "stringData: {}\n"
	}
	return b.String() + "stringData:\n" + dotenv.FormatYAML(m, "  ")
}

// githubEnv renders the $GITHUB_ENV file format and masks every value in the job log (masks go to stderr,
// which the runner also reads). The delimiter is random so a value can't inject extra variables.
func githubEnv(m map[string]string) string {
	esc := strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A")
	mask := func(s string) { fmt.Fprintf(os.Stderr, "::add-mask::%s\n", esc.Replace(s)) }
	rnd := make([]byte, 16)
	rand.Read(rnd)
	delim := "envx_" + hex.EncodeToString(rnd)
	var b strings.Builder
	for _, k := range mapKeys(m) {
		v := m[k]
		if strings.HasPrefix(k, "GITHUB_") || strings.HasPrefix(k, "RUNNER_") || k == "NODE_OPTIONS" {
			note("left out %s: GitHub doesn't let a job set it", k)
			continue
		}
		if lines := strings.FieldsFunc(v, func(r rune) bool { return r == '\n' || r == '\r' }); len(lines) > 1 {
			mask(v)
			for _, l := range lines {
				if l = strings.TrimSpace(l); l != "" {
					mask(l)
				}
			}
		} else if len(v) > 3 { // masking "1" or "on" would garble the whole log
			mask(v)
		}
		fmt.Fprintf(&b, "%s<<%s\n%s\n%s\n", k, delim, v, delim)
	}
	return b.String()
}

// ---------- push ----------

func cmdPush(args []string) {
	c := newScoped()
	var replace bool
	var reason string
	c.opt(&replace, "replace", "", "delete the variables that are not in the file")
	c.opt(&reason, "reason", "text", "why, shown to whoever approves the change")
	yes := c.yesFlag()
	pos := c.parse(args)
	if len(pos) > 1 {
		misuse("push takes one file")
	}
	p := c.project()
	file := ".env"
	if len(pos) > 0 {
		file = pos[0]
	}
	set, err := readEnv(file)
	if errors.Is(err, fs.ErrNotExist) {
		fail("there is no file %s", file)
	}
	check(err)
	if len(set) == 0 && replace {
		fail("%s has no variables in it, so --replace would delete everything in %s", file, p.describe())
	}
	same := p.onlyOwn(set, replace)
	if len(set) == 0 && !replace {
		fmt.Printf("%s  [%s]\n", changeResult{Unchanged: same}, p.describe())
		return
	}
	guardProd(p, *yes, fmt.Sprintf("Push %s from %s to %s?", plural(len(set), "variable"), file, p.describe()))
	res, err := p.upload(changes{set: set, replace: replace, reason: reason})
	check(err)
	res.Unchanged += same
	fmt.Printf("%s  [%s]\n", res, p.describe())
}

// onlyOwn takes out what `envx pull` wrote into the file but doesn't belong to this scope: the person's own values,
// and shared variables that a service only inherits. Without this, pull and push would copy both into the service.
// It also takes out what didn't change (and counts it), so that a request for approval shows only what is new.
func (p *project) onlyOwn(set map[string]string, replace bool) (same int) {
	var list struct{ Secrets []row }
	if p.cl.do("GET", p.path("/secrets"+q("env", p.env, "service", p.svc, "resolved", "1")), nil, &list) != nil {
		return 0 // may write here but not read, so nothing in the file came from here either
	}
	scope := map[string]string{}
	for _, s := range list.Secrets {
		scope[s.str("key")] = s.str("scope")
	}
	pulled, n := p.export(p.env, p.svc, false)
	team := pulled
	if n > 0 {
		team, _ = p.export(p.env, p.svc, true)
	}
	var own []string
	inherited := 0
	for _, k := range mapKeys(set) {
		was, known := team[k]
		if v, ok := pulled[k]; ok && v == set[k] && (!known || v != was) {
			own = append(own, k)
			if !known {
				delete(set, k)
				continue
			}
			set[k] = was // it still belongs there, with the team's value
		}
		switch {
		case !known || set[k] != was:
		case p.svc != "" && scope[k] == "shared":
			delete(set, k)
			inherited++
		case !replace:
			delete(set, k)
			same++
		}
	}
	if len(own) > 0 {
		note("kept back, because these are your own values: %s", strings.Join(own, ", "))
	}
	if inherited > 0 {
		note("%s unchanged, not copied into %s", plural(inherited, "shared variable"), p.scopeName())
	}
	return same
}

// upload is put for whole files. If they hold a variable that only an admin may set, everything else still arrives.
func (p *project) upload(ch changes) (changeResult, error) {
	res, err := p.tryPut(ch)
	if status(err) != 403 {
		return res, err
	}
	var left []string
	rest := map[string]string{}
	for _, k := range mapKeys(ch.set) {
		if dotenv.Loader(k) {
			left = append(left, k)
		} else {
			rest[k] = ch.set[k]
		}
	}
	if len(left) == 0 || len(rest) == 0 || ch.replace {
		return res, err
	}
	ch.set = rest
	res, err2 := p.tryPut(ch)
	if err2 != nil {
		return res, err
	}
	note("left out %s: only an admin of the project can set what changes how programs start", strings.Join(left, ", "))
	return res, nil
}

// ---------- run ----------

func cmdRun(args []string) {
	var cmdArgs []string
	for i, a := range args {
		if a == "--" {
			cmdArgs = args[i+1:]
			args = args[:i]
			break
		}
	}
	c := newScoped()
	var keep, unsafe, team, mask, noMask, strict bool
	c.opt(&mask, "mask", "", "hide secrets in what the command prints (automatic when an AI tool runs envx)")
	c.opt(&noMask, "no-mask", "", "never hide them")
	c.opt(&strict, "strict", "", "don't start if a required variable is missing")
	c.opt(&keep, "no-override", "", "keep variables that are already set")
	c.opt(&unsafe, "allow-unsafe", "", "keep variables that change how programs start")
	c.opt(&team, "no-personal", "", "leave out your own values")
	pos := c.parse(args)
	if cmdArgs == nil {
		cmdArgs = pos
	} else if len(pos) > 0 {
		misuse("unexpected %q before --", clean(pos[0]))
	}
	if len(cmdArgs) == 0 {
		misuse("name the command to run")
	}
	p := c.project()
	m, mine := p.export(p.env, p.svc, team)
	p.gapNote(strict)
	tellMine(mine)
	m = withoutLoaders(m, unsafe)
	for _, k := range mapKeys(m) {
		if strings.Contains(m[k], "\x00") {
			fail("%s holds a zero byte, which no program can receive as a variable", k)
		}
	}
	env := mergeEnv(os.Environ(), m, keep)
	if !noMask && (mask || startedByAgent()) {
		if !mask {
			note("an AI tool runs this, so secrets are hidden in the output (--no-mask shows them)")
		}
		runMasked(cmdArgs, env, m)
		return
	}
	runCommand(cmdArgs, env)
}

// mergeEnv adds m to the environment. Every name appears once: programs disagree on which of two they take.
func mergeEnv(env []string, m map[string]string, keep bool) []string {
	same := func(s string) string {
		if runtime.GOOS == "windows" {
			return strings.ToUpper(s)
		}
		return s
	}
	ours := map[string]bool{}
	for k := range m {
		ours[same(k)] = true
	}
	var out []string
	for _, e := range env {
		name := e
		if i := strings.IndexByte(e[min(1, len(e)):], '='); i >= 0 { // Windows has names like "=C:"
			name = e[:i+min(1, len(e))]
		}
		if ours[same(name)] {
			if !keep {
				continue
			}
			for k := range m {
				if same(k) == same(name) {
					delete(m, k)
				}
			}
		}
		out = append(out, e)
	}
	for _, k := range mapKeys(m) {
		out = append(out, k+"="+m[k])
	}
	return out
}

// runFailed reports a command that never started, with the exit codes that shells use.
func runFailed(name string, err error, missing bool) {
	if missing {
		fmt.Fprintf(os.Stderr, "envx: there is no command %q\n", name)
		exit(127)
	}
	fmt.Fprintf(os.Stderr, "envx: can't start %q: %v\n", name, err)
	exit(126)
}
