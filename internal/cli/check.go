package cli

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/brittytino/envx/internal/dotenv"
)

// ---------- what the code expects ----------

// uses finds where a program reads a variable. The name is the first group that isn't empty.
var uses = regexp.MustCompile(strings.Join([]string{
	`\b(?:process|import\.meta|Bun)\.env\.([A-Za-z_]\w*)`,
	`\b(?:process|import\.meta|Bun)\.env\[\s*["'\x60]([A-Za-z_]\w*)["'\x60]\s*\]`,
	`\bDeno\.env\.get\(\s*["'\x60]([A-Za-z_]\w*)`,
	`\benviron(?:\.get\(|\[)\s*["']([A-Za-z_]\w*)`,
	`\b[gG]etenv\(\s*["']([A-Za-z_]\w*)`,
	`\bos\.LookupEnv\(\s*"([A-Za-z_]\w*)`,
	`\bENV(?:\.fetch\(|\[)\s*["']([A-Za-z_]\w*)`,
	`\benv::var(?:_os)?\(\s*"([A-Za-z_]\w*)`,
	`\benv\(\s*["']([A-Za-z_]\w*)`,
	`\$_ENV\[\s*["']([A-Za-z_]\w*)`,
	`\bGetEnvironmentVariable\(\s*"([A-Za-z_]\w*)`,
	`\bSystem\.(?:get_env|fetch_env!?)\(\s*"([A-Za-z_]\w*)`,
}, "|"))

var unpacked = regexp.MustCompile(`\{([^{}]*)\}\s*=\s*(?:process|import\.meta|Bun)\.env\b`)
var fallback = regexp.MustCompile(`^["'\x60\])]*\s*(?:\|\||\?\?|,|\?:)`)

var codeFiles = []string{".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte", ".astro", ".py", ".go", ".rb", ".php", ".java", ".kt", ".scala", ".rs", ".cs", ".ex", ".exs", ".prisma"}
var testFile = regexp.MustCompile(`(?i)(^|/)(tests?|__tests__|__mocks__|spec|fixtures|testdata|e2e|vendor|node_modules|dist|build)/|[._-](test|spec)\.\w+$|\.min\.js$|\.d\.ts$`)

// Set by the system, the framework or the hosting provider, so nobody keeps them in envx.
var given = regexp.MustCompile(`^(NODE_ENV|CI|PATH|HOME|PWD|USER|SHELL|TZ|TERM|LANG|TMPDIR|TEMP|TMP|PORT|HOSTNAME|DEV|PROD|MODE|SSR|BASE_URL|NO_COLOR|FORCE_COLOR|APPDATA|NEXT_RUNTIME|NEXT_PHASE|JEST_WORKER_ID|VITEST|NETLIFY|VERCEL|RENDER|HEROKU_APP_NAME|DYNO|AWS_REGION|AWS_EXECUTION_ENV|K_SERVICE)$|^(VERCEL|GITHUB|CI|npm|RENDER|RAILWAY|FLY|CF_PAGES|ENVX|AWS_LAMBDA|XDG)_`)

// usedNames returns the variables that a file reads and doesn't have a default for, with the line of the first use.
func usedNames(text string) map[string]int {
	out := map[string]int{}
	add := func(name string, at int) {
		if _, ok := out[name]; !ok && !given.MatchString(name) {
			out[name] = 1 + strings.Count(text[:at], "\n")
		}
	}
	for _, m := range uses.FindAllStringSubmatchIndex(text, -1) {
		if fallback.MatchString(text[m[1]:min(len(text), m[1]+40)]) {
			continue
		}
		for i := 2; i < len(m); i += 2 {
			if m[i] >= 0 {
				add(text[m[i]:m[i+1]], m[0])
			}
		}
	}
	for _, m := range unpacked.FindAllStringSubmatchIndex(text, -1) {
		for _, part := range strings.Split(text[m[2]:m[3]], ",") {
			name, _, _ := strings.Cut(part, ":")
			if name = strings.TrimSpace(name); !strings.Contains(part, "=") && dotenv.KeyRe.MatchString(name) {
				add(name, m[0])
			}
		}
	}
	return out
}

// repoFiles visits the files that are, or could be, committed. It returns false outside a git repository.
func repoFiles(root string, visit func(rel string) bool, each func(rel string, data []byte)) bool {
	b, err := git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard").Output()
	if err != nil {
		return false
	}
	for _, f := range strings.Split(string(b), "\x00") {
		if f == "" || !visit(f) {
			continue
		}
		full := filepath.Join(root, f)
		if st, err := os.Lstat(full); err != nil || !st.Mode().IsRegular() || st.Size() > 5<<20 {
			continue
		}
		if data, err := os.ReadFile(full); err == nil {
			each(f, data)
		}
	}
	return true
}

type checkResult struct {
	Service string            `json:"service"`
	Missing []string          `json:"missing"` // required, and not there
	Wrong   map[string]string `json:"wrong"`   // there, but not the right kind
	Unknown map[string]string `json:"unknown"` // name in the code -> file:line
	names   []string
}

func cmdCheck(args []string) {
	c := newScoped()
	var strict, noCode bool
	var ignore string
	c.opt(&strict, "strict", "", "also fail if the code reads a variable that envx doesn't have")
	c.opt(&noCode, "no-code", "", "don't look at the code")
	c.opt(&ignore, "ignore", "names", "names in the code that are fine, separated by commas (FOO,BAR_*)")
	asJSON := c.jsonFlag()
	c.none(args)
	p := c.project()
	services := []string{p.svc}
	if p.svc == "" && c.svc == "" {
		services = append(services, p.pf.names()...)
	}
	var results []*checkResult
	everything := map[string]bool{}
	for _, s := range services {
		d := p.cl.get(p.path("/secrets/check" + q("env", p.env, "service", s)))
		r := &checkResult{Service: s, Missing: texts(d["missing"]), Wrong: map[string]string{}, Unknown: map[string]string{}, names: texts(d["names"])}
		if w, _ := d["wrong"].(map[string]any); w != nil {
			for k, v := range w {
				r.Wrong[clean(k)] = clean(fmt.Sprint(v))
			}
		}
		for _, n := range r.names {
			everything[n] = true
		}
		results = append(results, r)
	}
	if !noCode {
		p.codeNames(results, everything, strings.Split(ignore, ","))
	}
	bad := false
	for _, r := range results {
		bad = bad || len(r.Missing)+len(r.Wrong) > 0 || (strict && len(r.Unknown) > 0)
	}
	if *asJSON {
		printJSON(map[string]any{"env": p.env, "ok": !bad, "services": results})
	} else {
		for _, r := range results {
			r.print(p.env, len(results) > 1)
		}
	}
	if bad {
		exit(1)
	}
}

func texts(v any) []string {
	l, _ := v.([]any)
	out := []string{}
	for _, x := range l {
		out = append(out, clean(fmt.Sprint(x)))
	}
	return out
}

func (r *checkResult) print(env string, several bool) {
	where := clean(env)
	if several || r.Service != "" {
		where += " · " + clean(firstNonEmpty(r.Service, "shared"))
	}
	if len(r.Missing)+len(r.Wrong)+len(r.Unknown) == 0 {
		fmt.Printf("ok       %s\n", where)
		return
	}
	for _, k := range r.Missing {
		fmt.Printf("MISSING  %s: %s is required\n", where, k)
	}
	for _, k := range mapKeys(r.Wrong) {
		fmt.Printf("WRONG    %s: %s %s\n", where, k, r.Wrong[k])
	}
	for _, k := range mapKeys(r.Unknown) {
		fmt.Printf("unknown  %s: %s is read in %s, but envx doesn't have it\n", where, k, r.Unknown[k])
	}
}

// codeNames compares the code with what envx has. A file belongs to the service whose folder it is in. Code outside of
// those folders is used by any of them, so there a name is fine if one of them has it.
func (p *project) codeNames(results []*checkResult, everything map[string]bool, ignore []string) {
	byService := map[string]*checkResult{}
	for _, r := range results {
		byService[r.Service] = r
	}
	isCode := func(f string) bool {
		return slices.Contains(codeFiles, path.Ext(f)) && !testFile.MatchString(f)
	}
	ok := repoFiles(p.root, isCode, func(f string, data []byte) {
		r := byService[p.pf.serviceForDir(path.Dir(f))]
		if r == nil {
			return // somebody else's part of the repository
		}
		used := usedNames(string(data))
		for _, k := range mapKeys(used) {
			known := slices.Contains(r.names, k) || (r.Service == "" && everything[k])
			if known || r.Unknown[k] != "" || slices.ContainsFunc(ignore, func(i string) bool {
				i = strings.TrimSpace(i)
				return i == k || (strings.HasSuffix(i, "*") && strings.HasPrefix(k, i[:len(i)-1]))
			}) {
				continue
			}
			r.Unknown[k] = fmt.Sprintf("%s:%d", clean(f), used[k])
		}
	})
	if !ok {
		note("this is no git repository, so the code was not checked")
	}
}

// gapNote passes on what the server says is missing for the environment that was just read.
func (p *project) gapNote(strict bool) {
	list := func(h string) (out []string) {
		for _, n := range strings.Split(p.cl.head.Get(h), ",") {
			if dotenv.KeyRe.MatchString(n) {
				out = append(out, n)
			}
		}
		return
	}
	var msg []string
	if l := list("X-Envx-Missing"); len(l) > 0 {
		msg = append(msg, strings.Join(l, ", ")+map[bool]string{true: " is", false: " are"}[len(l) == 1]+" required in "+clean(p.env)+" and missing")
	}
	if l := list("X-Envx-Wrong"); len(l) > 0 {
		msg = append(msg, strings.Join(l, ", ")+map[bool]string{true: " has", false: " have"}[len(l) == 1]+" the wrong kind of value")
	}
	if len(msg) == 0 {
		return
	}
	if strict {
		fail("%s. Nothing was started", strings.Join(msg, "; "))
	}
	note("%s. More: envx check -e %s", strings.Join(msg, "; "), clean(p.env))
}

// ---------- rules ----------

func (p *project) specs() []row {
	return p.cl.get(p.path("/specs" + q("service", p.svc))).rows("specs")
}

func cmdRequire(args []string) {
	c := newScoped()
	var in, about, kind, example string
	var off bool
	c.opt(&in, "in", "environments", "where it is required, such as main or stage,main (default: everywhere)")
	c.opt(&about, "about", "text", "what it is for")
	c.opt(&kind, "kind", "kind", "what the value has to be: url, number, bool or json")
	c.opt(&example, "example", "text", "an example, for .env.example. Never a real secret")
	c.opt(&off, "off", "", "forget the rule")
	keys := c.parse(args)
	p := c.project()
	have := p.specs()
	if len(keys) == 0 {
		if in+about+kind+example != "" || off {
			misuse("name the variables")
		}
		var lines [][]string
		for _, s := range have {
			req := strings.Join(texts(s["required"]), ", ")
			if req == "*" {
				req = "everywhere"
			}
			lines = append(lines, []string{s.str("key"), firstNonEmpty(req, "-"), firstNonEmpty(s.str("kind"), "-"), clean(s.str("about"))})
		}
		if len(lines) == 0 {
			fmt.Println("No rules yet. Add one: envx require DATABASE_URL --kind url")
			return
		}
		printTable([]string{"VARIABLE", "REQUIRED IN", "KIND", "ABOUT"}, lines)
		return
	}
	var out []map[string]any
	for _, k := range keys {
		checkKey(k)
		s := map[string]any{"key": k, "about": "", "kind": "", "example": "", "required": []string{}}
		if !off {
			s["required"] = []string{"*"}
			for _, h := range have {
				if h.str("key") == k && h.str("scope") == p.scopeName() {
					s["about"], s["kind"], s["example"], s["required"] = h["about"], h["kind"], h["example"], h["required"]
					if in == "" && about+kind+example == "" {
						s["required"] = []string{"*"}
					}
				}
			}
			if in != "" {
				s["required"] = strings.Split(strings.ReplaceAll(in, " ", ""), ",")
			}
			for name, v := range map[string]string{"about": about, "kind": kind, "example": example} {
				if v != "" {
					s[name] = v
				}
			}
		}
		out = append(out, s)
	}
	check(p.cl.do("PUT", p.path("/specs"), map[string]any{"service": p.svc, "specs": out}, nil))
	fmt.Printf("%s %s  [%s · %s]\n", map[bool]string{true: "Forgot the rule for", false: "Saved the rule for"}[off], strings.Join(keys, ", "), p.pf.Org+"/"+p.pf.Project, p.scopeName())
}

// ---------- .env.example ----------

func cmdExample(args []string) {
	c := newScoped()
	file, format := "", "dotenv"
	var stdout, verify bool
	c.opt(&format, "format", "format", "dotenv, or ts for TypeScript types")
	c.opt(&file, "o output", "file", "write to this file (default .env.example, or env.d.ts)")
	c.opt(&stdout, "stdout", "", "print instead of writing a file")
	c.opt(&verify, "check", "", "write nothing, exit with 1 if the file is out of date")
	c.none(args)
	if format != "dotenv" && format != "ts" {
		misuse("the format is dotenv or ts, not %q", clean(format))
	}
	if stdout && (verify || file != "") {
		misuse("--stdout goes with neither -o nor --check")
	}
	p := c.project()
	text := p.example(format)
	if stdout {
		fmt.Print(text)
		return
	}
	if file == "" {
		file = map[string]string{"dotenv": ".env.example", "ts": "env.d.ts"}[format]
	}
	if verify {
		b, err := os.ReadFile(file)
		if err != nil || strings.ReplaceAll(string(b), "\r\n", "\n") != text {
			fail("%s is out of date. Run: envx example", clean(file))
		}
		fmt.Printf("%s is up to date\n", clean(file))
		return
	}
	abs, err := filepath.Abs(file)
	check(err)
	if rel, ok := below(p.root, abs); ok {
		check(writeInside(p.root, rel, []byte(text), 0o644))
	} else {
		check(os.WriteFile(abs, []byte(text), 0o644))
	}
	fmt.Printf("Wrote %s. It holds names and no values, so commit it.\n", clean(file))
	if git(p.root, "rev-parse").Run() == nil && ignored(abs) {
		note("git ignores %s. Add this line to .gitignore: !%s", clean(file), clean(filepath.Base(file)))
	}
}

func (p *project) example(format string) string {
	specs := map[string]row{}
	names := map[string]bool{}
	for _, s := range p.specs() {
		specs[s.str("key")] = s
		names[s.str("key")] = true
	}
	for _, k := range p.cl.get(p.path("/secrets/drift" + q("service", p.svc))).rows("keys") {
		names[k.str("key")] = true
	}
	var b strings.Builder
	if format == "ts" {
		b.WriteString("// Made by `envx example --format ts`. Don't edit it here.\ndeclare namespace NodeJS {\n  interface ProcessEnv {\n")
	} else {
		b.WriteString("# Made by `envx example`. Get the real values with: envx pull\n")
	}
	for _, k := range mapKeys(names) {
		if !dotenv.KeyRe.MatchString(k) {
			continue
		}
		s := specs[k]
		if s == nil {
			s = row{}
		}
		req := texts(s["required"])
		var about []string
		if t := clean(s.str("about")); t != "" {
			about = append(about, t)
		}
		if len(req) > 0 {
			about = append(about, "required"+map[bool]string{false: " in " + strings.Join(req, ", ")}[req[0] == "*"])
		}
		if t := s.str("kind"); t != "" {
			about = append(about, clean(t))
		}
		line := strings.Join(about, " · ")
		if format == "ts" {
			if line != "" {
				fmt.Fprintf(&b, "    /** %s */\n", strings.ReplaceAll(line, "*/", "* /"))
			}
			fmt.Fprintf(&b, "    %s%s: string;\n", k, map[bool]string{false: "?"}[len(req) > 0 && req[0] == "*"])
			continue
		}
		b.WriteString("\n")
		if line != "" {
			fmt.Fprintf(&b, "# %s\n", line)
		}
		b.WriteString(dotenv.Format(map[string]string{k: clean(s.str("example"))}))
	}
	if format == "ts" {
		b.WriteString("  }\n}\n")
	}
	return b.String()
}
