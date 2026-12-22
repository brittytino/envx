package cli

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/brittytino/envx/internal/brand"
	"github.com/brittytino/envx/internal/dotenv"
)

type finding struct {
	Level string `json:"level"` // ok | note | fix
	Text  string `json:"text"`
}

type doctor struct{ found []finding }

func (d *doctor) add(level, f string, a ...any) {
	d.found = append(d.found, finding{level, fmt.Sprintf(f, a...)})
}

// try runs a step that may stop with an error, and writes the error down.
func (d *doctor) try(step func()) (ok bool) {
	defer func() {
		if r := recover(); r != nil {
			e, known := r.(cliError)
			if !known {
				panic(r)
			}
			d.add("fix", "%s", strings.ReplaceAll(e.msg, "\n", " "))
		}
	}()
	step()
	return true
}

// cmdDoctor looks for the usual reasons why something doesn't work. It names variables but never shows a value.
func cmdDoctor(args []string) {
	c := newScoped()
	asJSON := c.jsonFlag()
	c.none(args)
	d := &doctor{}
	pf, root, cwd := here()
	var uc *userConfig
	var t target
	online := d.try(func() {
		uc = loadUserConfig()
		t = chooseServer(c.server, pf, uc)
	}) && d.server(t)
	d.credentials()
	signedIn := false
	if online {
		d.try(func() { signedIn = d.signIn(uc, t, pf) })
	}
	switch {
	case pf == nil:
		d.add("note", "no %s here or in a parent folder. Start with: envx init", projectFileName)
	case signedIn:
		d.try(func() { d.project(c.project()) })
	}
	d.envFiles(pf, root, cwd)

	bad := false
	for _, f := range d.found {
		bad = bad || f.Level == "fix"
		if !*asJSON {
			fmt.Printf("%-5s %s\n", f.Level, f.Text)
		}
	}
	if *asJSON {
		printJSON(d.found)
	} else if !bad {
		fmt.Println("\nEverything envx needs is in place.")
	}
	if bad {
		exit(1)
	}
}

func (d *doctor) server(t target) (online bool) {
	if t.url == "" {
		d.add("fix", "no server configured. Run: envx login --server https://env.example.com")
		return false
	}
	return d.try(func() {
		cl := newClient(t.url, "")
		var cfg row
		sent := time.Now()
		check(cl.do("GET", "/api/config", nil, &cfg))
		v := cfg.str("version")
		if cfg.str("name") != brand.Name || v == "" {
			fail("%s answers, but it isn't an envx server", t.url)
		}
		d.add("ok", "server %s answers (from %s), envx %s", t.url, t.from, v)
		var a, b int
		fmt.Sscanf(brand.Version, "%d.%d", &a, &b)
		switch {
		case olderThan(v, a, b):
			d.add("note", "the server is older than this program (%s), so new commands may not work yet", brand.Version)
		case v != brand.Version:
			d.add("note", "this program is version %s. Update it if something is missing", brand.Version)
		}
		if at, err := http.ParseTime(cl.head.Get("Date")); err == nil {
			if off := at.Sub(sent); off > 90*time.Second || off < -90*time.Second {
				d.add("fix", "the clocks of this computer and the server differ by %s. Two-factor codes and CI sign-ins fail because of that", off.Round(time.Second).Abs())
			} else {
				d.add("ok", "both clocks agree")
			}
		}
	})
}

func (d *doctor) credentials() {
	p := configPath()
	st, err := os.Stat(p)
	if err != nil || runtime.GOOS == "windows" {
		return
	}
	if st.Mode().Perm()&0o077 != 0 {
		d.add("fix", "other people on this computer can read your sign-in. Run: chmod 600 %s", p)
	}
}

func (d *doctor) signIn(uc *userConfig, t target, pf *projectFile) bool {
	if os.Getenv("ENVX_TOKEN") == "" && uc.Tokens[t.url] == "" {
		d.add("fix", "you are not signed in to %s. Run: envx login", t.url)
		return false
	}
	if !uc.knows(t) {
		d.add("fix", "only %s names the server %s, so ENVX_TOKEN isn't sent there. If the address is right, set ENVX_SERVER=%s", projectFileName, t.url, t.url)
		return false
	}
	cl := uc.connect(t, "", "", "")
	var me row
	err := cl.do("GET", "/api/me", nil, &me)
	if status(err) == 403 && cl.fromEnv {
		d.add("ok", "ENVX_TOKEN is a project's token")
		return true
	}
	check(err)
	u, _ := me["user"].(map[string]any)
	how := ""
	if cl.fromEnv {
		how = " (from ENVX_TOKEN)"
	}
	d.add("ok", "signed in as %s%s", row(u).str("email"), how)
	return true
}

func (d *doctor) project(p *project) {
	var info row
	err := p.cl.do("GET", p.path(""), nil, &info)
	switch {
	case status(err) == 404:
		d.add("fix", "%s names %s/%s, which doesn't exist or is closed to you", projectFileName, p.pf.Org, p.pf.Project)
		return
	case status(err) == 403 && why(err) == "": // a token can read variables, but not what the project looks like
	default:
		check(err)
		d.add("ok", "project %s/%s, your role is %s", p.pf.Org, p.pf.Project, info.str("role"))
		there := map[string]string{}
		for _, s := range info.rows("services") {
			there[s.str("name")] = s.str("path")
			if _, ok := p.pf.Services[s.str("name")]; !ok && s.str("path") != "" {
				d.add("note", "service %s (%s) is missing in %s. Add it with: envx init", s.str("name"), s.str("path"), projectFileName)
			}
		}
		for _, n := range p.pf.names() {
			if _, ok := there[n]; !ok {
				d.add("fix", "%s lists a service %s that the server doesn't have. Add it with: envx services add %s %s", projectFileName, clean(n), clean(n), clean(p.pf.Services[n]))
			}
		}
	}
	for _, n := range p.pf.names() {
		dir, err := p.pf.dir(n)
		if err != nil {
			d.add("fix", "%v", err)
		} else if st, err := os.Stat(filepath.Join(p.root, dir)); err != nil || !st.IsDir() {
			d.add("note", "the folder of service %s (%s) isn't here", clean(n), clean(dir))
		}
	}
	d.drift(p)
}

// drift compares the .env file of this folder with what envx has.
func (d *doctor) drift(p *project) {
	m, mine := p.export(p.env, p.svc, false)
	d.add("ok", "%s: %s", p.describe(), plural(len(m), "variable"))
	if mine > 0 {
		d.add("note", "%s of them your own value (envx personal)", map[bool]string{true: "1 has", false: fmt.Sprintf("%d have", mine)}[mine == 1])
	}
	var loaders []string
	for _, k := range mapKeys(m) {
		if dotenv.Loader(k) {
			loaders = append(loaders, k)
		}
	}
	if len(loaders) > 0 {
		d.add("note", "`envx run` leaves out %s, because it changes how programs start (--allow-unsafe keeps it)", strings.Join(loaders, ", "))
	}
	local, err := readEnv(".env")
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		d.add("fix", "%v", err)
		return
	}
	var missing, extra, differ []string
	for _, k := range mapKeys(m) {
		if v, ok := local[k]; !ok {
			missing = append(missing, k)
		} else if v != m[k] {
			differ = append(differ, k)
		}
	}
	for _, k := range mapKeys(local) {
		if _, ok := m[k]; !ok {
			extra = append(extra, k)
		}
	}
	for _, x := range []struct {
		names []string
		text  string
	}{{missing, "missing in .env, `envx pull` brings them"}, {extra, "only in .env, `envx push` shares them"}, {differ, "different in .env"}} {
		if len(x.names) > 0 {
			d.add("note", "%s: %s", x.text, strings.Join(x.names, ", "))
		}
	}
	if len(missing)+len(extra)+len(differ) == 0 {
		d.add("ok", ".env has the same values as envx")
	}
}

func (d *doctor) envFiles(pf *projectFile, root, cwd string) {
	if pf == nil {
		root = cwd
	}
	safe := 0
	known, _ := findEnvFiles(root)
	for _, f := range known {
		rel := filepath.Join(filepath.FromSlash(f.rel), f.name)
		full := filepath.Join(root, rel)
		switch {
		case git(filepath.Dir(full), "ls-files", "--error-unmatch", "--", f.name).Run() == nil:
			d.add("fix", "%s is committed to git. Run: git rm --cached %s, then change the values in it: `envx scan --history` tells which ones leaked", clean(rel), clean(rel))
		case !ignored(full):
			d.add("fix", "%s is not in .gitignore, so it could be committed", clean(rel))
		default:
			safe++
		}
		if st, err := os.Stat(full); err == nil && runtime.GOOS != "windows" && st.Mode().Perm()&0o004 != 0 {
			d.add("note", "everybody on this computer can read %s. Run: chmod 600 %s", clean(rel), clean(rel))
		}
	}
	if safe > 0 {
		d.add("ok", "git ignores %s", plural(safe, ".env file"))
	}
}
