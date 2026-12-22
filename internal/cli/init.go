package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

func jsonString(m map[string]string) string {
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	e.Encode(m)
	return b.String()
}

// gitRemote returns origin's URL with any embedded credentials removed.
func gitRemote(dir string) string {
	cmd := exec.Command("git", "remote", "get-url", "origin")
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	s := strings.TrimSpace(string(out))
	if u, err := url.Parse(s); err == nil && u.User != nil {
		u.User = nil
		s = u.String()
	}
	return s
}

func slug(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func cmdInit(args []string) {
	c := newCommon()
	var org, proj, repo string
	var create, scan, yes bool
	c.opt(&org, "org", "name", "the organization")
	c.opt(&proj, "project", "name", "the project (default: the name of this folder)")
	c.opt(&repo, "repo", "url", "the repository's address (default: git's origin)")
	c.opt(&create, "create", "", "create the project if it doesn't exist")
	c.opt(&scan, "scan", "", "find .env files here and in sub-folders, and upload them")
	c.opt(&yes, "y yes", "", "don't ask before uploading")
	c.none(args)

	existing, root, cwd := here()
	pf := &projectFile{}
	if existing != nil && root == cwd {
		pf = existing
	}
	root = cwd
	uc := loadUserConfig()
	t := chooseServer(c.server, existing, uc)
	cl := uc.connect(t, "", "", "")
	if pf.Server == "" || c.server != "" {
		pf.Server = t.url
	}
	for _, s := range []string{org, proj} {
		if s != "" && !slugOK.MatchString(s) {
			misuse("%q: the short name of an organization or project has only lower-case letters, digits and dashes", clean(s))
		}
	}
	pf.Org, pf.Project = firstNonEmpty(org, pf.Org), firstNonEmpty(proj, pf.Project, slug(filepath.Base(root)))
	if pf.Org == "" {
		pf.Org = cl.chooseOrg()
	}
	if pf.Project == "" {
		misuse("this folder's name can't be a project name, add --project <name>")
	}
	if len(pf.Project) > 40 { // the longest the server takes
		pf.Project = strings.Trim(pf.Project[:40], "-")
	}

	p := &project{cl: cl, pf: pf, root: root}
	var detail row
	err := cl.do("GET", p.path(""), nil, &detail)
	if status(err) == 404 {
		if !create && !confirm(fmt.Sprintf("There is no project %q in %q yet. Create it?", pf.Project, pf.Org)) {
			fail("there is no project %s/%s that you can see. To create it, add --create", pf.Org, pf.Project)
		}
		if repo == "" {
			repo = gitRemote(root)
		}
		var made row
		check(cl.do("POST", "/api/orgs/"+pf.Org+"/projects", map[string]string{"name": pf.Project, "repo_url": repo}, &made))
		pf.Project = firstNonEmpty(made.str("slug"), pf.Project)
		fmt.Printf("Created project %s/%s\n", pf.Org, pf.Project)
		detail = p.detail()
	} else {
		check(err)
	}
	if pf.Services == nil {
		pf.Services = map[string]string{}
	}
	for _, s := range detail.rows("services") {
		if s.str("path") == "" {
			continue
		}
		if _, ok := localDir(s.str("path")); !ok {
			note("the folder of service %s (%s) is outside this repository, so it is left out", s.str("name"), s.str("path"))
			continue
		}
		pf.Services[s.str("name")] = s.str("path")
	}
	check(pf.save(root))
	fmt.Printf("Wrote %s (safe to commit, it contains no secrets)\n", projectFileName)
	if scan {
		p.scanAndImport(detail, yes)
	}
}

func (c *client) chooseOrg() string {
	list := c.get("/api/me").rows("orgs")
	if len(list) == 1 {
		return list[0].str("slug")
	}
	var names []string
	for _, o := range list {
		names = append(names, o.str("slug"))
	}
	if len(list) == 0 || !isTTY() {
		fail("which organization? Add --org with one of: %s", strings.Join(names, ", "))
	}
	fmt.Fprintln(os.Stderr, "Which organization?")
	for i, o := range list {
		fmt.Fprintf(os.Stderr, "  %d) %s (%s)\n", i+1, o.str("name"), o.str("slug"))
	}
	n, _ := strconv.Atoi(prompt("Number: ", ""))
	if n < 1 || n > len(list) {
		fail("that is not one of them")
	}
	return names[n-1]
}

type envFile struct {
	rel  string // dir relative to root ("" = root)
	name string
	env  string
}

var skipDirs = map[string]bool{"node_modules": true, ".git": true, "vendor": true, "dist": true, "build": true, ".next": true, "target": true, ".venv": true, "venv": true, "__pycache__": true, ".terraform": true}

func classify(name string) (env string, ok bool) {
	if !strings.HasPrefix(name, ".env") {
		return "", false
	}
	for _, bad := range []string{".example", ".sample", ".template", ".dist", ".defaults", ".bak", ".orig"} {
		if strings.HasSuffix(name, bad) {
			return "", false
		}
	}
	n := strings.TrimSuffix(strings.TrimPrefix(name, ".env"), ".local")
	switch n {
	case "", ".development", ".dev":
		return "dev", true
	case ".staging", ".stage":
		return "stage", true
	case ".production", ".prod", ".main":
		return "main", true
	}
	return "", false
}

// unknownEnvFile: it looks like a file with variables, but not for which environment. The person hears about it.
func unknownEnvFile(name string) bool {
	if name == ".envrc" || name == ".dev.vars" || (strings.HasSuffix(name, ".env") && name != ".env") {
		return true
	}
	for _, bad := range []string{".example", ".sample", ".template", ".dist", ".defaults", ".bak", ".orig", ".keys", ".vault", ".schema"} {
		if strings.Contains(name, bad) {
			return false
		}
	}
	return strings.HasPrefix(name, ".env.")
}

func findEnvFiles(root string) (out []envFile, unknown []string) {
	filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != root && (skipDirs[d.Name()] || (strings.HasPrefix(d.Name(), ".") && d.Name() != ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if env, ok := classify(d.Name()); ok {
			rel, _ := filepath.Rel(root, filepath.Dir(path))
			if rel == "." {
				rel = ""
			}
			out = append(out, envFile{filepath.ToSlash(rel), d.Name(), env})
		} else if unknownEnvFile(d.Name()) {
			rel, _ := filepath.Rel(root, path)
			unknown = append(unknown, filepath.ToSlash(rel))
		}
		return nil
	})
	// ".env" before ".env.local" so local overrides base
	sort.SliceStable(out, func(i, j int) bool {
		li := strings.HasSuffix(out[i].name, ".local")
		lj := strings.HasSuffix(out[j].name, ".local")
		return !li && lj
	})
	return out, unknown
}

// serviceNames gives every folder with .env files a service name. A folder the project already knows keeps its own.
func (pf *projectFile) serviceNames(dirs []string) map[string]string {
	names, used := map[string]string{}, map[string]bool{"shared": true, "": true}
	for n, d := range pf.Services {
		used[n] = true
		names[strings.Trim(filepath.ToSlash(filepath.Clean(filepath.FromSlash(d))), "/")] = n
	}
	for _, d := range dirs {
		if d == "" || names[d] != "" {
			continue
		}
		n := slug(filepath.Base(d))
		if used[n] {
			n = slug(strings.ReplaceAll(d, "/", "-"))
		}
		used[n] = true
		names[d] = n
	}
	names[""] = ""
	return names
}

// scanAndImport uploads every .env file it finds. One that can't be uploaded doesn't stop the others; it is named at
// the end together with the reason.
func (p *project) scanAndImport(detail row, yes bool) {
	files, unknown := findEnvFiles(p.root)
	if len(unknown) > 0 {
		defer func() {
			note("left alone, because envx can't tell which environment they are for: %s\n  Upload one with: envx push <file> -e <environment>", clean(strings.Join(unknown, ", ")))
		}()
	}
	if len(files) == 0 {
		fmt.Println("No .env files found to import.")
		return
	}
	dirs := map[string]bool{}
	for _, f := range files {
		dirs[f.rel] = true
	}
	nameFor := p.pf.serviceNames(mapKeys(dirs))
	envs := map[string]row{}
	for _, e := range detail.rows("envs") {
		envs[e.str("slug")] = e
	}

	fmt.Println("\nFound:")
	var lines [][]string
	var skipped []string
	todo := []envFile{}
	for _, f := range files {
		target := "shared"
		if f.rel != "" {
			target = "service " + nameFor[f.rel]
		}
		name, plan := filepath.ToSlash(filepath.Join(f.rel, f.name)), ""
		e, ok := envs[f.env]
		switch {
		case !ok:
			plan = "skipped, there is no environment " + f.env
		case e.is("can_write") && !e.is("approval"):
		case e.is("can_write") || e.is("can_propose"):
			plan = "needs approval"
		default:
			plan = "skipped, " + f.env + " is closed to you"
		}
		if strings.HasPrefix(plan, "skipped") {
			skipped = append(skipped, fmt.Sprintf("%s: %s", name, strings.TrimPrefix(plan, "skipped, ")))
		} else {
			todo = append(todo, f)
		}
		lines = append(lines, []string{"  " + clean(name), "→ " + f.env, target, plan})
	}
	printTable(nil, lines)
	if len(todo) > 0 && !yes && !confirm("\nCreate these services and upload the variables?") {
		fmt.Println("Nothing uploaded. Run it again with --yes to skip this question.")
		return
	}

	failed := false
	problem := func(name string, err error) {
		failed = true
		skipped = append(skipped, fmt.Sprintf("%s: %s", name, strings.ReplaceAll(err.Error(), "\n", " ")))
	}
	made := map[string]error{"": nil}
	total, pending := 0, 0
	for _, f := range todo {
		name := filepath.ToSlash(filepath.Join(f.rel, f.name))
		if _, done := made[f.rel]; !done {
			made[f.rel] = p.addService(nameFor[f.rel], f.rel)
		}
		if err := made[f.rel]; err != nil {
			problem(name, err)
			continue
		}
		full := filepath.Join(p.root, filepath.FromSlash(f.rel), f.name)
		set, err := readEnv(full)
		if err != nil {
			problem(name, errors.New(strings.TrimPrefix(err.Error(), full+", ")))
			continue
		}
		if len(set) == 0 {
			continue
		}
		p.env, p.svc = f.env, nameFor[f.rel]
		res, err := p.upload(changes{set: set, reason: "envx init --scan: " + name})
		switch {
		case err != nil:
			problem(name, err)
		case res.Pending:
			pending += len(set)
			skipped = append(skipped, fmt.Sprintf("%s: sent for approval, a teammate has to agree (envx changes approve %s)", name, res.ID))
		default:
			total += len(res.Created) + len(res.Updated) + res.Unchanged
		}
	}
	fmt.Printf("\nImported %s.\n", plural(total, "variable"))
	if pending > 0 {
		fmt.Printf("Sent %s for approval.\n", plural(pending, "variable"))
	}
	if len(skipped) > 0 {
		fmt.Println("\nNot imported:")
		for _, s := range skipped {
			fmt.Println("  " + clean(s))
		}
		if len(todo) < len(files) {
			fmt.Println("An admin can upload those files with: envx push <file> -e <environment> [-s <service>]")
		}
	}
	fmt.Printf("\nNext steps:\n  - make sure .env files are in .gitignore (git rm --cached them if they were committed)\n  - commit %s\n  - run your app with:  envx run -- <your command>\n", projectFileName)
	if failed {
		exit(1)
	}
}

// addService creates a service if it isn't there and writes it down at once, so that a problem later doesn't lose it.
func (p *project) addService(name, dir string) error {
	if p.pf.Services[name] == dir {
		return nil
	}
	err := p.cl.do("POST", p.path("/services"), map[string]string{"name": name, "path": dir}, nil)
	if err != nil && status(err) != 409 {
		return err
	}
	p.pf.Services[name] = dir
	return p.pf.save(p.root)
}

// ---------- services ----------

func cmdServicesList(args []string) {
	c := newCommon()
	asJSON := c.jsonFlag()
	c.none(args)
	pf, _, _ := here()
	if pf == nil {
		fail("no %s here or in a parent folder. Run: envx init", projectFileName)
	}
	list, lines := []row{}, [][]string{}
	for _, n := range pf.names() {
		list = append(list, row{"name": n, "path": pf.Services[n]})
		lines = append(lines, []string{clean(n), clean(pf.Services[n])})
	}
	if *asJSON {
		printJSON(list)
		return
	}
	if len(list) == 0 {
		fmt.Println("No services: this project has shared variables only.")
		return
	}
	printTable(nil, lines)
}

func cmdServicesAdd(args []string) {
	c := newScoped()
	pos := c.parse(args)
	if len(pos) != 2 {
		misuse("name the service and its folder, seen from the top of the repository")
	}
	name, dir := pos[0], strings.Trim(filepath.ToSlash(pos[1]), "/")
	if _, ok := localDir(dir); !ok {
		misuse("%s is outside this repository", clean(pos[1]))
	}
	p := c.project()
	var out row
	check(p.cl.do("POST", p.path("/services"), map[string]string{"name": name, "path": dir}, &out))
	if p.pf.Services == nil {
		p.pf.Services = map[string]string{}
	}
	p.pf.Services[out.str("name")] = dir
	check(p.pf.save(p.root))
	fmt.Printf("Added service %s → %s\n", out.str("name"), clean(dir))
}
