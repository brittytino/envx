package cli

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/brittytino/envx/internal/dotenv"
)

func jsonString(m map[string]string) string {
	b, _ := json.MarshalIndent(m, "", "  ")
	return string(b) + "\n"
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
	c := newCommon("init")
	var org, proj, repo string
	var create, scan, yes bool
	c.fs.StringVar(&org, "org", "", "")
	c.fs.StringVar(&proj, "project", "", "")
	c.fs.StringVar(&repo, "repo", "", "")
	c.fs.BoolVar(&create, "create", false, "")
	c.fs.BoolVar(&scan, "scan", false, "")
	c.fs.BoolVar(&yes, "yes", false, "")
	c.parse(args)

	cwd, err := os.Getwd()
	check(err)
	uc := loadUserConfig()
	existing, existingRoot, _ := findProjectFile(cwd)
	root := cwd
	var pf *projectFile
	if existing != nil && existingRoot == cwd {
		pf = existing
	} else {
		pf = &projectFile{}
	}
	cl := authedClient(c)
	if srv := serverURL(c.server, existing, uc); srv != "" && pf.Server == "" {
		pf.Server = srv
	}

	var me meResp
	check(cl.do("GET", "/api/me", nil, &me))
	if org != "" {
		pf.Org = org
	}
	if pf.Org == "" {
		switch {
		case len(me.Orgs) == 1:
			pf.Org = me.Orgs[0].Slug
		case !isTTY():
			fail("several organizations available — pass --org <slug>")
		default:
			fmt.Fprintln(os.Stderr, "Which organization?")
			for i, o := range me.Orgs {
				fmt.Fprintf(os.Stderr, "  %d) %s (%s)\n", i+1, o.Name, o.Slug)
			}
			var n int
			fmt.Sscanf(prompt("Number: "), "%d", &n)
			if n < 1 || n > len(me.Orgs) {
				fail("invalid choice")
			}
			pf.Org = me.Orgs[n-1].Slug
		}
	}
	if proj != "" {
		pf.Project = proj
	}
	if pf.Project == "" {
		pf.Project = slug(filepath.Base(root))
	}

	// does the project exist?
	var detail struct {
		Services []struct{ Name, Path string }
	}
	err = cl.do("GET", "/api/orgs/"+pf.Org+"/projects/"+pf.Project, nil, &detail)
	if ae, ok := err.(*apiError); ok && ae.Status == 404 {
		if !create {
			if !isTTY() || !confirm(fmt.Sprintf("Project %q doesn't exist in %q. Create it?", pf.Project, pf.Org)) {
				fail("project %s/%s not found — re-run with --create to create it", pf.Org, pf.Project)
			}
		}
		if repo == "" {
			repo = gitRemote(root)
		}
		check(cl.do("POST", "/api/orgs/"+pf.Org+"/projects", map[string]string{"name": pf.Project, "repo_url": repo}, nil))
		fmt.Printf("Created project %s/%s\n", pf.Org, pf.Project)
	} else {
		check(err)
		if pf.Services == nil {
			pf.Services = map[string]string{}
		}
		for _, s := range detail.Services {
			if s.Path != "" {
				pf.Services[s.Name] = s.Path
			}
		}
	}
	check(pf.save(root))
	fmt.Printf("Wrote %s (safe to commit — it contains no secrets)\n", projectFileName)

	if scan {
		scanAndImport(cl, pf, root, yes)
	}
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
		return "development", true
	case ".staging", ".stage":
		return "staging", true
	case ".production", ".prod":
		return "production", true
	}
	return "", false
}

func findEnvFiles(root string) []envFile {
	var out []envFile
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
		}
		return nil
	})
	// ".env" before ".env.local" so local overrides base
	sort.SliceStable(out, func(i, j int) bool {
		li := strings.HasSuffix(out[i].name, ".local")
		lj := strings.HasSuffix(out[j].name, ".local")
		return !li && lj
	})
	return out
}

func scanAndImport(cl *client, pf *projectFile, root string, yes bool) {
	files := findEnvFiles(root)
	if len(files) == 0 {
		fmt.Println("No .env files found to import.")
		return
	}
	// directory -> service name
	dirs := map[string]bool{}
	for _, f := range files {
		dirs[f.rel] = true
	}
	nameFor := map[string]string{}
	used := map[string]bool{}
	var dirList []string
	for d := range dirs {
		dirList = append(dirList, d)
	}
	sort.Strings(dirList)
	for _, d := range dirList {
		if d == "" {
			continue
		}
		n := slug(filepath.Base(d))
		if n == "" || n == "shared" || used[n] {
			n = slug(strings.ReplaceAll(d, "/", "-"))
		}
		used[n] = true
		nameFor[d] = n
	}
	singleRepo := len(dirList) == 1 && dirList[0] == ""

	fmt.Println("\nFound:")
	for _, f := range files {
		target := "shared"
		if f.rel != "" {
			target = "service " + nameFor[f.rel]
		}
		fmt.Printf("  %-40s → %-12s %s\n", filepath.ToSlash(filepath.Join(f.rel, f.name)), f.env, target)
	}
	if !yes && !confirm("\nCreate these services and upload the variables?") {
		fmt.Println("Nothing uploaded. Re-run with --yes to skip this prompt.")
		return
	}
	p := &project{cl: cl, pf: pf, root: root}
	if pf.Services == nil {
		pf.Services = map[string]string{}
	}
	for _, d := range dirList {
		if d == "" || singleRepo {
			continue
		}
		err := cl.do("POST", p.path("/services"), map[string]string{"name": nameFor[d], "path": d}, nil)
		if ae, ok := err.(*apiError); !ok && err != nil || (ok && ae.Status != 409) {
			check(err)
		}
		pf.Services[nameFor[d]] = d
	}
	total := 0
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f.rel), f.name))
		check(err)
		pairs, err := dotenv.Parse(string(b))
		if err != nil {
			fmt.Fprintf(os.Stderr, "skipping %s: %v\n", f.name, err)
			continue
		}
		set := map[string]string{}
		for _, kv := range pairs {
			set[kv.Key] = kv.Value
		}
		p.env, p.svc = f.env, nameFor[f.rel]
		if f.rel == "" {
			p.svc = ""
		}
		p.put(set, nil, false)
		total += len(set)
	}
	check(pf.save(root))
	fmt.Printf("\nImported %d variables. Next steps:\n  • make sure .env files are in .gitignore (git rm --cached them if they were committed)\n  • commit %s\n  • run your app with:  envx run -- <your command>\n", total, projectFileName)
}
