package cli

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// ---------- change requests ----------

func cmdChanges(args []string) {
	c := newCommon("changes")
	pos := c.parse(args)
	p := c.project()
	if len(pos) == 2 {
		path := p.path("/changes/" + pos[1])
		switch pos[0] {
		case "show":
			var d struct {
				Set       map[string]string
				Delete    []string
				Replace   bool
				CreatedBy string `json:"created_by"`
				Status    string
			}
			check(p.cl.do("GET", path, nil, &d))
			fmt.Printf("%s, requested by %s\n", d.Status, d.CreatedBy)
			keys := make([]string, 0, len(d.Set))
			for k := range d.Set {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Printf("  set    %s=%s\n", k, d.Set[k])
			}
			for _, k := range d.Delete {
				fmt.Printf("  delete %s\n", k)
			}
			if d.Replace {
				fmt.Println("  delete everything else in this scope")
			}
			return
		case "approve", "reject":
			check(p.cl.do("POST", path+"/"+pos[0], nil, nil))
			fmt.Println("Done:", pos[0])
			return
		}
	}
	if len(pos) != 0 {
		fail("usage: envx changes [show|approve|reject <id>]")
	}
	var out struct {
		Changes []struct {
			ID, Env, Service, Summary, Status string
			CreatedBy                         string `json:"created_by"`
		}
	}
	check(p.cl.do("GET", p.path("/changes"), nil, &out))
	n := 0
	for _, x := range out.Changes {
		if x.Status == "pending" {
			n++
			fmt.Printf("%s  %s · %s  %s  (by %s)\n", x.ID, x.Env, firstNonEmpty(x.Service, "shared"), x.Summary, x.CreatedBy)
		}
	}
	if n == 0 {
		fmt.Println("No changes are waiting for approval.")
	}
}

// ---------- leak scan ----------

// looksSecret skips values that are short or ordinary words/URLs, which would only produce noise.
func looksSecret(v string) bool {
	if len(v) < 12 || strings.Contains(v, "\n") {
		return false
	}
	if i := strings.Index(v, "://"); i > 0 && !strings.ContainsAny(v[i+3:], "@?") {
		rest := v[i+3:]
		if j := strings.IndexByte(rest, '/'); j < 0 || len(rest)-j < 20 {
			return false // plain URL without credentials
		}
	}
	n := map[rune]float64{}
	total := 0.0
	for _, r := range v {
		n[r]++
		total++
	}
	h := 0.0
	for _, c := range n {
		h -= c / total * math.Log2(c/total)
	}
	return h >= 3
}

func cmdScan(args []string) int {
	c := newCommon("scan")
	var history bool
	c.fs.BoolVar(&history, "history", false, "")
	c.parse(args)
	p := c.project()
	var meta struct {
		Envs []struct {
			Slug    string
			CanRead bool `json:"can_read"`
		}
		Services []struct{ Name string }
	}
	check(p.cl.do("GET", p.path(""), nil, &meta))
	values := map[string]string{} // value -> label
	for _, e := range meta.Envs {
		if !e.CanRead {
			fmt.Fprintf(os.Stderr, "note: no access to %s, its values are not checked\n", e.Slug)
			continue
		}
		for _, svc := range append([]struct{ Name string }{{""}}, meta.Services...) {
			for k, v := range p.export(e.Slug, svc.Name) {
				if _, seen := values[v]; !seen && looksSecret(v) {
					values[v] = k + " (" + e.Slug + ")"
				}
			}
		}
	}
	git := func(a ...string) *exec.Cmd {
		cmd := exec.Command("git", a...)
		cmd.Dir = p.root
		cmd.Stderr = os.Stderr
		return cmd
	}
	hits := 0
	report := func(where string, line []byte) {
		for v, label := range values {
			if bytes.Contains(line, []byte(v)) {
				hits++
				fmt.Printf("LEAK  %-40s %s\n", where, label)
			}
		}
	}
	if history {
		cmd := git("log", "--all", "-p", "-U0", "--no-color", "--no-ext-diff", "--format=%x00%h")
		out, err := cmd.StdoutPipe()
		check(err)
		check(cmd.Start())
		rd := bufio.NewReaderSize(out, 1<<16)
		commit, file := "", ""
		for {
			line, err := rd.ReadBytes('\n')
			switch {
			case bytes.HasPrefix(line, []byte{0}):
				commit = strings.TrimSpace(string(line[1:]))
			case bytes.HasPrefix(line, []byte("+++ ")):
				file = strings.TrimPrefix(strings.TrimSpace(string(line[4:])), "b/")
			case bytes.HasPrefix(line, []byte("+")):
				report(commit+" "+file, line)
			}
			if err == io.EOF {
				break
			}
			check(err)
		}
		check(cmd.Wait())
	} else {
		// tracked files plus new files that aren't ignored, i.e. everything that could be committed
		b, err := git("ls-files", "-z", "--cached", "--others", "--exclude-standard").Output()
		if err != nil {
			fail("envx scan must run inside a git repository")
		}
		for _, f := range strings.Split(string(b), "\x00") {
			full := filepath.Join(p.root, f)
			st, err := os.Lstat(full)
			if f == "" || err != nil || !st.Mode().IsRegular() || st.Size() > 5<<20 {
				continue
			}
			data, err := os.ReadFile(full)
			if err != nil {
				continue
			}
			for i, line := range bytes.Split(data, []byte("\n")) {
				report(fmt.Sprintf("%s:%d", f, i+1), line)
			}
		}
	}
	if hits > 0 {
		fmt.Printf("\n%d leak(s) found. Change those values at their provider first; deleting the line is not enough.\n", hits)
		return 1
	}
	fmt.Printf("No leaks found (%d values checked).\n", len(values))
	return 0
}
