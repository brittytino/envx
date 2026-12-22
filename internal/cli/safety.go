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
	"strings"
)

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

func longestLine(v string) string {
	best := ""
	for _, l := range strings.Split(v, "\n") {
		if l = strings.TrimSpace(l); len(l) > len(best) {
			best = l
		}
	}
	return best
}

func cmdScan(args []string) {
	c := newScoped()
	var history bool
	c.opt(&history, "history", "", "also everything that was ever committed")
	c.none(args)
	p := c.project()
	meta := p.detail()
	values := map[string]string{} // value -> label
	for _, e := range meta.rows("envs") {
		env := e.str("slug")
		if !e.is("can_read") {
			note("no access to %s, its values are not checked", env)
			continue
		}
		services := []string{""}
		for _, s := range meta.rows("services") {
			services = append(services, s.str("name"))
		}
		for _, svc := range services {
			m, _ := p.export(env, svc, false)
			for _, k := range mapKeys(m) {
				v := longestLine(m[k]) // files are searched line by line
				if _, seen := values[v]; !seen && looksSecret(v) {
					values[v] = k + " (" + env + ")"
				}
			}
		}
	}
	git := func(a ...string) *exec.Cmd {
		cmd := git(p.root, a...)
		cmd.Stderr = os.Stderr
		return cmd
	}
	hits := 0
	report := func(where string, line []byte) {
		for _, v := range mapKeys(values) {
			if bytes.Contains(line, []byte(v)) {
				hits++
				fmt.Printf("LEAK  %-40s %s\n", clean(where), values[v])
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
		fmt.Printf("\n%s found. Change those values at their provider first; deleting the line is not enough.\n", plural(hits, "leak"))
		exit(1)
	}
	fmt.Printf("No leaks found (%s checked).\n", plural(len(values), "value"))
}
