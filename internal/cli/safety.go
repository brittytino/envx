package cli

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"

	"github.com/brittytino/envx/internal/dotenv"
)

// ---------- leak scan ----------

func cmdScan(args []string) {
	c := newScoped()
	var history, staged, hook, ai bool
	c.opt(&history, "history", "", "also everything that was ever committed")
	c.opt(&staged, "staged", "", "only what the next commit would add. Fast, made for a git hook")
	c.opt(&hook, "hook", "", "check every commit from now on: installs a git hook in this repository")
	c.opt(&ai, "ai", "", "the settings files of AI tools, here and in your home folder")
	c.none(args)
	if n := len(slices.DeleteFunc([]bool{history, staged, hook, ai}, func(b bool) bool { return !b })); n > 1 {
		misuse("choose one of --history, --staged, --hook and --ai")
	}
	switch {
	case hook:
		installHook()
		return
	case staged:
		scanStaged(c)
		return
	case ai:
		scanAI(c)
		return
	}
	p := c.project()
	values := p.secretValues()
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
		if !repoFiles(p.root, func(string) bool { return true }, func(f string, data []byte) {
			for i, line := range bytes.Split(data, []byte("\n")) {
				report(fmt.Sprintf("%s:%d", f, i+1), line)
			}
		}) {
			fail("envx scan must run inside a git repository")
		}
	}
	if hits > 0 {
		fmt.Printf("\n%s found. Change those values at their provider first; deleting the line is not enough.\n", plural(hits, "leak"))
		exit(1)
	}
	fmt.Printf("No leaks found (%s checked).\n", plural(len(values), "value"))
}

// secretValues reads everything this person may read that is worth looking for: value -> where it belongs.
func (p *project) secretValues() map[string]string {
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
				v := dotenv.LongestLine(m[k]) // files are searched line by line
				if _, seen := values[v]; !seen && dotenv.LooksSecret(v) {
					values[v] = k + " (" + env + ")"
				}
			}
		}
	}
	return values
}
