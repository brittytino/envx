package cli

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/brittytino/envx/internal/dotenv"
)

// known are keys that can be told by their form alone, without asking anybody.
var known = []struct {
	name string
	re   *regexp.Regexp
}{
	{"an AWS access key", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"a GitHub token", regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})`)},
	{"a GitLab token", regexp.MustCompile(`\bglpat-[\w-]{20,}`)},
	{"a live Stripe key", regexp.MustCompile(`\b[sr]k_live_[A-Za-z0-9]{16,}`)},
	{"a Slack token", regexp.MustCompile(`\bxox[abprs]-[\w-]{20,}`)},
	{"a Slack webhook", regexp.MustCompile(`hooks\.slack\.com/services/T\w+/B\w+/\w{20,}`)},
	{"a Google API key", regexp.MustCompile(`\bAIza[\w-]{35}`)},
	{"an Anthropic key", regexp.MustCompile(`\bsk-ant-[\w-]{20,}`)},
	{"an OpenAI key", regexp.MustCompile(`\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{40,}`)},
	{"an npm token", regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`)},
	{"a SendGrid key", regexp.MustCompile(`\bSG\.[\w-]{20,}\.[\w-]{40,}`)},
	{"a DigitalOcean token", regexp.MustCompile(`\bdo[opr]_v1_[a-f0-9]{64}`)},
	{"an envx token", regexp.MustCompile(`\benvxt_[\w-]{20,}`)},
	{"a private key", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
}

func knownKey(line string) string {
	for _, k := range known {
		if m := k.re.FindString(line); m != "" && !strings.Contains(strings.ToUpper(m), "EXAMPLE") && (strings.HasPrefix(m, "-----") || dotenv.LooksSecret(m)) {
			return k.name
		}
	}
	return ""
}

type addedLine struct {
	at, text string
}

var hunk = regexp.MustCompile(`^@@ -\S+ \+(\d+)`)

func stagedLines(root string) []addedLine {
	cmd := git(root, "diff", "--cached", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "--diff-filter=ACMR", "--src-prefix=a/", "--dst-prefix=b/")
	out, err := cmd.StdoutPipe()
	check(err)
	check(cmd.Start())
	var lines []addedLine
	rd := bufio.NewReaderSize(out, 1<<16)
	file, n, header := "", 0, true
	for {
		b, err := rd.ReadBytes('\n')
		l := strings.TrimRight(string(b), "\r\n")
		switch {
		case strings.HasPrefix(l, "diff --git "):
			header = true
		case header && strings.HasPrefix(l, "+++ "):
			file = strings.TrimPrefix(strings.Trim(l[4:], `"`), "b/")
		case strings.HasPrefix(l, "@@ "):
			header = false
			if m := hunk.FindStringSubmatch(l); m != nil {
				fmt.Sscan(m[1], &n)
			}
		case !header && strings.HasPrefix(l, "+"):
			lines = append(lines, addedLine{fmt.Sprintf("%s:%d", clean(file), n), l[1:]})
			n++
		}
		if err == io.EOF {
			break
		}
		check(err)
	}
	if cmd.Wait() != nil {
		fail("envx scan must run inside a git repository")
	}
	return lines
}

const (
	pieceSize = 256 << 10
	overlap   = 16 << 10 // a secret on the border is whole in one of the two
)

// pieces cuts a very long line, such as a minified program, so that it fits into a request.
func pieces(l string) (out []string) {
	for len(l) > pieceSize {
		out = append(out, l[:pieceSize])
		l = l[pieceSize-overlap:]
	}
	return append(out, l)
}

// attempt runs a step that may fail. Its message comes back instead of ending the program.
func attempt(step func()) (msg string) {
	defer func() {
		if r := recover(); r != nil {
			e, ok := r.(cliError)
			if !ok {
				panic(r)
			}
			msg = strings.ReplaceAll(e.msg, "\n", " ")
		}
	}()
	step()
	return ""
}

func scanStaged(c *common) {
	_, root, cwd := here()
	if root == "" {
		root = cwd
	}
	var lines []addedLine
	for _, l := range stagedLines(root) {
		if len(strings.TrimSpace(l.text)) >= 12 && !strings.Contains(l.text, "envx:allow") {
			for _, part := range pieces(l.text) {
				lines = append(lines, addedLine{l.at, part})
			}
		}
	}
	hits, told := 0, map[string]bool{}
	leak := func(i int, what string) {
		if at := lines[i].at; !told[at] {
			told[at] = true
			hits++
			fmt.Printf("LEAK  %-40s %s\n", lines[i].at, what)
		}
	}
	msg := attempt(func() {
		if len(lines) == 0 {
			return
		}
		p := c.project()
		p.cl.hc.Timeout = 8 * time.Second // somebody waits for their commit
		for from := 0; from < len(lines); {
			var part []string
			size, i := 0, from
			for ; i < len(lines) && (size == 0 || size+len(lines[i].text) < 1<<20); i++ {
				part = append(part, lines[i].text)
				size += len(lines[i].text)
			}
			var d row
			check(p.cl.do("POST", p.path("/secrets/find"), map[string]any{"lines": part}, &d))
			for _, h := range d.rows("hits") {
				if at := int(h.num("line")); at >= 0 && at < len(part) {
					leak(from+at, clean(h.str("key"))+" ("+clean(h.str("env"))+")")
				}
			}
			from = i
		}
	})
	for i, l := range lines {
		if k := knownKey(l.text); k != "" {
			leak(i, k)
		}
	}
	if msg != "" {
		note("your values in envx were not compared: %s", msg)
	}
	if hits > 0 {
		fmt.Printf("\n%s in this commit. Take it out and read it from the environment instead. If it is meant to be there, end the line with envx:allow\n", plural(hits, "secret"))
		exit(1)
	}
}

const hookText = `#!/bin/sh
# Made by "envx scan --hook": stops a commit that contains one of your secrets.
command -v envx >/dev/null 2>&1 || exit 0
exec envx scan --staged
`

func installHook() {
	_, root, cwd := here()
	if root == "" {
		root = cwd
	}
	ask := func(what ...string) string {
		b, err := git(root, append([]string{"rev-parse"}, what...)...).Output()
		if err != nil {
			fail("this is no git repository")
		}
		s := strings.TrimSpace(string(b))
		if !filepath.IsAbs(s) {
			s = filepath.Join(root, s)
		}
		return s
	}
	hook, top, common := ask("--git-path", "hooks/pre-commit"), ask("--show-toplevel"), ask("--git-common-dir")
	if st, err := os.Stat(filepath.Join(top, ".husky")); err == nil && st.IsDir() {
		fail("this repository uses husky. Add this line to .husky/pre-commit: envx scan --staged")
	}
	_, inRepo := below(top, hook)
	_, inGit := below(common, hook)
	if !inRepo && !inGit {
		if rel, err := filepath.Rel(common, hook); err != nil || !filepath.IsLocal(rel) { // the hooks folder may not exist yet
			fail("git takes its hooks from %s, which other repositories may use too. Add this line to the pre-commit file there: envx scan --staged", clean(filepath.Dir(hook)))
		}
	}
	if b, err := os.ReadFile(hook); err == nil {
		if bytes.Contains(b, []byte("envx scan --staged")) {
			fmt.Println("Every commit is checked already.")
			return
		}
		fail("there is a pre-commit hook already. Add this line to %s: envx scan --staged", clean(hook))
	}
	check(os.MkdirAll(filepath.Dir(hook), 0o755))
	f, err := os.OpenFile(hook, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if errors.Is(err, fs.ErrExist) {
		fail("there is a pre-commit hook already, and it can't be read: %s", clean(hook))
	}
	check(err)
	_, err = f.WriteString(hookText)
	check(errors.Join(err, f.Close()))
	fmt.Println("From now on every commit here is checked for secrets. Each teammate runs this once: envx scan --hook")
}

// aiFiles are where AI tools keep settings, often with keys for the servers that they connect to. Everything an AI
// tool reads can end up in a conversation, so nothing secret should stand there.
var aiFiles = []string{".mcp.json", "mcp.json", ".claude/settings.json", ".claude/settings.local.json", ".cursor/mcp.json", ".vscode/mcp.json", ".vscode/settings.json", ".gemini/settings.json",
	".codex/config.toml", ".continue/config.json", ".continue/config.yaml", ".windsurf/mcp_config.json", ".aider.conf.yml", "opencode.json", "CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "GEMINI.md", ".cursorrules", ".github/copilot-instructions.md"}
var aiHome = []string{".claude.json", ".claude/settings.json", ".claude/CLAUDE.md", ".cursor/mcp.json", ".gemini/settings.json", ".codex/config.toml", ".codeium/windsurf/mcp_config.json", ".continue/config.json", ".continue/config.yaml",
	".aider.conf.yml", ".config/opencode/opencode.json", ".config/Claude/claude_desktop_config.json", "Library/Application Support/Claude/claude_desktop_config.json", "AppData/Roaming/Claude/claude_desktop_config.json"}

func scanAI(c *common) {
	_, root, cwd := here()
	if root == "" {
		root = cwd
	}
	type file struct{ name, path string }
	var files []file
	for _, f := range aiFiles {
		files = append(files, file{f, filepath.Join(root, filepath.FromSlash(f))})
	}
	if home, err := os.UserHomeDir(); err == nil {
		for _, f := range aiHome {
			files = append(files, file{"~/" + f, filepath.Join(home, filepath.FromSlash(f))})
		}
	}
	read, hits := 0, 0
	var at []string
	var lines []string
	for _, f := range files {
		st, err := os.Stat(f.path)
		if err != nil || !st.Mode().IsRegular() || st.Size() > 5<<20 {
			continue
		}
		b, err := os.ReadFile(f.path)
		if err != nil {
			continue
		}
		read++
		for i, l := range strings.Split(string(b), "\n") {
			if len(l) >= 12 && !strings.Contains(l, "envx:allow") {
				at = append(at, fmt.Sprintf("%s:%d", f.name, i+1))
				lines = append(lines, l)
			}
		}
	}
	values := map[string]string{}
	msg := attempt(func() {
		if len(lines) > 0 {
			values = c.project().secretValues()
		}
	})
	for i, l := range lines {
		what := knownKey(l)
		for _, v := range mapKeys(values) {
			if strings.Contains(l, v) {
				what = values[v]
				break
			}
		}
		if what != "" {
			hits++
			fmt.Printf("FOUND  %-44s %s\n", at[i], what)
		}
	}
	if msg != "" {
		note("your values in envx were not compared: %s", msg)
	}
	if hits > 0 {
		fmt.Printf("\n%s in the settings of AI tools. Put the name there instead, such as ${API_KEY}, and start the tool with: envx run -- %s\n", plural(hits, "secret"), "claude")
		exit(1)
	}
	fmt.Printf("No secrets in the settings of AI tools (%s checked).\n", plural(read, "file"))
}
