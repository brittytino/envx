package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/brittytino/envx/internal/dotenv"
)

// `envx run --mask` replaces secrets in what a command prints. It prevents accidents: a debug line, a stack trace, a
// connection string in an error message that would end up in the conversation with an AI tool or in a log. It is no
// wall: the command has the real values and can change their form before it prints them.

// agents are set by AI tools in the commands that they start.
var agents = []string{"CLAUDECODE", "CURSOR_AGENT", "GEMINI_CLI", "CODEX_SANDBOX", "CODEX_THREAD_ID", "OPENCODE", "AUGMENT_AGENT", "CLINE_ACTIVE", "AI_AGENT"}

func startedByAgent() bool {
	return slices.ContainsFunc(agents, func(n string) bool { return os.Getenv(n) != "" })
}

type pattern struct{ text, label []byte }

type masker struct {
	first [256][]pattern // by first byte, longest first
	short []string       // variables that are too short to look for
}

func newMasker(m map[string]string) *masker {
	k := &masker{}
	seen := map[string]bool{}
	add := func(v, name string) {
		if len(v) < 6 || seen[v] {
			return
		}
		seen[v] = true
		k.first[v[0]] = append(k.first[v[0]], pattern{[]byte(v), []byte("[" + name + "]")})
	}
	forms := func(v, name string) {
		add(v, name)
		add(url.QueryEscape(v), name)
		add(url.PathEscape(v), name)
		if b, err := json.Marshal(v); err == nil {
			add(string(b[1:len(b)-1]), name)
		}
		var b bytes.Buffer // and the way most languages write it, with & < > as they are
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(false)
		if e.Encode(v) == nil {
			add(strings.Trim(b.String(), "\n")[1:b.Len()-2], name)
		}
	}
	for _, name := range mapKeys(m) {
		v := strings.TrimSpace(m[name])
		for _, pw := range passwordsIn(v) {
			forms(pw, name)
		}
		if strings.Contains(v, "\n") {
			for _, l := range strings.Split(v, "\n") {
				if l = strings.TrimSpace(l); len(l) >= 16 && !strings.HasPrefix(l, "-----") && (dotenv.SecretName(name) || dotenv.LooksSecret(l)) {
					forms(l, name)
				}
			}
			continue
		}
		switch {
		case dotenv.SecretName(name):
			if isPath(v) && pathName.MatchString(name) {
				continue
			}
			if len(v) < 6 && strings.ContainsFunc(v, unicode.IsLetter) && !slices.Contains(everyday, strings.ToLower(v)) {
				k.short = append(k.short, name)
			}
			if !slices.Contains(everyday, strings.ToLower(v)) {
				forms(v, name)
			}
		case dotenv.LooksSecret(v) && !isPlain(name, v):
			forms(v, name)
		}
	}
	for i := range k.first {
		slices.SortStableFunc(k.first[i], func(a, b pattern) int { return len(b.text) - len(a.text) })
	}
	return k
}

// everyday are values that would turn ordinary words of the output into names of variables.
var everyday = []string{"true", "false", "none", "null", "password", "secret", "postgres", "mysql", "redis", "admin", "guest", "default", "localhost", "example", "changeme"}

var userinfo = regexp.MustCompile(`//([^/:@\s]*):([^\s]*)@`)

// passwordsIn finds the password in an address. Many of them are not written the way the standard wants it, with # or
// / or @ in the password, or with something in front, as in jdbc:postgresql://. So it takes every reading that is possible.
func passwordsIn(v string) (out []string) {
	m := userinfo.FindStringSubmatch(v)
	if m == nil {
		return nil
	}
	user, rest := m[1], m[2] // up to the last @
	first, _, _ := strings.Cut(rest, "@")
	for _, pw := range slices.Compact([]string{rest, first}) {
		plain, err := url.PathUnescape(pw)
		if err != nil {
			plain = pw
		}
		for _, p := range slices.Compact([]string{pw, plain}) {
			if p != user && !slices.Contains(everyday, strings.ToLower(p)) {
				out = append(out, p)
			}
		}
	}
	return
}

var (
	pathName  = regexp.MustCompile(`(?i)(PATH|FILE|DIR)$`)
	pathValue = regexp.MustCompile(`^(~|\.{0,2}/|[A-Za-z]:[\\/])[^:@?=]*$`)
	plainWord = regexp.MustCompile(`^(?:[a-z]+|[A-Z]+|[A-Z][a-z]+|(?:[a-z]+)?[0-9]{1,4})$`)
	between   = regexp.MustCompile(`[-_. ,:/@]+`)
)

func isPath(v string) bool { return pathValue.MatchString(v) }

// isPlain: paths, names and lists of words. Without them, an AI tool could not work with the output of a compiler.
func isPlain(name, v string) bool {
	if isPath(v) || strings.Contains(strings.ToUpper(name), "PUBLIC") {
		return true
	}
	for _, w := range between.Split(strings.Trim(v, "-_. ,:/@"), -1) {
		if !plainWord.MatchString(w) {
			return false
		}
	}
	return true
}

// apply masks what it can in b. Without more to come, everything is decided; otherwise it returns the end of b that
// may be the beginning of a secret.
func (k *masker) apply(out *bytes.Buffer, b []byte, last bool) (rest []byte) {
	from := 0
next:
	for i := 0; i < len(b); {
		for _, p := range k.first[b[i]] {
			if bytes.HasPrefix(b[i:], p.text) {
				out.Write(b[from:i])
				out.Write(p.label)
				i += len(p.text)
				from = i
				continue next
			}
			if !last && len(b)-i < len(p.text) && bytes.HasPrefix(p.text, b[i:]) {
				out.Write(b[from:i])
				return b[i:]
			}
		}
		i++
	}
	out.Write(b[from:])
	return nil
}

// maskWriter is one of the command's outputs.
type maskWriter struct {
	mu   sync.Mutex
	k    *masker
	to   io.Writer
	held []byte
}

func (w *maskWriter) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out bytes.Buffer
	w.held = bytes.Clone(w.k.apply(&out, append(w.held, b...), false))
	if _, err := w.to.Write(out.Bytes()); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (w *maskWriter) finish() {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out bytes.Buffer
	w.k.apply(&out, w.held, true)
	w.held = nil
	w.to.Write(out.Bytes())
}

// runMasked stays between the command and its output. Its input, signals and exit code are passed on.
func runMasked(args, env []string, m map[string]string) {
	k := newMasker(m)
	if len(k.short) > 0 {
		note("too short to hide: %s", strings.Join(k.short, ", "))
	}
	out, errs := &maskWriter{k: k, to: os.Stdout}, &maskWriter{k: k, to: os.Stderr}
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = env, os.Stdin, out, errs
	cmd.WaitDelay = 2 * time.Second // something it left running in the background may keep the output open
	if err := cmd.Start(); err != nil {
		runFailed(args[0], err, errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist))
	}
	stop := passSignals(cmd.Process)
	err := cmd.Wait()
	stop()
	out.finish()
	errs.finish()
	if code := exitStatus(cmd.ProcessState); code != 0 {
		exit(code)
	}
	if err != nil && !errors.Is(err, exec.ErrWaitDelay) {
		fail("the output of %s could not be passed on: %v", clean(args[0]), err)
	}
}
