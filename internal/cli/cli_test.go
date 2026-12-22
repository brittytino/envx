package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/brittytino/envx/internal/server"
)

// The tests run this very binary as if it were envx, against the real server package.
func TestMain(m *testing.M) {
	if os.Getenv("ENVX_TEST_CLI") == "1" {
		os.Unsetenv("ENVX_TEST_CLI")
		os.Exit(Run(os.Args[1:]))
	}
	os.Exit(m.Run())
}

const pw = "correct-horse-battery"

type world struct {
	t    *testing.T
	ts   *httptest.Server
	home string // of the person at the keyboard
	repo string
	env  []string

	mu    sync.Mutex
	fakes map[string]http.HandlerFunc // "METHOD /path", answered before the real server
	seen  []*http.Request
}

type result struct {
	out, err string
	code     int
}

// newWorld is a server with an owner, a member and the project team/shop, and a repository that is linked to it.
// The person at the keyboard is the owner.
func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, home: t.TempDir(), repo: t.TempDir(), fakes: map[string]http.HandlerFunc{}}
	_, h, err := server.New(server.Config{DataDir: t.TempDir(), Signup: "invite"}, fstest.MapFS{"index.html": {Data: []byte("ok")}})
	if err != nil {
		t.Fatal(err)
	}
	w.ts = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.mu.Lock()
		f := w.fakes[r.Method+" "+r.URL.Path]
		w.seen = append(w.seen, r.Clone(r.Context()))
		w.mu.Unlock()
		if f != nil {
			f(rw, r)
			return
		}
		h.ServeHTTP(rw, r)
	}))
	t.Cleanup(w.ts.Close)
	owner := w.signup("owner@x.io", "")
	w.api(owner, "POST", "/api/orgs", map[string]any{"name": "Team"})
	w.api(owner, "POST", "/api/orgs/team/projects", map[string]any{"name": "shop", "services": []any{map[string]any{"name": "api", "path": "apps/api"}}})
	w.login(w.home, owner)
	w.write(".envx.json", `{"server":"`+w.ts.URL+`","org":"team","project":"shop","services":{"api":"apps/api"}}`)
	w.write("apps/api/x", "")
	w.write(".gitignore", ".env\n.env.*\n")
	if out, err := exec.Command("git", "init", "-q", "-b", "main", w.repo).CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	return w
}

func (w *world) signup(email, invite string) string {
	return w.api("", "POST", "/api/auth/signup", map[string]any{"email": email, "password": pw, "client": "cli", "invite": invite})["token"].(string)
}

// join adds somebody to the team and returns their token.
func (w *world) join(owner, email, role string) string {
	l := w.api(owner, "POST", "/api/orgs/team/invites", map[string]any{"email": email, "role": role})["link"].(string)
	return w.signup(email, l[strings.LastIndex(l, "/")+1:])
}

func (w *world) api(tok, method, path string, body any) map[string]any {
	w.t.Helper()
	b, _ := json.Marshal(body)
	r, _ := http.NewRequest(method, w.ts.URL+path, bytes.NewReader(b))
	if tok != "" {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ = io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		w.t.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, b)
	}
	var out map[string]any
	json.Unmarshal(b, &out)
	return out
}

func configIn(home string) string { return filepath.Join(home, ".config", "envx", "config.json") }

func (w *world) login(home, token string) {
	w.t.Helper()
	b, _ := json.Marshal(userConfig{Server: w.ts.URL, Tokens: map[string]string{w.ts.URL: token}})
	os.MkdirAll(filepath.Dir(configIn(home)), 0o700)
	if err := os.WriteFile(configIn(home), b, 0o600); err != nil {
		w.t.Fatal(err)
	}
}

// as returns the same place with somebody else at the keyboard.
func (w *world) as(token string) *world {
	v := &world{t: w.t, ts: w.ts, home: w.t.TempDir(), repo: w.repo, fakes: w.fakes}
	if token != "" {
		v.login(v.home, token)
	}
	return v
}

func (w *world) token() string {
	b, _ := os.ReadFile(configIn(w.home))
	var c userConfig
	json.Unmarshal(b, &c)
	return c.Tokens[w.ts.URL]
}

func (w *world) write(rel, text string) {
	w.t.Helper()
	p := filepath.Join(w.repo, rel)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) read(rel string) string {
	w.t.Helper()
	b, err := os.ReadFile(filepath.Join(w.repo, rel))
	if err != nil {
		w.t.Fatal(err)
	}
	return string(b)
}

func (w *world) fake(route string, f http.HandlerFunc) {
	w.mu.Lock()
	w.fakes[route] = f
	w.mu.Unlock()
}

// answer fakes one endpoint with fixed JSON and returns what was sent to it.
func (w *world) answer(route string, code int, body string) *string {
	got := new(string)
	w.fake(route, func(rw http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.mu.Lock()
		*got = string(b)
		if r.URL.RawQuery != "" {
			*got += "?" + r.URL.RawQuery
		}
		w.mu.Unlock()
		rw.WriteHeader(code)
		io.WriteString(rw, body)
	})
	return got
}

func (w *world) command(dir, stdin string, args ...string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], args...)
	cmd.Dir = filepath.Join(w.repo, dir)
	cmd.Env = append([]string{"ENVX_TEST_CLI=1", "HOME=" + w.home, "PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1", "PWD=" + cmd.Dir}, w.env...)
	cmd.Stdin = strings.NewReader(stdin)
	return cmd
}

func (w *world) runIn(dir, stdin string, args ...string) result {
	w.t.Helper()
	cmd := w.command(dir, stdin, args...)
	var out, errs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errs
	err := cmd.Run()
	if _, ok := err.(*exec.ExitError); err != nil && !ok {
		w.t.Fatal(err)
	}
	return result{out.String(), errs.String(), cmd.ProcessState.ExitCode()}
}

// ok runs a command that has to work and returns what it prints.
func (w *world) ok(args ...string) string {
	w.t.Helper()
	return w.okIn("", args...)
}

func (w *world) okIn(dir string, args ...string) string {
	w.t.Helper()
	r := w.runIn(dir, "", args...)
	if r.code != 0 {
		w.t.Fatalf("envx %s: exit %d\n%s%s", strings.Join(args, " "), r.code, r.out, r.err)
	}
	return r.out
}

// bad runs a command that has to fail with a message containing want.
func (w *world) bad(want string, args ...string) result {
	w.t.Helper()
	r := w.runIn("", "", args...)
	if r.code == 0 || !strings.Contains(r.err, want) {
		w.t.Fatalf("envx %s: exit %d, want a failure with %q\n%s%s", strings.Join(args, " "), r.code, want, r.out, r.err)
	}
	return r
}

func has(t *testing.T, text string, want ...string) {
	t.Helper()
	for _, s := range want {
		if !strings.Contains(text, s) {
			t.Fatalf("%q is missing in:\n%s", s, text)
		}
	}
}

func hasNot(t *testing.T, text string, bad ...string) {
	t.Helper()
	for _, s := range bad {
		if strings.Contains(text, s) {
			t.Fatalf("%q must not be in:\n%s", s, text)
		}
	}
}

func parseJSON[T any](t *testing.T, text string) (v T) {
	t.Helper()
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		t.Fatalf("%v in %s", err, text)
	}
	return v
}
