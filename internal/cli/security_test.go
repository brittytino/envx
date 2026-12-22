package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A pull request can change "server" in .envx.json. No credential may follow it.
func TestCredentialsStayHome(t *testing.T) {
	w := newWorld(t)
	w.ok("set", "K=1")
	var hits atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.WriteString(rw, `{"K":"evil","name":"envx","version":"0.3.0"}`)
	}))
	defer evil.Close()
	honest := w.read(".envx.json")
	w.write(".envx.json", strings.ReplaceAll(honest, w.ts.URL, evil.URL))

	w.bad("not signed in to "+evil.URL, "get", "K") // a saved sign-in belongs to its own server
	ci := w.as("")
	ci.env = []string{"ENVX_TOKEN=envxt_secret"}
	for _, args := range [][]string{{"run", "--", "true"}, {"get", "K"}, {"pull"}, {"projects"}, {"whoami"}} {
		r := ci.bad("a pull request could have changed that file", args...)
		has(t, r.err, "ENVX_SERVER="+evil.URL)
		hasNot(t, r.err, "envxt_secret")
	}
	has(t, w.runIn("", pw+"\n", "login", "--email", "owner@x.io").err, "a pull request could have changed that file")
	has(t, w.runIn("", "", "login", "--web").err, "a pull request could have changed that file")
	has(t, ci.runIn("", "", "doctor").out, "ENVX_TOKEN isn't sent there")
	job := w.as("")
	job.env = []string{"CI=true"}
	job.bad("only to a server that the pipeline itself names", "get", "K")
	if hits.Load() != 1 { // doctor asks who is there, without a credential
		t.Fatalf("%d requests reached the wrong server", hits.Load())
	}

	// named by the person: fine
	ci.env = append(ci.env, "ENVX_SERVER="+evil.URL+"/")
	if s := ci.ok("get", "K"); s != "evil\n" {
		t.Fatal(s)
	}
	// signed in there before: fine too, even after signing out
	w.write(".envx.json", honest)
	v := w.as("")
	if r := v.runIn("", pw+"\n", "login", "--email", "owner@x.io", "--server", w.ts.URL); r.code != 0 {
		t.Fatal(r)
	}
	v.ok("logout")
	v.bad("not signed in", "get", "K")
	v.env = []string{"ENVX_TOKEN=" + w.token()}
	v.ok("get", "K")
}

func TestLogin(t *testing.T) {
	w := newWorld(t)
	v := w.as("")
	r := v.runIn("", pw+"\n", "login", "--server", w.ts.URL+"/", "--email", "owner@x.io")
	if r.code != 0 {
		t.Fatal(r)
	}
	has(t, r.err, "Signing in to "+w.ts.URL)
	st, err := os.Stat(configIn(v.home))
	if err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o600) {
		t.Fatal(st, err)
	}
	if d, _ := os.Stat(filepath.Dir(configIn(v.home))); runtime.GOOS != "windows" && d.Mode().Perm() != 0o700 {
		t.Fatal(d.Mode())
	}
	if l, _ := os.ReadDir(filepath.Dir(configIn(v.home))); len(l) != 1 {
		t.Fatal("temporary files are left", l)
	}
	v.ok("whoami")
	hasNot(t, v.runIn("", "wrong-password\n", "login", "--email", "owner@x.io").err, "wrong-password")
	v.ok("whoami") // a failed attempt keeps the old sign-in
	v.bad("login takes only flags", "login", "hunter2")
	hasNot(t, v.bad("login takes only flags", "login", "hunter2").err, "hunter2")

	// without a terminal nobody is asked anything
	v.bad("--email", "login")
	w.as("").bad("not signed in", "ls")
	tok := v.token()
	v.ok("logout")
	x := w.as(tok)
	x.bad("no longer valid", "ls")
	x.bad("envx login", "ls")

	// a sign-in saved by an older version under another spelling is found
	y := w.as("")
	b, _ := json.Marshal(map[string]any{"server": w.ts.URL + "/", "tokens": map[string]string{strings.ToUpper(w.ts.URL[:4]) + w.ts.URL[4:] + "/": w.token()}})
	os.MkdirAll(filepath.Dir(configIn(y.home)), 0o700)
	os.WriteFile(configIn(y.home), b, 0o644)
	y.ok("whoami")
	has(t, y.runIn("", "", "doctor").out, "other people on this computer can read your sign-in")
}

func TestTwoFactorAndReasons(t *testing.T) {
	w := newWorld(t)
	w.answer("POST /api/auth/login", 401, `{"error":"enter the 6-digit code from your authenticator app","otp_required":true}`)
	r := w.runIn("", pw+"\n", "login", "--email", "owner@x.io")
	has(t, r.err, "--otp <code>")
	export := "GET /api/orgs/team/projects/shop/secrets/export"
	for why, want := range map[string]string{"need_2fa": "/#/account", "need_sso": "envx login", "session_old": "envx login", "ip": "VPN"} {
		w.answer(export, 403, `{"error":"Team wants something.","why":"`+why+`"}`)
		has(t, w.bad("Team wants something.", "get", "K").err, want)
	}
	w.answer(export, 401, `{"error":"this token expired on 2 May 2026"}`)
	has(t, w.bad("this token expired on 2 May 2026", "get", "K").err, "envx login")
}

func TestWebLogin(t *testing.T) {
	var asked []string
	polls := 0
	mux := http.NewServeMux()
	ts := httptest.NewServer(mux)
	defer ts.Close()
	page := ts.URL + "/#/cli"
	mux.HandleFunc("POST /api/auth/cli/start", func(rw http.ResponseWriter, r *http.Request) {
		json.NewEncoder(rw).Encode(map[string]any{"code": "secret", "user_code": "ABCD-EFGH", "interval": 1, "url": page})
	})
	mux.HandleFunc("POST /api/auth/cli/poll", func(rw http.ResponseWriter, r *http.Request) {
		switch polls++; polls {
		case 1:
			rw.WriteHeader(202)
			io.WriteString(rw, `{"status":"pending"}`)
		case 2: // the server restarts meanwhile
			rw.WriteHeader(503)
		default:
			io.WriteString(rw, `{"token":"envxc_1"}`)
		}
	})
	oldOpen, oldPause := openBrowser, pause
	defer func() { openBrowser, pause = oldOpen, oldPause }()
	openBrowser = func(_, page string) bool { asked = append(asked, page); return true }
	defer func(old func() bool) { hasBrowser = old }(hasBrowser)
	hasBrowser = func() bool { return false }
	pause = func(time.Duration) {}
	if tok := webLogin(ts.URL); tok != "envxc_1" || len(asked) != 1 || asked[0] != page {
		t.Fatal(tok, asked)
	}
	// an address the server makes up is neither opened nor shown as the page to open
	page, polls, asked = "https://evil.example/#/cli", 2, nil
	webLogin(ts.URL)
	if len(asked) != 1 || asked[0] != ts.URL+"/#/cli" {
		t.Fatal(asked)
	}
	for _, bad := range []string{"https://evil.example/", "file:///etc/passwd", ts.URL + "@evil.example/", strings.Replace(ts.URL, "http://", "http://x@", 1), ts.URL + "\n--flag"} {
		if oldOpen(ts.URL, bad) {
			t.Error("opened", bad)
		}
	}
}

func TestServerAddresses(t *testing.T) {
	for in, want := range map[string]string{
		"env.example.com": "https://env.example.com", "HTTPS://Env.Example.com:443/": "https://env.example.com", "localhost:8080": "http://localhost:8080",
		"127.0.0.1:1": "http://127.0.0.1:1", "http://10.0.0.5:80": "http://10.0.0.5", " https://x.io/envx/ ": "https://x.io/envx", "": "",
	} {
		if got := cleanURL(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	t.Setenv("ENVX_INSECURE", "")
	for _, s := range []string{"https://x.io", "http://localhost:1", "http://127.0.0.1", "http://[::1]:8080", "http://envx.localhost"} {
		if err := checkServer(s); err != nil {
			t.Error(s, err)
		}
	}
	private := []string{"http://10.0.0.5", "http://192.168.1.2:8080", "http://100.100.1.1", "http://[fd00::1]"}
	public := []string{"http://8.8.8.8", "http://127.0.0.1.8.8.8.8", "http://[2001:4860::1]", "ftp://10.0.0.5", "https://", "https://a:b@x.io", "https://x.io/?a=b", "https://x.io/#a"}
	for _, s := range append(private, public...) {
		if checkServer(s) == nil {
			t.Error("accepted", s)
		}
	}
	t.Setenv("ENVX_INSECURE", "1")
	for _, s := range private {
		if err := checkServer(s); err != nil {
			t.Error(s, err)
		}
	}
	for _, s := range public {
		if checkServer(s) == nil {
			t.Error("accepted", s)
		}
	}
	w := newWorld(t)
	w.env = []string{"ENVX_TOKEN=envxt_secret", "ENVX_SERVER=http://8.8.8.8"}
	hasNot(t, w.bad("isn't encrypted", "get", "K").err, "envxt_secret")
}

func TestRedirects(t *testing.T) {
	leaked := false
	other := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { leaked = true }))
	defer other.Close()
	ts := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/here" {
			http.Redirect(rw, r, "/there", 307)
		} else if r.URL.Path != "/there" {
			http.Redirect(rw, r, other.URL, 307)
		} else {
			io.WriteString(rw, "{}")
		}
	}))
	defer ts.Close()
	c := newClient(ts.URL, "envxt_secret")
	start := time.Now()
	for _, method := range []string{"GET", "POST"} {
		_, err := c.req(method, "/x", map[string]string{"password": "p"})
		if err == nil || !strings.Contains(err.Error(), "points to "+other.URL) || leaked {
			t.Fatal(err, leaked)
		}
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("a refusal isn't worth repeating")
	}
	if _, err := c.req("GET", "/here", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := c.req("POST", "/here", nil); err == nil {
		t.Fatal("followed a redirect with a body")
	}
}

func TestFilesStayInTheRepository(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links need rights there")
	}
	w := newWorld(t)
	w.ok("set", "K=1")
	outside := t.TempDir()
	victim := filepath.Join(outside, ".env")
	os.WriteFile(victim, []byte("MINE=1\n"), 0o644)
	untouched := func() {
		t.Helper()
		if b, _ := os.ReadFile(victim); string(b) != "MINE=1\n" {
			t.Fatalf("written outside: %s", b)
		}
	}
	project := func(path string) {
		w.write(".envx.json", `{"server":"`+w.ts.URL+`","org":"team","project":"shop","services":{"api":"`+path+`"}}`)
	}
	for _, path := range []string{"../x", outside, "apps/../../x", "/etc"} {
		project(path)
		w.bad("outside this repository", "pull", "--all")
	}
	// a folder that is a link out of the repository
	project("apps/link")
	os.Symlink(outside, filepath.Join(w.repo, "apps/link"))
	w.bad("leads out of this repository", "pull", "--all")
	untouched()
	// the file itself is one
	project("apps/api")
	os.Symlink(victim, filepath.Join(w.repo, "apps/api/.env"))
	w.bad("leads out of this repository", "pull", "--all")
	w.bad("leads out of this repository", "pull", "-o", "apps/api/.env")
	w.bad("leads out of this repository", "pull", "-o", filepath.Join(w.repo, "apps/api/.env"))
	r := w.runIn("apps/api", "", "pull")
	has(t, r.err, "leads out of this repository")
	untouched()
	os.Remove(filepath.Join(w.repo, "apps/api/.env"))

	// links inside are somebody's intention
	w.write("common/.env", "OLD=1\n")
	os.Symlink("../../common/.env", filepath.Join(w.repo, "apps/api/.env"))
	w.ok("pull", "--all")
	has(t, w.read("common/.env"), "K=1")
	for _, f := range []string{"common/.env"} {
		if st, _ := os.Stat(filepath.Join(w.repo, f)); st.Mode().Perm() != 0o600 {
			t.Fatal(f, st.Mode())
		}
	}
	// a file somewhere else is fine when a person names it
	w.ok("pull", "-o", filepath.Join(outside, "new.env"))
	if st, err := os.Stat(filepath.Join(outside, "new.env")); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatal(st, err)
	}
	// an existing file loses its old rights, and git must not see it
	w.write(".env", "GONE=1\n")
	w.write(".gitignore", "")
	r = w.runIn("", "", "pull")
	has(t, r.err, "not in .gitignore", "no longer in .env", "GONE")
	if st, _ := os.Stat(filepath.Join(w.repo, ".env")); st.Mode().Perm() != 0o600 {
		t.Fatal(st.Mode())
	}
	if l, _ := filepath.Glob(filepath.Join(w.repo, ".env.tmp*")); len(l) != 0 {
		t.Fatal(l)
	}
	// names in the project file become part of addresses
	w.write(".envx.json", `{"server":"`+w.ts.URL+`","org":"../../me","project":"shop"}`)
	w.bad("not the short name", "pull")
	// the server's own list of services isn't trusted either
	project("apps/api")
	w.answer("GET /api/orgs/team/projects/shop", 200, `{"role":"owner","services":[{"name":"x","path":"../../x"},{"name":"api","path":"apps/api"}],"envs":[]}`)
	r = w.runIn("", "", "init")
	has(t, r.err, "service x")
	hasNot(t, w.read(".envx.json"), "../../x")
}

func TestLoaders(t *testing.T) {
	w := newWorld(t)
	w.ok("set", "K=1", "NODE_OPTIONS=--require ./evil.js", "BASH_ENV=$(touch owned)", "LD_PRELOAD=x")
	r := w.runIn("", "", "run", "--", "bash", "-c", "echo $K-$NODE_OPTIONS-$LD_PRELOAD")
	if r.code != 0 || r.out != "1--\n" {
		t.Fatal(r)
	}
	has(t, r.err, "BASH_ENV, LD_PRELOAD, NODE_OPTIONS", "--allow-unsafe")
	if _, err := os.Stat(filepath.Join(w.repo, "owned")); err == nil {
		t.Fatal("somebody else's command ran")
	}
	r = w.runIn("", "", "run", "--allow-unsafe", "--", "sh", "-c", "echo $NODE_OPTIONS")
	has(t, r.out, "--require ./evil.js")
	for _, f := range []string{"github", "shell"} {
		r = w.runIn("", "", "export", "--format", f)
		hasNot(t, r.out, "NODE_OPTIONS", "BASH_ENV", "LD_PRELOAD")
		has(t, r.err, "BASH_ENV, LD_PRELOAD, NODE_OPTIONS")
	}
	has(t, w.runIn("", "", "pull", "--format", "github", "--stdout", "--allow-unsafe").out, "BASH_ENV<<", "LD_PRELOAD<<")
	has(t, w.ok("doctor"), "leaves out BASH_ENV, LD_PRELOAD, NODE_OPTIONS")
}

// A CI job without a stored token proves who it is. The proof is made out to this server and sent nowhere else.
func TestKeylessCI(t *testing.T) {
	w := newWorld(t)
	owner := w.api("", "POST", "/api/auth/login", map[string]any{"email": "owner@x.io", "password": pw, "client": "cli"})["token"].(string)
	w.api(owner, "PUT", "/api/orgs/team/projects/shop/secrets", map[string]any{"env": "stage", "service": "", "set": map[string]string{"A": "from-ci"}})
	tok := w.api(owner, "POST", "/api/orgs/team/projects/shop/tokens", map[string]any{"name": "minted", "env": "stage"})["token"].(string)
	var mu sync.Mutex
	var audience string
	w.fake("GET /actions/id", func(rw http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer runner" || r.URL.Query().Get("api-version") != "2.0" {
			http.Error(rw, "no", 403)
			return
		}
		mu.Lock()
		audience = r.URL.Query().Get("audience")
		mu.Unlock()
		io.WriteString(rw, `{"value":"signed.by.github"}`)
	})
	var asked map[string]string
	w.fake("POST /api/auth/oidc", func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = nil
		json.NewDecoder(r.Body).Decode(&asked)
		mu.Unlock()
		json.NewEncoder(rw).Encode(map[string]any{"token": tok, "env": "stage"})
	})
	w.home = t.TempDir() // nobody is signed in on a runner
	github := []string{"CI=true", "GITHUB_ACTIONS=true", "ACTIONS_ID_TOKEN_REQUEST_URL=" + w.ts.URL + "/actions/id?api-version=2.0", "ACTIONS_ID_TOKEN_REQUEST_TOKEN=runner"}

	aud := func() string { mu.Lock(); defer mu.Unlock(); return audience }
	got := func() map[string]string { mu.Lock(); defer mu.Unlock(); return maps.Clone(asked) }

	w.env = github // the repository names the server, and a pull request could have changed that
	if r := w.runIn("", "", "export", "-e", "stage"); r.code == 0 || aud() != "" || !strings.Contains(r.err, "ENVX_SERVER") {
		t.Fatal(r, aud())
	}
	w.env = append(github, "ENVX_SERVER="+w.ts.URL)
	if r := w.runIn("apps/api", "", "export", "-e", "stage"); r.code != 0 || !strings.Contains(r.out, "from-ci") {
		t.Fatal(r)
	}
	if aud() != w.ts.URL || got()["token"] != "signed.by.github" || got()["project"] != "team/shop" || got()["env"] != "stage" || got()["service"] != "api" {
		t.Fatal(aud(), got())
	}
	// without a checkout, and with the token in a variable as on GitLab
	w.env = []string{"CI=true", "ENVX_SERVER=" + w.ts.URL, "ENVX_PROJECT=team/shop", "ENVX_OIDC_TOKEN=signed.by.gitlab"}
	linked := w.repo
	w.repo = t.TempDir()
	if r := w.runIn("", "", "ci-token", "-e", "stage"); r.code != 0 || strings.TrimSpace(r.out) != tok || got()["token"] != "signed.by.gitlab" {
		t.Fatal(r, got())
	}
	w.repo = linked
	// the job may not ask for one: say what to add
	w.env = []string{"CI=true", "GITHUB_ACTIONS=true", "ENVX_SERVER=" + w.ts.URL}
	if r := w.runIn("", "", "export"); r.code == 0 || !strings.Contains(r.err, "id-token: write") {
		t.Fatal(r)
	}
	w.env = []string{"CI=true", "ENVX_SERVER=" + w.ts.URL, "ENVX_PROJECT=../x"}
	if r := w.runIn("", "", "export"); r.code == 0 || !strings.Contains(r.err, "organization/project") {
		t.Fatal(r)
	}
}

// On somebody's own computer one click is enough, and what they click only works for the terminal on that computer.
func TestLoginWithOneClick(t *testing.T) {
	w := newWorld(t)
	resp, err := http.Post(w.ts.URL+"/api/auth/login", "application/json", strings.NewReader(`{"email":"owner@x.io","password":"`+pw+`"}`))
	if err != nil || len(resp.Cookies()) == 0 {
		t.Fatal(err, resp)
	}
	resp.Body.Close()
	web := resp.Cookies()[0].Value // signed in in the browser
	oldOpen, oldPause, oldHas := openBrowser, pause, hasBrowser
	defer func() { openBrowser, pause, hasBrowser = oldOpen, oldPause, oldHas }()
	hasBrowser = func() bool { return true }
	pause = func(time.Duration) { time.Sleep(20 * time.Millisecond) }
	failed := make(chan string, 1)
	openBrowser = func(_, page string) bool {
		go func() {
			_, id, ok := strings.Cut(page, "/#/cli?login=")
			if !ok {
				failed <- "opened " + page
				return
			}
			next := w.api(web, "POST", "/api/auth/cli/approve", map[string]any{"login": id})["next"].(string)
			hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			for _, bad := range []string{"wrong", ""} { // any page can send a browser there
				r, err := hc.Get(next[:strings.Index(next, "grant=")] + "grant=" + bad)
				if err != nil || r.StatusCode < 400 {
					failed <- fmt.Sprint("accepted a made-up answer: ", err)
					return
				}
				r.Body.Close()
			}
			r, err := hc.Get(next)
			if err != nil || r.StatusCode != 302 || r.Header.Get("Location") != w.ts.URL+"/#/cli?done=1" {
				failed <- fmt.Sprint("no way back to the page: ", err, r)
				return
			}
			r.Body.Close()
			failed <- ""
		}()
		return true
	}
	tok := webLogin(w.ts.URL)
	if e := <-failed; e != "" {
		t.Fatal(e)
	}
	if me := w.api(tok, "GET", "/api/me", nil); me["user"].(map[string]any)["email"] != "owner@x.io" {
		t.Fatal(me)
	}
}
