package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"
)

// fakeKnobs makes the fake GitHub behave like the real one on a bad day.
type fakeKnobs struct {
	delay    time.Duration
	refuse   func(r *http.Request) (code int, header map[string]string, msg string) // code 0 = go on
	onWrite  func(name string)                                                      // runs before a secret is stored
	repoID   int64                                                                  // 0 = 42
	repoName string                                                                 // the new name of acme/shop
	calls    []string                                                               // everything that was asked, "PUT DB"
	writes   int
	inFlight int
	most     int // requests at the same time
}

func (f *fakeGitHub) set(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

func (f *fakeGitHub) count() (calls, writes int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls), f.writes
}

func (f *fakeGitHub) reset() { f.set(func() { f.calls, f.writes = nil, 0 }) }

func (f *fakeGitHub) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n := len("/repos/acme/shop"); len(r.URL.Path) >= n && strings.EqualFold(r.URL.Path[:n], "/repos/acme/shop") { // GitHub ignores case
			r.URL.Path = "/repos/acme/shop" + r.URL.Path[n:]
		}
		path := r.URL.EscapedPath()
		f.mu.Lock()
		f.calls = append(f.calls, r.Method+" "+path[strings.LastIndex(path, "/")+1:])
		f.inFlight++
		f.most = max(f.most, f.inFlight)
		delay, refuse, onWrite, id, name := f.delay, f.refuse, f.onWrite, f.repoID, f.repoName
		secret := strings.Contains(path, "/secrets/") && r.Method != "GET"
		if secret {
			f.writes++
		}
		f.mu.Unlock()
		defer f.set(func() { f.inFlight-- })
		time.Sleep(delay)
		if refuse != nil {
			if code, h, msg := refuse(r); code != 0 {
				for k, v := range h {
					w.Header().Set(k, v)
				}
				w.WriteHeader(code)
				json.NewEncoder(w).Encode(map[string]string{"message": msg})
				return
			}
		}
		if secret && onWrite != nil {
			onWrite(r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:])
		}
		if id == 0 {
			id = 42
		}
		repo := func(name string) {
			json.NewEncoder(w).Encode(map[string]any{"id": id, "full_name": name, "private": true})
		}
		notFound := func() { http.Error(w, `{"message":"Not Found"}`, 404) }
		switch {
		case name != "" && path == "/repos/acme/shop":
			http.Redirect(w, r, fmt.Sprintf("/repositories/%d", id), 301)
			return
		case name != "" && r.Method != "GET" && strings.HasPrefix(path, "/repos/acme/shop/"):
			http.Redirect(w, r, fmt.Sprintf("/repositories/%d/%s", id, strings.TrimPrefix(path, "/repos/acme/shop/")), 307)
			return
		case name != "" && path == "/repos/"+name, path == fmt.Sprintf("/repositories/%d", id):
			repo(orDefault(name, "acme/shop"))
			return
		case path == "/repos/acme/shop" && id != 42 && strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ghp_test"):
			repo("acme/shop")
			return
		case path == "/repositories/42":
			notFound()
			return
		case name != "" && strings.HasPrefix(path, "/repos/"+name+"/"):
			r = r.Clone(r.Context())
			r.URL.Path, r.URL.RawPath = "/repos/acme/shop/"+strings.TrimPrefix(r.URL.Path, "/repos/"+name+"/"), ""
		case path == "/repos/acme/other" && r.Header.Get("Authorization") == "Bearer ghp_test":
			json.NewEncoder(w).Encode(map[string]any{"id": 77, "full_name": "acme/other"})
			return
		case strings.HasPrefix(path, "/repos/acme/other/actions/secrets"):
			r = r.Clone(r.Context())
			r.URL.Path = strings.Replace(r.URL.Path, "/other/", "/shop/", 1)
		}
		// environments exist once they were created, and lists come in pages
		if rest, ok := strings.CutPrefix(path, "/repositories/42/environments/"); ok {
			env, what, _ := strings.Cut(rest, "/")
			f.mu.Lock()
			there := slices.ContainsFunc(f.envCreated, func(e string) bool { return e == strings.NewReplacer("%2F", "/", "%20", " ").Replace(env) })
			f.mu.Unlock()
			if !there {
				notFound()
				return
			}
			if what == "secrets" {
				f.list(w, r, f.envSecrets)
				return
			}
			if r.Method == "DELETE" {
				n := strings.TrimPrefix(what, "secrets/")
				f.set(func() { delete(f.envSecrets, n); f.deleted = append(f.deleted, n) })
				w.WriteHeader(204)
				return
			}
		}
		if strings.HasPrefix(path, "/repos/acme/shop/environments/") && r.Method == "GET" {
			f.mu.Lock()
			there := slices.Contains(f.envCreated, strings.TrimPrefix(r.URL.Path, "/repos/acme/shop/environments/"))
			f.mu.Unlock()
			if !there {
				notFound()
				return
			}
			w.Write([]byte("{}"))
			return
		}
		if r.URL.Path == "/repos/acme/shop/actions/secrets" {
			f.list(w, r, f.repoSecrets)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (f *fakeGitHub) list(w http.ResponseWriter, r *http.Request, m map[string]string) {
	f.mu.Lock()
	names := []string{}
	for n := range m {
		names = append(names, n)
	}
	f.mu.Unlock()
	sort.Strings(names)
	size, _ := strconv.Atoi(orDefault(r.URL.Query().Get("per_page"), "30"))
	page, _ := strconv.Atoi(orDefault(r.URL.Query().Get("page"), "1"))
	out := []map[string]string{}
	for _, n := range names[min((page-1)*size, len(names)):min(page*size, len(names))] {
		out = append(out, map[string]string{"name": n})
	}
	json.NewEncoder(w).Encode(map[string]any{"total_count": len(names), "secrets": out})
}

// startSync runs the workers the way Run does. The returned function stops them and waits.
func startSync(t *testing.T, a *App) (stop func()) {
	a.sync.pause, a.sync.backoff = time.Millisecond, time.Millisecond
	a.sync.burst, a.sync.perSecond = 1e6, 1e6
	done := make(chan struct{})
	go func() { a.syncLoop(); close(done) }()
	stop = func() { a.stop(); <-done }
	t.Cleanup(stop)
	return stop
}

func statesOf(c *tc, tok, base string) string {
	out := []string{}
	for _, x := range list(c.expect(200, tok, "GET", base+"/github", nil), "targets") {
		out = append(out, x["state"].(string))
	}
	return strings.Join(out, " ")
}

// synced is a team whose project "p" is connected to acme/shop.
func synced(t *testing.T, mut func(*Config)) (*team, *fakeGitHub) {
	gh := newFakeGitHub(t)
	c := newTeamWith(t, func(cfg *Config) {
		cfg.GitHubAPI, cfg.SyncDelay = gh.srv.URL, time.Millisecond
		if mut != nil {
			mut(cfg)
		}
	})
	c.expect(200, c.admin, "PUT", c.p+"/github", map[string]any{"repo": "acme/shop", "token": "ghp_test"})
	return c, gh
}

func (c *team) target(want int, tok string, m map[string]any) string {
	c.t.Helper()
	id, _ := c.expect(want, tok, "POST", c.p+"/github/targets", m)["id"].(string)
	return id
}

func (c *team) quiet() {
	c.t.Helper()
	waitFor(c.t, "an empty queue", func() bool {
		var n int
		appOf(c.tc).db.QueryRow(`SELECT COUNT(*) FROM sync_targets WHERE dirty>0 OR removing=1`).Scan(&n)
		return n == 0
	})
}

func TestSyncSendsOnlyWhatChanged(t *testing.T) {
	c, gh := synced(t, nil)
	startSync(t, appOf(c.tc))
	set := map[string]string{}
	for i := range 20 {
		set[fmt.Sprintf("SHARED_%02d", i)] = "v"
	}
	c.put(200, c.owner, "main", set)
	for i := range 20 {
		name := fmt.Sprintf("svc%02d", i)
		c.expect(201, c.owner, "POST", c.p+"/services", map[string]any{"name": name})
		c.target(201, c.admin, map[string]any{"env": "main", "service": name, "prefix": strings.ToUpper(name) + "_"})
	}
	c.quiet()
	if _, w := gh.count(); w != 400 {
		t.Fatalf("the first run should send everything once: %d writes", w)
	}
	if gh.most > 1 {
		t.Fatalf("%d requests at once with one token; GitHub wants them one after the other", gh.most)
	}

	gh.reset()
	gh.set(func() { gh.delay = 5 * time.Millisecond })
	c.put(200, c.owner, "main", map[string]string{"SHARED_07": "new"})
	c.quiet()
	if calls, w := gh.count(); w != 20 || calls > 80 {
		t.Fatalf("one changed variable and 20 targets: %d writes, %d requests", w, calls)
	}
	if v, _ := gh.get(gh.repoSecrets, "SVC13_SHARED_07"); v != "new" {
		t.Fatal(v)
	}
	gh.set(func() { gh.delay = 0 })

	// deleting works the same way, and a change that ends where it began sends nothing
	gh.reset()
	c.expect(200, c.owner, "PUT", c.p+"/secrets", map[string]any{"env": "main", "delete": []string{"SHARED_00"}})
	c.quiet()
	if _, w := gh.count(); w != 20 || len(gh.repoSecrets) != 380 {
		t.Fatal(w, len(gh.repoSecrets))
	}
	gh.reset()
	app := appOf(c.tc)
	app.db.Exec(`UPDATE sync_targets SET dirty=1`)
	app.sync.wake()
	c.quiet()
	if calls, _ := gh.count(); calls != 0 {
		t.Fatalf("nothing changed, but GitHub was asked %d times", calls)
	}

	// by hand: everything again, for one target
	var id string
	app.db.QueryRow(`SELECT id FROM sync_targets LIMIT 1`).Scan(&id)
	if r := c.expect(202, c.admin, "POST", c.p+"/github/sync", map[string]any{"target": id}); r["queued"] != 1.0 {
		t.Fatal(r)
	}
	c.quiet()
	if _, w := gh.count(); w != 19 {
		t.Fatal(w)
	}

	// one event per run, none for the values
	log := c.log("action=github.sync")
	if len(log) == 0 || log[0]["actor"] != "envx" || !strings.Contains(log[0]["detail"].(string), "19 sent, 0 removed") {
		t.Fatal(log[0])
	}
	var sent string
	app.db.QueryRow(`SELECT sent FROM sync_targets LIMIT 1`).Scan(&sent)
	if strings.Contains(sent, `"v"`) || strings.Contains(sent, `"new"`) {
		t.Fatal("values are stored in the clear", sent)
	}
	fp := map[string]string{}
	json.Unmarshal([]byte(sent), &fp)
	seen := map[string]bool{}
	for _, f := range fp { // the same value everywhere must not be visible
		if seen[f] {
			t.Fatal("fingerprints aren't bound to the name")
		}
		seen[f] = true
	}
}

func TestSyncSurvivesRestart(t *testing.T) {
	gh := newFakeGitHub(t)
	// The queue counts in whole seconds, so a delay of one second can be over at once. Three leave at least two.
	cfg := Config{DataDir: t.TempDir(), Signup: "invite", GitHubAPI: gh.srv.URL, SyncDelay: 3 * time.Second}
	open := func() (*App, *tc) {
		app, h, err := New(cfg, fstest.MapFS{"index.html": {Data: []byte("ok")}})
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(h)
		t.Cleanup(ts.Close)
		testApps[ts] = app
		return app, &tc{t, ts}
	}
	a, c := open()
	stop := startSync(t, a)
	tok := c.signup("a@x.io", "")
	c.expect(201, tok, "POST", "/api/orgs", map[string]any{"name": "Team"})
	c.expect(201, tok, "POST", "/api/orgs/team/projects", map[string]any{"name": "p"})
	p := "/api/orgs/team/projects/p"
	c.expect(200, tok, "PUT", p+"/github", map[string]any{"repo": "acme/shop", "token": "ghp_test"})
	c.expect(200, tok, "PUT", p+"/secrets", map[string]any{"env": "main", "set": map[string]string{"A": "1", "B": "1"}})
	c.expect(201, tok, "POST", p+"/github/targets", map[string]any{"env": "main"})
	waitFor(t, "first sync", func() bool { return statesOf(c, tok, p) == "ok" })

	// the server goes away between the change and the sync
	c.expect(200, tok, "PUT", p+"/secrets", map[string]any{"env": "main", "set": map[string]string{"A": "2"}, "delete": []string{"B"}})
	if s := statesOf(c, tok, p); s != "queued" {
		t.Fatal(s)
	}
	stop()
	c.ts.Close()
	a.db.Close()
	if v, _ := gh.get(gh.repoSecrets, "A"); v != "1" {
		t.Fatal("sent before the restart, so this proves nothing")
	}
	gh.reset()

	a, c = open()
	stop = startSync(t, a)
	waitFor(t, "the sync after the restart", func() bool {
		v, _ := gh.get(gh.repoSecrets, "A")
		_, b := gh.get(gh.repoSecrets, "B")
		return v == "2" && !b
	})
	waitFor(t, "ok", func() bool { return statesOf(c, tok, p) == "ok" })
	if _, w := gh.count(); w != 2 {
		t.Fatal("the fingerprints didn't survive:", w)
	}

	// and in the middle of one: what was cut off is finished, and nothing envx made is orphaned
	hit := make(chan struct{}, 1)
	gh.set(func() {
		gh.delay = 100 * time.Millisecond
		gh.onWrite = func(string) {
			select {
			case hit <- struct{}{}:
			default:
			}
		}
	})
	c.expect(200, tok, "PUT", p+"/secrets", map[string]any{"env": "main", "set": map[string]string{"C": "1", "D": "1", "E": "1"}})
	<-hit
	stop()
	c.ts.Close()
	a.db.Exec(`UPDATE sync_targets SET dirty=2`) // what a crash leaves behind
	a.db.Close()
	gh.set(func() { gh.delay, gh.onWrite = 0, nil })
	a, c = open()
	startSync(t, a)
	waitFor(t, "the interrupted run", func() bool { return statesOf(c, tok, p) == "ok" })
	if len(gh.repoSecrets) != 4 {
		t.Fatal(gh.repoSecrets)
	}
	if s := list(c.expect(200, tok, "GET", p+"/github", nil), "targets")[0]; len(s["skipped"].([]any)) != 0 {
		t.Fatal("envx no longer knows its own secrets", s)
	}
	c.expect(200, tok, "DELETE", p+"/github?purge=1", nil)
	if len(gh.repoSecrets) != 0 {
		t.Fatal(gh.repoSecrets)
	}
}

func TestChangeWhileSyncRuns(t *testing.T) {
	c, gh := synced(t, nil)
	startSync(t, appOf(c.tc))
	c.put(200, c.owner, "main", map[string]string{"A": "1"})
	var once sync.Once
	gh.set(func() {
		gh.onWrite = func(string) {
			once.Do(func() { c.put(200, c.owner, "main", map[string]string{"A": "2"}) }) // GitHub is still working on 1
		}
	})
	c.target(201, c.admin, map[string]any{"env": "main"})
	waitFor(t, "the newer value", func() bool { v, _ := gh.get(gh.repoSecrets, "A"); return v == "2" })
}

func TestSyncRespectsRateLimits(t *testing.T) {
	c, gh := synced(t, nil)
	app := appOf(c.tc)
	set := map[string]string{}
	for i := range 10 {
		set[fmt.Sprintf("K%d", i)] = "v"
	}
	c.put(200, c.owner, "main", set)
	n, limited := 0, true
	gh.set(func() {
		gh.refuse = func(r *http.Request) (int, map[string]string, string) {
			gh.mu.Lock()
			defer gh.mu.Unlock()
			if r.Method != "PUT" || !limited {
				return 0, nil, ""
			}
			if n++; n > 5 {
				return 403, map[string]string{"Retry-After": "2"}, "You have exceeded a secondary rate limit"
			}
			return 0, nil, ""
		}
	})
	startSync(t, app)
	c.target(201, c.admin, map[string]any{"env": "main"})
	var row map[string]any
	waitFor(t, "the limit", func() bool {
		row = list(c.expect(200, c.admin, "GET", c.p+"/github", nil), "targets")[0]
		return strings.HasPrefix(row["last_status"].(string), "waiting: GitHub asked for a pause")
	})
	if row["state"] != "queued" || row["retry_at"].(float64) < float64(now()) {
		t.Fatal(row)
	}
	// nothing goes out during the pause, not even for a new change or by hand
	before, _ := gh.count()
	gh.set(func() { limited = false })
	c.put(200, c.owner, "main", map[string]string{"NEW": "1"})
	c.expect(202, c.admin, "POST", c.p+"/github/sync", map[string]any{})
	time.Sleep(300 * time.Millisecond)
	if after, _ := gh.count(); after != before {
		t.Fatalf("envx kept asking: %v", gh.calls[before:])
	}
	waitFor(t, "the rest after the pause", func() bool { return statesOf(c.tc, c.admin, c.p) == "ok" })
	if len(gh.repoSecrets) != 11 {
		t.Fatal(len(gh.repoSecrets))
	}
	if l := c.log("action=github.sync.failed"); len(l) != 0 {
		t.Fatal("a pause isn't a failure", l)
	}

	// a limit without any header, twice in a row: a minute, then longer
	s := &app.sync
	if d := s.limited("tok", time.Minute); d != time.Minute {
		t.Fatal(d)
	}
	s.mu.Lock()
	s.gate("tok").until = time.Time{}
	s.mu.Unlock()
	if d := s.limited("tok", time.Minute); d < 2*time.Minute {
		t.Fatal(d)
	}
}

func TestSyncPace(t *testing.T) {
	var s syncState
	s.init()
	s.burst, s.perSecond = 3, 50
	pace, t0 := s.pace("tok"), time.Now()
	for range 8 {
		if err := pace(t.Context(), true); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(t0); d < 90*time.Millisecond || d > 2*time.Second { // 3 at once, 5 more at 50 a second
		t.Fatal(d)
	}
	for i := 1; i < 40; i++ {
		s.backoff = 15 * time.Second
		if d := s.nextTry(i); d <= 0 || d > time.Hour || (i > 12 && d < 40*time.Minute) {
			t.Fatal(i, d)
		}
	}
}

func TestSyncFailureIsToldOnce(t *testing.T) {
	var mu sync.Mutex
	var told []string
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev map[string]any
		json.NewDecoder(r.Body).Decode(&ev)
		mu.Lock()
		defer mu.Unlock()
		if strings.HasPrefix(ev["event"].(string), "github.sync") {
			told = append(told, ev["event"].(string)+" "+ev["text"].(string))
		}
	}))
	defer hook.Close()
	mails := make(chan string, 20)
	c, gh := synced(t, func(cfg *Config) {
		cfg.AllowPrivateWebhooks = true
		cfg.SMTPURL, cfg.SMTPFrom, cfg.PublicURL = fakeMail(t, mails), "envx@x.io", "https://env.x.io"
	})
	app := appOf(c.tc)
	startSync(t, app)
	c.expect(201, c.owner, "POST", c.org+"/hooks", map[string]any{"kind": "alerts", "url": hook.URL})
	c.put(200, c.owner, "main", map[string]string{"A": "1"})
	c.put(200, c.owner, "dev", map[string]string{"A": "1"})
	c.target(201, c.admin, map[string]any{"env": "main"})
	c.target(201, c.admin, map[string]any{"env": "dev", "prefix": "DEV_"})
	c.quiet()

	gh.set(func() {
		gh.refuse = func(*http.Request) (int, map[string]string, string) { return 401, nil, "Bad credentials" }
	})
	c.put(200, c.owner, "main", map[string]string{"A": "2"})
	c.put(200, c.owner, "dev", map[string]string{"A": "2"})
	waitFor(t, "both to fail", func() bool { return statesOf(c.tc, c.admin, c.p) == "error error" })
	fails := func() (n int) {
		app.db.QueryRow(`SELECT MIN(fails) FROM sync_targets`).Scan(&n)
		return
	}
	for range 3 { // retries
		n := fails()
		app.db.Exec(`UPDATE sync_targets SET retry_at=0`)
		app.sync.wake()
		waitFor(t, "a retry", func() bool { return fails() > n })
	}
	if s := list(c.expect(200, c.admin, "GET", c.p+"/github", nil), "targets")[0]; !strings.Contains(s["last_status"].(string), "wrong, has expired or was revoked") || s["retry_at"] == 0.0 {
		t.Fatal(s)
	}
	if l := c.log("action=github.sync.failed"); len(l) != 2 || l[0]["actor"] != "envx" {
		t.Fatal("one event for each target, none for retries", l)
	}

	// a new token: both start again at once
	gh.set(func() { gh.refuse = nil })
	c.expect(200, c.admin, "PUT", c.p+"/github", map[string]any{"repo": "acme/shop", "token": "ghp_test"})
	waitFor(t, "recovery", func() bool { return statesOf(c.tc, c.admin, c.p) == "ok ok" })
	waitFor(t, "the message", func() bool { mu.Lock(); defer mu.Unlock(); return len(told) >= 2 })
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(told) != 2 || !strings.HasPrefix(told[0], "github.sync.failed envx: ") || !strings.HasPrefix(told[1], "github.sync.recovered envx: ") {
		t.Fatalf("one cause is one message, and one when it is over: %q", told)
	}
	for _, want := range []string{"could not be sent to GitHub", "reaches GitHub again"} {
		select {
		case m := <-mails:
			if !strings.Contains(m, "To: <admin@x.io>") || !strings.Contains(strings.ReplaceAll(m, "_", " "), want) {
				t.Fatal(m)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("no mail:", want)
		}
	}
	if len(mails) != 0 {
		t.Fatal("too many mails")
	}
	if len(c.log("action=github.sync.recovered")) != 2 {
		t.Fatal("recovery isn't in the log")
	}
	// somebody who left isn't told about the organization any more
	if ids := app.stillHere(orgID(c), "gone@x.io"); len(ids) != 1 || ids[0] != c.id("owner@x.io") {
		t.Fatal(ids)
	}
}

func orgID(c *team) string {
	var id string
	appOf(c.tc).db.QueryRow(`SELECT id FROM orgs WHERE slug='team'`).Scan(&id)
	return id
}

func TestTrashPausesSync(t *testing.T) {
	c, gh := synced(t, nil)
	app := appOf(c.tc)
	startSync(t, app)
	c.put(200, c.owner, "main", map[string]string{"A": "1"})
	c.expect(200, c.owner, "PUT", c.p+"/secrets", map[string]any{"env": "main", "service": "api", "set": map[string]string{"B": "1"}})
	id := c.target(201, c.admin, map[string]any{"env": "main", "service": "api"})
	c.quiet()
	gh.reset()
	for _, table := range []string{"environments", "services", "projects"} {
		app.db.Exec(`UPDATE ` + table + ` SET deleted_at=1`)
		app.db.Exec(`UPDATE sync_targets SET dirty=3`)
		app.db.Exec(`UPDATE secrets SET key=key||'X'`) // whatever happens to the variables meanwhile
		app.sync.wake()
		time.Sleep(60 * time.Millisecond)
		app.runTarget(t.Context(), id) // a run that had already begun
		if n, _ := gh.count(); n != 0 {
			t.Fatal(table, "GitHub was contacted", gh.calls)
		}
		app.db.Exec(`UPDATE secrets SET key=substr(key,1,1)`)
		app.db.Exec(`UPDATE ` + table + ` SET deleted_at=0`)
		app.sync.wake()
		c.quiet()
		if _, w := gh.count(); w != 2 || len(gh.deleted) != 0 {
			t.Fatal(table, "after the restore", w, gh.deleted)
		}
		gh.reset()
	}
}

func TestWhoMaySendWhere(t *testing.T) {
	c, _ := synced(t, nil)
	c.put(200, c.owner, "main", map[string]string{"A": "1", "B": "2"})
	// somebody else's token is only for the repository it was given for
	e := c.expect(400, c.owner, "PUT", c.p+"/github", map[string]any{"repo": "acme/other"})
	if !strings.Contains(e["error"].(string), "given by admin@x.io for acme/shop") {
		t.Fatal(e)
	}
	c.expect(200, c.owner, "PUT", c.p+"/github", map[string]any{"repo": "https://github.com/Acme/Shop.git"}) // the same one
	g := c.expect(200, c.owner, "GET", c.p+"/github", nil)
	if g["token_by"] != "admin@x.io" || g["token_at"].(float64) == 0 || g["repo"] != "acme/shop" {
		t.Fatal(g)
	}
	c.expect(200, c.owner, "PUT", c.p+"/github", map[string]any{"repo": "acme/shop", "token": "ghp_test"})
	if g := c.expect(200, c.owner, "GET", c.p+"/github", nil); g["token_by"] != "owner@x.io" {
		t.Fatal(g)
	}

	// main is for owners now
	id := c.target(201, c.owner, map[string]any{"env": "main"})
	c.expect(200, c.owner, "PATCH", c.p+"/envs/main", map[string]any{"read_role": "owner", "write_role": "owner"})
	c.target(403, c.admin, map[string]any{"env": "main", "prefix": "X_"})
	c.expect(403, c.admin, "PUT", c.p+"/github", map[string]any{"repo": "acme/other", "token": "ghp_test"}) // a repository of their own would do too
	c.expect(403, c.admin, "POST", c.p+"/github/sync", map[string]any{})
	c.expect(403, c.admin, "PATCH", c.p+"/github/targets/"+id, map[string]any{"auto": true})
	c.expect(403, c.admin, "DELETE", c.p+"/github/targets/"+id+"?purge=1", nil)
	c.expect(200, c.admin, "PATCH", c.p+"/github/targets/"+id, map[string]any{"auto": false}) // stopping it is always fine
	c.expect(200, c.owner, "PATCH", c.p+"/github/targets/"+id, map[string]any{"auto": true})
	// temporary access isn't enough for a copy that stays
	appOf(c.tc).db.Exec(`INSERT INTO grants(id,org_id,project_id,env_id,user_id,level,hours,status,created_at,expires_at) SELECT 'g',p.org_id,p.id,e.id,?,'read',1,'active',0,? FROM projects p JOIN environments e ON e.project_id=p.id AND e.slug='main'`, c.id("admin@x.io"), now()+3600)
	c.export(200, c.admin, "main")
	if e := c.expect(403, c.admin, "POST", c.p+"/github/targets", map[string]any{"env": "main", "prefix": "X_"}); !strings.Contains(e["error"].(string), "temporary") {
		t.Fatal(e)
	}
	for _, x := range [][2]string{{"GET", "/github"}, {"PUT", "/github"}, {"DELETE", "/github"}, {"POST", "/github/targets"}, {"PATCH", "/github/targets/" + id}, {"DELETE", "/github/targets/" + id}, {"POST", "/github/sync"}} {
		c.expect(403, c.member, x[0], c.p+x[1], map[string]any{"repo": "acme/shop", "token": "ghp_test", "env": "dev"})
	}
	c.expect(404, c.owner, "DELETE", c.p+"/github/targets/nope", nil)

	// moving to another repository: what was sent stays where it is, and that is said
	appOf(c.tc).db.Exec(`UPDATE sync_targets SET synced_keys='["A","B"]'`)
	r := c.expect(200, c.owner, "PUT", c.p+"/github", map[string]any{"repo": "acme/other", "token": "ghp_test"})
	if r["left_behind"] != 2.0 {
		t.Fatal(r)
	}
	if d := c.log("action=github.connect")[0]["detail"].(string); !strings.Contains(d, "2 secrets stay there") {
		t.Fatal(d)
	}
}

func TestTargetsThatCollide(t *testing.T) {
	c, gh := synced(t, nil)
	app := appOf(c.tc)
	c.expect(201, c.owner, "POST", c.p+"/services", map[string]any{"name": "web"})
	svc := func(name, env string, set map[string]string) {
		c.expect(200, c.owner, "PUT", c.p+"/secrets", map[string]any{"env": env, "service": name, "set": set})
	}
	svc("api", "main", map[string]string{"API_KEY": "1", "db": "lower", "DB": "upper", "GITHUB_X": "1"})
	svc("web", "main", map[string]string{"KEY": "1"})
	c.target(201, c.admin, map[string]any{"env": "main", "service": "api"})
	c.target(409, c.admin, map[string]any{"env": "main", "service": "api"})
	c.target(409, c.admin, map[string]any{"env": "dev", "service": "api"})
	c.target(409, c.admin, map[string]any{"env": "main"}) // whatever gets shared later is in api too
	e := c.expect(409, c.admin, "POST", c.p+"/github/targets", map[string]any{"env": "main", "service": "web", "prefix": "api_"})
	if !strings.Contains(e["error"].(string), "main/api already sends API_KEY to the repository secrets of acme/shop") || !strings.Contains(e["error"].(string), "WEB_") {
		t.Fatal(e)
	}
	web := c.target(201, c.admin, map[string]any{"env": "main", "service": "web"}) // different names, so this is fine
	c.target(201, c.admin, map[string]any{"env": "main", "service": "api", "github_environment": "prod/eu west"})
	c.target(400, c.admin, map[string]any{"env": "main", "github_environment": `x"y`})
	// a second project on the same repository
	c.expect(201, c.owner, "POST", c.org+"/projects", map[string]any{"name": "q"})
	c.expect(200, c.owner, "PUT", c.org+"/projects/q/github", map[string]any{"repo": "acme/shop", "token": "ghp_test"})
	c.expect(200, c.owner, "PUT", c.org+"/projects/q/secrets", map[string]any{"env": "main", "set": map[string]string{"DB": "q"}})
	if e := c.expect(409, c.owner, "POST", c.org+"/projects/q/github/targets", map[string]any{"env": "main"}); !strings.Contains(e["error"].(string), "the project p already sends DB") {
		t.Fatal(e)
	}

	startSync(t, app)
	c.quiet()
	if v, _ := gh.get(gh.repoSecrets, "DB"); v != "upper" {
		t.Fatal(v)
	}
	if v, _ := gh.get(gh.envSecrets, "API_KEY"); v != "1" || !slices.Contains(gh.envCreated, "prod/eu west") {
		t.Fatal(v, gh.envCreated)
	}
	why := map[string]string{}
	for _, s := range list(list(c.expect(200, c.admin, "GET", c.p+"/github", nil), "targets")[0], "skipped") {
		why[s["key"].(string)] = s["why"].(string)
	}
	if fmt.Sprint(why) != "map[GITHUB_X:name db:case]" {
		t.Fatal(why)
	}

	// a collision that only comes up later: first come, first served, and no fighting
	svc("web", "main", map[string]string{"DB": "web"})
	c.quiet()
	if v, _ := gh.get(gh.repoSecrets, "DB"); v != "upper" {
		t.Fatal("two targets overwrite each other", v)
	}
	webRow := func() map[string]any {
		for _, r := range list(c.expect(200, c.admin, "GET", c.p+"/github", nil), "targets") {
			if r["id"] == web {
				return r
			}
		}
		return nil
	}
	if s := list(webRow(), "skipped"); len(s) != 1 || s[0]["why"] != "target" || !strings.HasPrefix(s[0]["text"].(string), "main/api already sends") {
		t.Fatal(s)
	}
	// when the first one goes, the other takes over
	var api string
	app.db.QueryRow(`SELECT id FROM sync_targets WHERE gh_environment='' ORDER BY created_at,rowid`).Scan(&api)
	c.expect(200, c.admin, "DELETE", c.p+"/github/targets/"+api+"?purge=1", nil)
	waitFor(t, "web to take over", func() bool { v, _ := gh.get(gh.repoSecrets, "DB"); return v == "web" })
}

func TestSecretsMadeByHandAreLeftAlone(t *testing.T) {
	c, gh := synced(t, nil)
	for i := range 150 { // more than one page
		gh.repoSecrets[fmt.Sprintf("HAND_%03d", i)] = "by hand"
	}
	startSync(t, appOf(c.tc))
	c.put(200, c.owner, "main", map[string]string{"NEW": "envx", "HAND_140": "envx"})
	id := c.target(201, c.admin, map[string]any{"env": "main"})
	c.quiet()
	row := list(c.expect(200, c.admin, "GET", c.p+"/github", nil), "targets")[0]
	if s := list(row, "skipped"); len(s) != 1 || s[0]["key"] != "HAND_140" || s[0]["why"] != "exists" || row["synced"] != 1.0 {
		t.Fatal(row)
	}
	c.expect(200, c.owner, "PUT", c.p+"/secrets", map[string]any{"env": "main", "delete": []string{"HAND_140"}})
	c.put(200, c.owner, "main", map[string]string{"HAND_140": "envx"})
	c.quiet()
	if v, _ := gh.get(gh.repoSecrets, "HAND_140"); v != "by hand" {
		t.Fatalf("%q", v)
	}
	// unless somebody says so
	c.expect(200, c.admin, "PATCH", c.p+"/github/targets/"+id, map[string]any{"replace": true})
	waitFor(t, "the takeover", func() bool { v, _ := gh.get(gh.repoSecrets, "HAND_140"); return v == "envx" })
	c.quiet()
	c.expect(200, c.admin, "DELETE", c.p+"/github/targets/"+id+"?purge=1", nil)
	if len(gh.repoSecrets) != 149 {
		t.Fatal(len(gh.repoSecrets))
	}
}

func TestCleanupInGitHub(t *testing.T) {
	c, gh := synced(t, nil)
	app := appOf(c.tc)
	startSync(t, app)
	fill := func(n int) string {
		set := map[string]string{}
		for i := range n {
			set[fmt.Sprintf("K%02d", i)] = "v"
		}
		c.expect(200, c.owner, "PUT", c.p+"/secrets", map[string]any{"env": "main", "set": set, "replace": true})
		id := c.target(201, c.admin, map[string]any{"env": "main"})
		c.quiet()
		if len(gh.repoSecrets) != n {
			t.Fatal(len(gh.repoSecrets))
		}
		return id
	}
	// many: in the background
	id := fill(40)
	if r := c.expect(202, c.admin, "DELETE", c.p+"/github/targets/"+id+"?purge=1", nil); r["left"] != 40.0 || r["removing"] != true {
		t.Fatal(r)
	}
	c.quiet()
	if len(gh.repoSecrets) != 0 || statesOf(c.tc, c.admin, c.p) != "" {
		t.Fatal(gh.repoSecrets)
	}
	// without purge: they stay, and the answer says so
	id = fill(3)
	if r := c.expect(200, c.admin, "DELETE", c.p+"/github/targets/"+id, nil); r["left"] != 3.0 || len(gh.repoSecrets) != 3 {
		t.Fatal(r)
	}
	gh.set(func() { clear(gh.repoSecrets) })

	// GitHub fails half way: the answer is honest, the rest is tried again
	id = fill(6)
	n, broken := 0, true
	gh.set(func() {
		gh.refuse = func(r *http.Request) (int, map[string]string, string) {
			gh.mu.Lock()
			defer gh.mu.Unlock()
			if n++; broken && r.Method == "DELETE" && n > 3 {
				return 403, nil, "Resource not accessible by personal access token"
			}
			return 0, nil, ""
		}
	})
	r := c.expect(202, c.admin, "DELETE", c.p+"/github?purge=1", nil)
	if r["purged"].(float64) == 0 || r["purged"].(float64)+r["left"].(float64) != 6 || !strings.Contains(r["error"].(string), `"Secrets: Read and write" for acme/shop`) {
		t.Fatal(r)
	}
	g := c.expect(200, c.admin, "GET", c.p+"/github", nil)
	if g["connected"] != false || g["cleanup"].(map[string]any)["left"] != r["left"] || g["cleanup"].(map[string]any)["error"] == "" {
		t.Fatal(g)
	}
	c.expect(409, c.admin, "PUT", c.p+"/github", map[string]any{"repo": "acme/shop", "token": "ghp_test"})
	c.target(400, c.admin, map[string]any{"env": "main"})
	gh.set(func() { broken = false })
	app.db.Exec(`UPDATE sync_targets SET retry_at=0`)
	app.sync.wake()
	waitFor(t, "the cleanup", func() bool {
		return c.expect(200, c.admin, "GET", c.p+"/github", nil)["cleanup"] == nil
	})
	if len(gh.repoSecrets) != 0 {
		t.Fatal(gh.repoSecrets)
	}
	var left int
	app.db.QueryRow(`SELECT (SELECT COUNT(*) FROM integrations)+(SELECT COUNT(*) FROM sync_targets)`).Scan(&left)
	if left != 0 {
		t.Fatal("the token is still stored")
	}

	// a cleanup that can't work can be given up
	c.expect(200, c.admin, "PUT", c.p+"/github", map[string]any{"repo": "acme/shop", "token": "ghp_test"})
	fill(2)
	gh.set(func() {
		gh.refuse = func(*http.Request) (int, map[string]string, string) { return 401, nil, "Bad credentials" }
	})
	c.expect(202, c.admin, "DELETE", c.p+"/github?purge=1", nil)
	if r := c.expect(200, c.admin, "DELETE", c.p+"/github", nil); r["left"] != 2.0 {
		t.Fatal(r)
	}
	c.expect(404, c.admin, "DELETE", c.p+"/github", nil)
}

func TestRepositoryRenamedOrReplaced(t *testing.T) {
	c, gh := synced(t, nil)
	app := appOf(c.tc)
	startSync(t, app)
	c.put(200, c.owner, "main", map[string]string{"A": "1"})
	c.target(201, c.admin, map[string]any{"env": "main"})
	c.quiet()

	gh.set(func() { gh.repoName = "acme/store" })
	c.put(200, c.owner, "main", map[string]string{"A": "2"})
	c.quiet()
	if v, _ := gh.get(gh.repoSecrets, "A"); v != "2" {
		t.Fatal(v)
	}
	if g := c.expect(200, c.admin, "GET", c.p+"/github", nil); g["repo"] != "acme/store" || len(c.log("action=github.renamed")) != 1 {
		t.Fatal(g)
	}

	stuck := func(why, text string) {
		t.Helper()
		gh.reset()
		c.put(200, c.owner, "main", map[string]string{"A": why})
		// the state alone may still be the error of the step before, so wait for the message
		waitFor(t, why, func() bool {
			s := list(c.expect(200, c.admin, "GET", c.p+"/github", nil), "targets")[0]["last_status"].(string)
			return strings.Contains(s, text)
		})
		if _, w := gh.count(); w != 0 {
			t.Fatal(why, w)
		}
	}
	gh.set(func() { gh.repoName = "stranger/store" })
	stuck("given away", "now belongs to somebody else")
	gh.set(func() { gh.repoName, gh.repoID = "", 43 }) // deleted, and somebody took the name
	app.db.Exec(`UPDATE integrations SET repo='acme/shop'`)
	stuck("replaced", "no longer the repository that was connected")
}

func TestIntegrationsOverview(t *testing.T) {
	c, _ := synced(t, nil)
	app := appOf(c.tc)
	c.target(201, c.admin, map[string]any{"env": "main"})
	c.target(201, c.admin, map[string]any{"env": "dev", "prefix": "DEV_"})
	c.expect(201, c.admin, "POST", c.p+"/webhooks", map[string]any{"url": "https://hooks.slack.com/services/SECRETPATH", "name": "Deploys"})
	app.db.Exec(`UPDATE sync_targets SET fails=2,last_status='error: no',last_sync_at=5 WHERE prefix='DEV_'`)
	r := c.expect(200, c.owner, "GET", c.org+"/integrations", nil)
	g, h := list(r, "github"), list(r, "webhooks")
	if len(g) != 1 || g[0]["project"] != "p" || g[0]["repo"] != "acme/shop" || g[0]["token_by"] != "admin@x.io" || g[0]["targets"] != 2.0 || g[0]["failing"] != 1.0 || g[0]["last_sync_at"] != 5.0 || g[0]["last_error"] != "no" || g[0]["token_by_left"] != false {
		t.Fatal(g)
	}
	if len(h) != 1 || h[0]["host"] != "hooks.slack.com" || h[0]["name"] != "Deploys" || h[0]["project"] != "p" || h[0]["created_by"] != "admin@x.io" {
		t.Fatal(h)
	}
	if b, _ := json.Marshal(r); strings.Contains(string(b), "SECRETPATH") || strings.Contains(string(b), "ghp_") {
		t.Fatal("leak", string(b))
	}
	c.expect(200, c.owner, "DELETE", c.org+"/members/"+c.id("admin@x.io")+"?tokens=keep", nil)
	if g := list(c.expect(200, c.owner, "GET", c.org+"/integrations", nil), "github"); g[0]["token_by_left"] != true {
		t.Fatal(g)
	}
	for _, tok := range []string{c.member, c.viewer, c.guest} {
		c.expect(403, tok, "GET", c.org+"/integrations", nil)
	}
	app.db.Exec(`UPDATE projects SET deleted_at=1`)
	r = c.expect(200, c.owner, "GET", c.org+"/integrations", nil)
	if len(list(r, "github"))+len(list(r, "webhooks")) != 0 {
		t.Fatal("the trash isn't an integration", r)
	}
}

// A secret that GitHub refused was never envx's own. One that got too long keeps what is there.
func TestRefusedSecretStaysFree(t *testing.T) {
	c, gh := synced(t, nil)
	startSync(t, appOf(c.tc))
	gh.set(func() {
		gh.refuse = func(r *http.Request) (int, map[string]string, string) {
			if r.Method == "PUT" && strings.HasSuffix(r.URL.Path, "/ODD") {
				return 422, nil, "no"
			}
			return 0, nil, ""
		}
	})
	c.put(200, c.owner, "main", map[string]string{"ODD": "envx", "BIG": "small"})
	c.target(201, c.admin, map[string]any{"env": "main"})
	waitFor(t, "the other one", func() bool { v, _ := gh.get(gh.repoSecrets, "BIG"); return v == "small" })
	waitFor(t, "the refusal", func() bool {
		return strings.HasPrefix(list(c.expect(200, c.admin, "GET", c.p+"/github", nil), "targets")[0]["last_status"].(string), "error")
	})
	gh.set(func() { gh.refuse = nil; gh.repoSecrets["ODD"] = "by hand" })
	c.put(200, c.owner, "main", map[string]string{"BIG": strings.Repeat("x", 49<<10)})
	c.expect(202, c.admin, "POST", c.p+"/github/sync", nil)
	c.quiet()
	odd, _ := gh.get(gh.repoSecrets, "ODD")
	if big, _ := gh.get(gh.repoSecrets, "BIG"); odd != "by hand" || big != "small" {
		t.Fatalf("%q %q", odd, big)
	}
}
