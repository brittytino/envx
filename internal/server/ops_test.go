package server

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/brittytino/envx/internal/vault"
)

// everything encrypted that can exist, so that a rotation has to deal with all of it
func (c *team) fillSealed() {
	c.t.Helper()
	for _, v := range []string{"one", "two"} {
		c.put(200, c.owner, "dev", map[string]string{"A": v})
		c.expect(200, c.owner, "PUT", c.p+"/secrets", map[string]any{"env": "main", "service": "api", "set": map[string]string{"DB": "db-" + v}})
	}
	c.own(200, c.member, "dev", "", map[string]string{"A": "mine"})
	c.expect(200, c.owner, "PATCH", c.p+"/envs/main", map[string]any{"approval": true})
	c.put(202, c.admin, "main", map[string]string{"ASKED": "later"})
	c.expect(201, c.owner, "POST", c.p+"/webhooks", map[string]any{"url": "https://hooks.example.com/x"})
	c.expect(201, c.owner, "POST", c.org+"/hooks", map[string]any{"kind": "alerts", "url": "https://hooks.example.com/y"})
	a := appOf(c.tc)
	var pr Project
	if err := a.db.QueryRow(`SELECT id,wrapped_dek FROM projects WHERE slug='p'`).Scan(&pr.ID, &pr.Wrapped); err != nil {
		c.t.Fatal(err)
	}
	dek, _ := a.dek(&pr)
	enc, _ := vault.Seal(dek, []byte("ghp_test"), tokenAAD(pr.ID))
	c.sql(`INSERT INTO integrations(id,project_id,repo,token_enc,created_by,created_at) VALUES('i',?,'acme/shop',?,'owner@x.io',1)`, pr.ID, enc)
	htok, _ := vault.Seal(dek, []byte("tok"), hostingAAD("h"))
	hook, _ := vault.Seal(dek, []byte("https://hooks.example.com/z"), hostingHookAAD("ht"))
	c.sql(`INSERT INTO hosting(id,project_id,provider,label,config,token_enc,created_by,created_at,token_at) VALUES('h',?,'vercel','web','{}',?,'owner@x.io',1,1)`, pr.ID, htok)
	c.sql(`INSERT INTO hosting_targets(id,hosting_id,project_id,env_id,service_id,place,prefix,auto,deploy,hook_enc,hook_host,dirty,created_by,created_at) SELECT 'ht','h',?,id,'','{}','',1,1,?,'hooks.example.com',0,'owner@x.io',1 FROM environments WHERE project_id=? AND slug='dev'`, pr.ID, hook, pr.ID)
	totp, _ := a.v.SealMaster([]byte("JBSWY3DP"), "totp|"+c.id("viewer@x.io"))
	c.sql(`UPDATE users SET totp_secret=? WHERE email='viewer@x.io'`, totp)
	if err := a.setSetting("probe", []byte("kept")); err != nil {
		c.t.Fatal(err)
	}
}

// checkSealed reads all of it back through a.
func checkSealed(t *testing.T, a *App) {
	t.Helper()
	var pr Project
	if err := a.db.QueryRow(`SELECT id,wrapped_dek FROM projects WHERE slug='p'`).Scan(&pr.ID, &pr.Wrapped); err != nil {
		t.Fatal(err)
	}
	dek, err := a.v.UnwrapDEK(pr.Wrapped)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := a.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	stop := errors.New("only looking")
	see := func(s sealed, open func(k []string, enc []byte) error) {
		n := 0
		where := `1`
		if s.table == "settings" {
			where = `key<>'` + keyCheckRow + `'`
		}
		_, err := recrypt(tx, s, where, nil, func(k []string, enc []byte) ([]byte, error) {
			n++
			if err := open(k, enc); err != nil {
				t.Errorf("%s %v: %v", s.table, k, err)
			}
			return enc, nil
		})
		if err != nil && err != stop || n == 0 {
			t.Errorf("%s.%s: %d rows, %v", s.table, s.col, n, err)
		}
	}
	for _, s := range projectSealed {
		see(s, func(k []string, enc []byte) error {
			_, err := vault.Open(dek, enc, []byte(s.bind(pr.ID, k)))
			return err
		})
	}
	for _, s := range masterSealed {
		see(s, func(k []string, enc []byte) error {
			if s.bind == nil {
				_, err := a.v.UnwrapDEK(enc)
				return err
			}
			_, err := a.v.OpenMaster(enc, s.bind("", k))
			return err
		})
	}
}

// A new encrypted column has to be added to the lists in rotate.go, or a rotation would destroy it.
func TestEverySealedColumnIsKnown(t *testing.T) {
	c := newTest(t)
	known := map[string]bool{}
	for _, s := range append(append([]sealed{}, projectSealed...), masterSealed...) {
		known[s.table+"."+s.col] = true
	}
	rows, err := appOf(c).db.Query(`SELECT m.name,i.name FROM sqlite_master m JOIN pragma_table_info(m.name) i WHERE m.type='table' AND upper(i.type)='BLOB'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var tab, col string
		rows.Scan(&tab, &col)
		if n++; !known[tab+"."+col] {
			t.Errorf("%s.%s is encrypted but missing in rotate.go", tab, col)
		}
	}
	if n < len(known) {
		t.Fatal("only", n, "columns found")
	}
}

func TestProjectKeyRotation(t *testing.T) {
	c := newTeam(t)
	c.fillSealed()
	a := appOf(c.tc)
	var before, after []byte
	a.db.QueryRow(`SELECT wrapped_dek FROM projects WHERE slug='p'`).Scan(&before)
	c.expect(403, c.member, "POST", c.p+"/rotate-key", nil)
	if n := c.expect(200, c.owner, "POST", c.p+"/rotate-key", nil)["values"].(float64); n < 8 {
		t.Fatal("too few values", n)
	}
	a.db.QueryRow(`SELECT wrapped_dek FROM projects WHERE slug='p'`).Scan(&after)
	if bytes.Equal(before, after) {
		t.Fatal("the key is still the same")
	}
	checkSealed(t, a)
	if m := c.export(200, c.member, "dev"); m["A"] != "mine" {
		t.Fatal(m)
	}
	id := list(c.expect(200, c.owner, "GET", c.p+"/changes", nil), "changes")[0]["id"].(string)
	c.expect(200, c.owner, "POST", c.p+"/changes/"+id+"/approve", nil)
	if m := c.export(200, c.owner, "main"); m["ASKED"] != "later" {
		t.Fatal(m)
	}
	c.expect(200, c.owner, "POST", c.p+"/secrets/rollback", map[string]any{"env": "dev", "service": "", "key": "A", "version": 1})
	if m := c.export(200, c.owner, "dev"); m["A"] != "one" {
		t.Fatal(m)
	}
}

// Values saved while the key is replaced must stay readable, whichever key they were encrypted with.
func TestSavingDuringARotation(t *testing.T) {
	c := newTeam(t)
	c.put(200, c.owner, "dev", map[string]string{"A": "0"})
	var wg sync.WaitGroup
	for w := range 4 {
		wg.Go(func() {
			for i := range 15 {
				if code, m := c.do(c.owner, "PUT", c.p+"/secrets", map[string]any{"env": "dev", "service": "", "set": map[string]string{fmt.Sprintf("K%d", w): fmt.Sprint(i)}}); code != 200 {
					t.Errorf("save: %d %v", code, m)
				}
			}
		})
	}
	wg.Go(func() {
		for range 6 {
			if code, m := c.do(c.owner, "POST", c.p+"/rotate-key", nil); code != 200 {
				t.Errorf("rotate: %d %v", code, m)
			}
		}
	})
	wg.Wait()
	m := c.export(200, c.owner, "dev")
	for w := range 4 {
		if k := fmt.Sprintf("K%d", w); m[k] != "14" {
			t.Fatal(k, m)
		}
	}
}

func (c *team) operator() (*operator, *bytes.Buffer) {
	b := &bytes.Buffer{}
	return &operator{cfg: appOf(c.tc).cfg, out: b, err: b}, b
}

func (c *team) halt() { // the server is stopped, as far as the data folder is concerned
	c.ts.Close()
	a := appOf(c.tc)
	a.stop()
	a.db.Close()
}

func reopen(t *testing.T, cfg Config) *App {
	t.Helper()
	a, _, err := New(cfg, fstest.MapFS{"index.html": {}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.stop(); a.db.Close() })
	return a
}

func TestMasterKeyRotationAndRestore(t *testing.T) {
	c := newTeam(t)
	c.fillSealed()
	cfg := appOf(c.tc).cfg
	o, out := c.operator()
	if _, err := appOf(c.tc).db.Exec(`INSERT INTO app_grants(id,user_id,client_id,name,host,scopes,refresh_exp,created_at) SELECT 'g1',id,'c','Claude','claude.ai','read',9999999999,1 FROM users LIMIT 1;
	  INSERT INTO app_tokens(refresh_hash,access_hash,grant_id,access_exp,refresh_exp) VALUES('r','a','g1',9999999999,9999999999)`); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "b.db")
	if err := o.run([]string{"backup", file}); err != nil { // while the server runs
		t.Fatal(err)
	}
	if st, err := os.Stat(file); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatal(st, err)
	}
	if err := o.run([]string{"backup", file}); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Fatal("a backup was overwritten", err)
	}
	c.put(200, c.owner, "dev", map[string]string{"LATER": "x"})
	c.halt()

	lock, err := lockData(cfg.DataDir, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"rotate-key"}, {"restore", file}} {
		if err := o.run(args); err == nil || !strings.Contains(err.Error(), "server is running") {
			t.Fatal(args, err)
		}
	}
	lock.Close()

	old, _ := os.ReadFile(vault.File(cfg.DataDir))
	if err := o.run([]string{"rotate-key"}); err != nil {
		t.Fatal(err)
	}
	if k, _ := os.ReadFile(vault.File(cfg.DataDir)); bytes.Equal(k, old) {
		t.Fatal("same key")
	}
	a := reopen(t, cfg)
	checkSealed(t, a)
	if r, err := a.verifyAudit(orgID(c)); err != nil || r["ok"] != true {
		t.Fatal("the audit seal broke", r, err)
	}
	a.stop()
	a.db.Close()

	// a backup from before the change opens with the kept key and ends up on the new one
	out.Reset()
	if err := o.run([]string{"verify", file}); err != nil || !strings.Contains(out.String(), "older key") {
		t.Fatal(err, out)
	}
	if err := o.run([]string{"restore", file}); err != nil {
		t.Fatal(err)
	}
	kept, _ := filepath.Glob(filepath.Join(cfg.DataDir, "envx-replaced-*.db"))
	if len(kept) != 1 {
		t.Fatal("the database from before is gone", kept)
	}
	for _, f := range kept {
		if err := o.run([]string{"verify", f}); err != nil {
			t.Fatal(err)
		}
	}
	a = reopen(t, cfg)
	checkSealed(t, a)
	var n int
	a.db.QueryRow(`SELECT COUNT(*) FROM secrets WHERE key='LATER'`).Scan(&n)
	if n != 0 {
		t.Fatal("not the state of the backup")
	}
	a.db.QueryRow(`SELECT COUNT(*) FROM tokens WHERE kind<>'service'`).Scan(&n)
	if n != 0 {
		t.Fatal("old sessions came back")
	}
	a.db.QueryRow(`SELECT (SELECT COUNT(*) FROM app_grants)+(SELECT COUNT(*) FROM app_tokens)`).Scan(&n)
	if n != 0 {
		t.Fatal("connected apps came back")
	}
}

func TestInterruptedKeyRotation(t *testing.T) {
	c := newTeam(t)
	c.fillSealed()
	cfg := appOf(c.tc).cfg
	o, _ := c.operator()
	c.halt()
	afterCommit = func() error { return errors.New("power cut") }
	err := o.run([]string{"rotate-key"})
	afterCommit = func() error { return nil }
	if err == nil {
		t.Fatal("no interruption")
	}
	a := reopen(t, cfg) // starting the server finishes it
	checkSealed(t, a)
	if _, err := os.Stat(vault.File(cfg.DataDir) + ".new"); err == nil {
		t.Fatal("the new key isn't in its place")
	}
}

func TestWrongOrMissingKeyChangesNothing(t *testing.T) {
	c := newTeam(t)
	c.fillSealed()
	cfg := appOf(c.tc).cfg
	c.halt()
	file := vault.File(cfg.DataDir)
	key, _ := os.ReadFile(file)
	start := func() error {
		a, _, err := New(cfg, fstest.MapFS{"index.html": {}})
		if err == nil {
			a.stop()
			a.db.Close()
		}
		return err
	}
	os.Remove(file)
	if err := start(); err == nil || !strings.Contains(err.Error(), "master key is missing") {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); err == nil {
		t.Fatal("a new key was made for a database with data")
	}
	os.WriteFile(file, []byte(vault.GenerateKey()), 0o600)
	if err := start(); err == nil || !strings.Contains(err.Error(), "does not fit") {
		t.Fatal(err)
	}
	os.WriteFile(file, key[:20], 0o600)
	if err := start(); err == nil || !strings.Contains(err.Error(), "complete master key") {
		t.Fatal(err)
	}
	os.WriteFile(file, key, 0o600)
	if err := start(); err != nil {
		t.Fatal(err)
	}
	// moving the same key into the environment is fine
	t.Setenv(vault.EnvKey, strings.TrimSpace(string(key)))
	os.Remove(file)
	if err := start(); err != nil {
		t.Fatal(err)
	}
	t.Setenv(vault.EnvKey, base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err := start(); err == nil {
		t.Fatal("started with another key")
	}
}

func TestDamagedBackupIsRefused(t *testing.T) {
	c := newTeam(t)
	c.fillSealed()
	o, _ := c.operator()
	file := filepath.Join(t.TempDir(), "b.db")
	if err := o.run([]string{"backup", file}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(file)
	c.halt()
	live, _ := os.ReadFile(filepath.Join(appOf(c.tc).cfg.DataDir, "envx.db"))
	for name, x := range map[string][]byte{"cut": b[:len(b)/2], "empty": {}, "text": []byte("hello"), "scrambled": append(append(append([]byte{}, b[:8192]...), bytes.Repeat([]byte{0xA5}, 8192)...), b[16384:]...)} {
		bad := filepath.Join(t.TempDir(), "x.db")
		os.WriteFile(bad, x, 0o600)
		if err := o.run([]string{"restore", bad}); err == nil || !strings.Contains(err.Error(), "Nothing was changed") {
			t.Error(name, err)
		}
	}
	if now, _ := os.ReadFile(filepath.Join(appOf(c.tc).cfg.DataDir, "envx.db")); !bytes.Equal(now, live) {
		t.Fatal("the database was touched")
	}
}

func TestScheduledBackups(t *testing.T) {
	dir := t.TempDir()
	c := newTeamWith(t, func(cfg *Config) { cfg.BackupDir, cfg.BackupHours, cfg.BackupKeep = dir, 24, 2 })
	a := appOf(c.tc)
	c.expect(403, c.owner, "GET", "/api/admin/status", nil) // a terminal's token isn't enough
	asBrowser(c.tc, c.owner)
	asBrowser(c.tc, c.admin)
	os.WriteFile(filepath.Join(dir, "envx-other1-20200101-000000.db"), []byte("somebody else's"), 0o600)
	tag, _, _ := a.ownBackup()
	for _, d := range []string{"20200101", "20200102", "20200103"} {
		os.WriteFile(filepath.Join(dir, "envx-"+tag+"-"+d+"-000000.db"), []byte("old"), 0o600)
	}
	if !a.backupDue(now()) {
		t.Fatal("the first one isn't due")
	}
	c.expect(403, c.admin, "POST", "/api/admin/backup", nil)
	r := c.expect(200, c.owner, "POST", "/api/admin/backup", nil)
	if r["ok"] != true || a.backupDue(now()) || !a.backupDue(now()+25*3600) {
		t.Fatal(r)
	}
	r = c.expect(200, c.owner, "POST", "/api/admin/backup", nil) // in the same second
	if own, _ := a.ownBackups(); len(own) != 2 || own[1] != r["file"] {
		t.Fatal(own)
	}
	if _, err := os.Stat(filepath.Join(dir, "envx-other1-20200101-000000.db")); err != nil {
		t.Fatal("another server's backup was deleted")
	}
	o, _ := c.operator()
	if err := o.run([]string{"verify", filepath.Join(dir, r["file"].(string))}); err != nil {
		t.Fatal(err)
	}
	st := c.expect(200, c.owner, "GET", "/api/admin/status", nil)["backup"].(map[string]any)
	if st["last_ok"] != true || st["files"] != 2.0 {
		t.Fatal(st)
	}
}

func TestServerAccounts(t *testing.T) {
	c := newTeam(t)
	id := func(e string) string { return "/api/admin/users/" + c.id(e+"@x.io") }
	for _, who := range []string{c.admin, c.member, ""} { // an organization's admin doesn't run the server
		for _, p := range []string{"status", "users", "orgs", "audit"} {
			if code, _ := c.do(who, "GET", "/api/admin/"+p, nil); code != 403 && code != 401 {
				t.Fatal(p, code)
			}
		}
	}
	admin, member, viewer, owner := id("admin"), id("member"), id("viewer"), id("owner")
	tok := c.token(map[string]any{"env": "dev"})
	asBrowser(c.tc, c.owner)
	asBrowser(c.tc, c.admin)

	c.expect(400, c.owner, "PATCH", owner, map[string]any{"disabled": true})
	c.expect(400, c.owner, "PATCH", owner, map[string]any{"server_admin": false}) // the last one
	c.expect(200, c.owner, "PATCH", member, map[string]any{"disabled": true})
	c.expect(401, c.member, "GET", "/api/me", nil)
	c.expect(403, "", "POST", "/api/auth/login", map[string]any{"email": "member@x.io", "password": "correct-horse-battery"})
	c.expect(200, c.owner, "PATCH", member, map[string]any{"disabled": false})
	c.expect(401, c.member, "GET", "/api/me", nil) // the old session doesn't come back
	c.signin("member@x.io")
	c.export(200, tok, "dev")

	r := c.expect(200, c.owner, "POST", viewer+"/reset-password", nil)
	link := r["link"].(string)
	c.expect(401, c.viewer, "GET", "/api/me", nil)
	c.expect(200, "", "POST", "/api/auth/reset", map[string]any{"token": link[strings.LastIndex(link, "/")+1:], "password": "another-long-one"})
	if n := c.count(`SELECT email_verified FROM users WHERE email='viewer@x.io'`); n != 0 {
		t.Fatal("a link that the administrator saw proves nothing about the mailbox")
	}
	if ev := c.log("action=user.password.link"); len(ev) != 1 {
		t.Fatal("the organization doesn't learn about it", ev)
	}

	c.expect(200, c.owner, "PATCH", admin, map[string]any{"server_admin": true})
	c.expect(200, c.admin, "GET", "/api/admin/status", nil)
	if e := c.expect(409, c.admin, "DELETE", owner, nil); e["why"] != "only_owner" {
		t.Fatal(e)
	}
	c.expect(201, c.viewer2(), "POST", "/api/orgs/"+firstOrg(t, c.tc, c.signin2("viewer@x.io", "another-long-one"))+"/projects", map[string]any{"name": "own"})
	if e := c.expect(409, c.owner, "DELETE", viewer, nil); e["why"] != "projects" {
		t.Fatal(e)
	}
	c.expect(200, c.owner, "DELETE", viewer+"?force=1", nil)
	if n := c.count(`SELECT (SELECT COUNT(*) FROM users WHERE email='viewer@x.io')+(SELECT COUNT(*) FROM projects WHERE name='own')`); n != 0 {
		t.Fatal("leftovers", n)
	}
	// nothing here shows a variable or opens an organization
	c.put(200, c.owner, "dev", map[string]string{"NEEDLE": "NEEDLEVALUE"})
	for _, p := range []string{"status", "users", "orgs", "audit"} {
		if _, b := c.raw(c.owner, "/api/admin/"+p); strings.Contains(b, "NEEDLE") {
			t.Fatal(p, b)
		}
	}
	c.expect(200, c.owner, "PUT", "/api/admin/settings", map[string]any{"org_create": "admin", "signup": "open"})
	c.expect(403, c.signin("member@x.io"), "POST", "/api/orgs", map[string]any{"name": "Mine"})
	c.signup("new@x.io", "")
}

func (c *team) viewer2() string { return c.signin2("viewer@x.io", "another-long-one") }
func (c *team) signin2(email, pw string) string {
	c.t.Helper()
	return c.expect(200, "", "POST", "/api/auth/login", map[string]any{"email": email, "password": pw, "client": "cli"})["token"].(string)
}

func TestReadyAndMetrics(t *testing.T) {
	c := newTeamWith(t, func(cfg *Config) { cfg.MetricsToken = "m-secret" })
	if code, b := c.raw("", "/readyz"); code != 200 || b != "ok\n" {
		t.Fatal(code, b)
	}
	for _, tok := range []string{"", "wrong", c.owner} {
		if code, _ := c.raw(tok, "/metrics"); code == 200 {
			t.Fatal("open metrics")
		}
	}
	c.put(200, c.owner, "dev", map[string]string{"A": "1"})
	c.export(200, c.owner, "dev")
	c.do("", "POST", "/api/auth/login", map[string]any{"email": "nobody@x.io", "password": "x"})
	code, b := c.raw("m-secret", "/metrics")
	for _, want := range []string{"envx_logins_failed_total 1", `envx_secret_reads_total{kind=`, "envx_audit_write_errors_total 0", "envx_db_bytes"} {
		if !strings.Contains(b, want) {
			t.Error("missing", want)
		}
	}
	for _, l := range strings.Split(strings.TrimSpace(b), "\n") {
		if !strings.HasPrefix(l, "#") && !regexp.MustCompile(`^envx_\w+(\{.*\})? [-+0-9.e]+$`).MatchString(l) {
			t.Error("not the Prometheus format:", l)
		}
	}
	if code != 200 || strings.Contains(b, "x.io") || strings.Contains(b, "/team") {
		t.Fatal("metrics name people or projects", code)
	}
	plain := newTest(t)
	if code, _ := plain.do("", "GET", "/metrics", nil); code != 404 {
		t.Fatal("metrics without a token", code)
	}
}

func TestOperatorCommands(t *testing.T) {
	c := newTeam(t)
	o, out := c.operator()
	for _, args := range [][]string{{"status"}, {"users"}, {"users", "member"}, {"make-admin", "admin@x.io"}, {"reset-password", "member@x.io"}, {"set-owner", "team", "admin@x.io"}, {"help"}} {
		if err := o.run(args); err != nil {
			t.Fatal(args, err)
		}
	}
	m := regexp.MustCompile(`member@x\.io: (\S+)`).FindStringSubmatch(out.String())
	if m == nil {
		t.Fatal(out)
	}
	c.signin2("member@x.io", m[1])
	c.expect(200, asBrowser(c.tc, c.admin), "GET", "/api/admin/status", nil)
	for _, args := range [][]string{{"nope"}, {"users", "a", "b"}, {"restore"}, {"reset-password", "nobody@x.io"}, {"backup", "x", "--force"}} {
		if err := o.run(args); err == nil {
			t.Fatal(args, "should fail")
		}
	}
	empty := &operator{cfg: Config{DataDir: t.TempDir()}, out: out, err: out}
	if err := empty.run([]string{"status"}); err == nil || !strings.Contains(err.Error(), "no envx database") {
		t.Fatal(err)
	}
	if l, _ := os.ReadDir(empty.cfg.DataDir); len(l) != 0 {
		t.Fatal("something was created", l)
	}
}
