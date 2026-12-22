package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func (c *team) trashed(tok string) map[string]map[string]any {
	c.t.Helper()
	out := map[string]map[string]any{}
	for _, it := range list(c.expect(200, tok, "GET", c.org+"/trash", nil), "items") {
		out[it["kind"].(string)+" "+it["name"].(string)] = it
	}
	return out
}

func (c *team) token(body map[string]any) string {
	c.t.Helper()
	body["name"] = "ci"
	return c.expect(201, c.owner, "POST", c.p+"/tokens", body)["token"].(string)
}

func (c *team) count(q string, args ...any) (n int) {
	c.t.Helper()
	if err := appOf(c.tc).db.QueryRow(q, args...).Scan(&n); err != nil {
		c.t.Fatal(q, err)
	}
	return n
}

func (c *team) sql(q string, args ...any) {
	c.t.Helper()
	if _, err := appOf(c.tc).db.Exec(q, args...); err != nil {
		c.t.Fatal(q, err)
	}
}

func (c *team) envs() string {
	c.t.Helper()
	out := []string{}
	for _, e := range list(c.expect(200, c.owner, "GET", c.p, nil), "envs") {
		out = append(out, e["slug"].(string))
	}
	return strings.Join(out, " ")
}

func TestProjectTrash(t *testing.T) {
	c := newTeam(t)
	c.put(200, c.owner, "dev", map[string]string{"K": "v", "L": "w"})
	tok := c.token(map[string]any{"env": "dev"})
	c.export(200, tok, "dev")
	c.expect(403, c.member, "DELETE", c.p, nil)
	del := c.expect(200, c.admin, "DELETE", c.p, nil)
	id := del["id"].(string)

	if e := c.export(401, tok, "dev"); !strings.Contains(e["error"].(string), "project was moved to the trash") {
		t.Fatal("the token should say why it stopped working", e)
	}
	for _, who := range []string{c.owner, c.admin, c.member} {
		c.export(404, who, "dev")
		c.expect(404, who, "GET", c.org+"/projects/p~"+id, nil) // nor under its new name
		if l := list(c.expect(200, who, "GET", c.org+"/projects", nil), "projects"); len(l) != 0 {
			t.Fatal("still listed", l)
		}
	}
	it := c.trashed(c.admin)["project p"]
	if it == nil || it["deleted_by"] != "admin@x.io" || it["variables"].(float64) != 2 || it["can_restore"] != true || it["can_purge"] != true || it["project"] != "p" ||
		it["purge_at"].(float64)-it["deleted_at"].(float64) != 30*86400 {
		t.Fatal(it)
	}
	// people without a say in it don't learn that it exists
	for _, who := range []string{c.member, c.viewer, c.guest} {
		if l := c.trashed(who); len(l) != 0 {
			t.Fatal(l)
		}
		c.expect(404, who, "POST", c.org+"/trash/"+id+"/restore", nil)
		c.expect(404, who, "DELETE", c.org+"/trash/"+id, nil)
	}
	c.expect(401, tok, "GET", c.org+"/trash", nil)

	// the name is free at once; then the old one has to come back under another
	c.expect(201, c.owner, "POST", c.org+"/projects", map[string]any{"name": "p"})
	if e := c.expect(409, c.admin, "POST", c.org+"/trash/"+id+"/restore", nil); e["why"] != "name_taken" {
		t.Fatal(e)
	}
	c.expect(400, c.admin, "POST", c.org+"/trash/"+id+"/restore", map[string]any{"name": "---"})
	back := c.expect(200, c.admin, "POST", c.org+"/trash/"+id+"/restore", map[string]any{"name": "Old P"})
	if back["name"] != "old-p" || back["tokens"].(float64) != 1 {
		t.Fatal(back)
	}
	c.expect(404, c.admin, "POST", c.org+"/trash/"+id+"/restore", nil)
	old := c.org + "/projects/old-p/secrets/export?format=json&env=dev"
	if m := c.expect(200, tok, "GET", old, nil); m["K"] != "v" {
		t.Fatal("the token should work again", m)
	}
	if len(c.export(200, c.owner, "dev")) != 0 {
		t.Fatal("the new project has the old one's variables")
	}
	ev := c.log("action=trash.restore")
	if len(ev) != 1 || ev[0]["target"] != "old-p" || !strings.Contains(ev[0]["detail"].(string), "1 service token(s) work again") || ev[0]["project"] != "old-p" {
		t.Fatal(ev)
	}
	if ev = c.log("action=project.delete"); len(ev) != 1 || ev[0]["project"] != "p" || ev[0]["target"] != "p" || !strings.Contains(ev[0]["detail"].(string), "moved to the trash") {
		t.Fatal(ev)
	}
}

func TestProjectAdminsCanRestoreWhatTheyDeleted(t *testing.T) {
	c := newTeam(t)
	c.expect(201, c.member, "POST", c.org+"/projects", map[string]any{"name": "mine"})
	id := c.expect(200, c.member, "DELETE", c.org+"/projects/mine", nil)["id"].(string)
	it := c.trashed(c.member)["project mine"]
	if it == nil || it["can_restore"] != true || it["can_purge"] != false {
		t.Fatal(it)
	}
	if e := c.expect(403, c.member, "DELETE", c.org+"/trash/"+id, nil); !strings.Contains(e["error"].(string), "goes by itself on") {
		t.Fatal(e)
	}
	c.expect(200, c.member, "POST", c.org+"/trash/"+id+"/restore", nil)
	c.expect(200, c.member, "GET", c.org+"/projects/mine/tokens", nil)
	if l := list(c.expect(200, c.member, "GET", c.org+"/projects/mine/trash", nil), "items"); len(l) != 0 {
		t.Fatal(l)
	}
	c.expect(403, c.viewer, "GET", c.p+"/trash", nil)
}

func TestEnvironmentTrash(t *testing.T) {
	c := newTeam(t)
	for _, e := range []string{"dev", "stage", "main"} {
		c.put(200, c.owner, e, map[string]string{"K": e, "ONLY_" + strings.ToUpper(e): "1"})
	}
	bound, anyEnv := c.token(map[string]any{"env": "stage"}), c.token(map[string]any{})
	stage := c.expect(200, c.admin, "DELETE", c.p+"/envs/stage", nil)["id"].(string)
	if e := c.export(401, bound, "stage"); !strings.Contains(e["error"].(string), "environment was moved to the trash") {
		t.Fatal(e)
	}
	for _, name := range []string{"stage", "staging", "stage~" + stage} {
		c.export(404, anyEnv, name)
		c.export(404, c.owner, name)
	}
	c.export(200, anyEnv, "dev")
	if c.envs() != "dev main" {
		t.Fatal(c.envs())
	}
	if d, _ := json.Marshal(c.expect(200, c.owner, "GET", c.p+"/secrets/drift", nil)); strings.Contains(string(d), "stage") || strings.Contains(string(d), "ONLY_STAGE") {
		t.Fatal(string(d))
	}
	if n := list(c.expect(200, c.owner, "GET", c.org+"/projects", nil), "projects")[0]["variables"].(float64); n != 4 {
		t.Fatal("variables counted", n)
	}
	// it goes back to its place in the order, also when others were added meanwhile
	c.expect(201, c.owner, "POST", c.p+"/envs", map[string]any{"name": "qa"})
	c.expect(200, c.admin, "POST", c.org+"/trash/"+stage+"/restore", nil)
	if c.envs() != "dev stage qa main" {
		t.Fatal(c.envs())
	}
	if c.export(200, bound, "stage")["K"] != "stage" {
		t.Fatal("not restored")
	}
	// the last one stays
	for _, e := range []string{"stage", "qa", "main"} {
		c.expect(200, c.owner, "DELETE", c.p+"/envs/"+e, nil)
	}
	c.expect(400, c.owner, "DELETE", c.p+"/envs/dev", nil)

	// nothing comes back into a project that is in the trash itself
	pid := c.expect(200, c.owner, "DELETE", c.p, nil)["id"].(string)
	if it := c.trashed(c.owner)["env stage"]; it["can_restore"] != false || it["in_trash"] != true || it["project"] != "p" {
		t.Fatal(it)
	}
	if e := c.expect(409, c.owner, "POST", c.org+"/trash/"+stage+"/restore", nil); e["why"] != "parent_deleted" {
		t.Fatal(e)
	}
	c.expect(200, c.owner, "POST", c.org+"/trash/"+pid+"/restore", nil)
	if c.envs() != "dev" {
		t.Fatal("restoring a project also restored what was deleted on its own:", c.envs())
	}
	c.export(401, bound, "stage")
	c.expect(200, c.owner, "POST", c.org+"/trash/"+stage+"/restore", map[string]any{"name": "Staging EU"})
	if c.envs() != "dev staging-eu" || c.export(200, bound, "staging-eu")["K"] != "stage" {
		t.Fatal(c.envs())
	}
}

func TestServiceTrash(t *testing.T) {
	c := newTeam(t)
	put := func(want int, key string) {
		t.Helper()
		c.expect(want, c.owner, "PUT", c.p+"/secrets", map[string]any{"env": "dev", "service": "api", "set": map[string]string{key: "sv"}})
	}
	put(200, "STRIPE")
	bound, open := c.token(map[string]any{"service": "api"}), c.token(map[string]any{})
	url := c.p + "/secrets/export?format=json&env=dev&service=api"
	c.expect(200, bound, "GET", url, nil)
	id := c.expect(200, c.admin, "DELETE", c.p+"/services/api", nil)["id"].(string)
	if e := c.expect(401, bound, "GET", url, nil); !strings.Contains(e["error"].(string), "service was moved to the trash") {
		t.Fatal(e)
	}
	c.expect(404, open, "GET", url, nil)
	put(404, "X")
	c.expect(404, c.owner, "PATCH", c.p+"/services/api~"+id, map[string]any{"path": "x"})
	c.expect(404, c.owner, "DELETE", c.p+"/services/api", nil)
	c.expect(404, c.owner, "DELETE", c.p+"/services/shared", nil)
	if n := list(c.expect(200, c.owner, "GET", c.org+"/projects", nil), "projects")[0]; n["variables"].(float64) != 0 || n["services"].(float64) != 0 {
		t.Fatal(n)
	}
	c.expect(201, c.owner, "POST", c.p+"/services", map[string]any{"name": "api"})
	if e := c.expect(409, c.admin, "POST", c.org+"/trash/"+id+"/restore", nil); e["why"] != "name_taken" {
		t.Fatal(e)
	}
	c.expect(400, c.admin, "POST", c.org+"/trash/"+id+"/restore", map[string]any{"name": "shared"})
	c.expect(200, c.admin, "POST", c.org+"/trash/"+id+"/restore", map[string]any{"name": "api-old"})
	if c.expect(200, bound, "GET", c.p+"/secrets/export?format=json&env=dev&service=api-old", nil)["STRIPE"] != "sv" {
		t.Fatal("not restored")
	}
}

func TestTrashAndApproval(t *testing.T) {
	c := newTeam(t)
	c.put(200, c.owner, "main", map[string]string{"DB": "prod"})
	c.policy(map[string]any{"main_approval": true})
	c.expect(403, c.admin, "DELETE", c.p+"/envs/main", nil)
	id := c.expect(200, c.owner, "DELETE", c.p+"/envs/main", nil)["id"].(string)

	// what was main keeps its protection in the trash
	if it := c.trashed(c.admin)["env main"]; it["can_purge"] != false || it["can_restore"] != true {
		t.Fatal(it)
	}
	c.expect(403, c.admin, "DELETE", c.org+"/trash/"+id, nil)
	// a new name is no way around "main always needs a second person"
	c.expect(200, c.admin, "POST", c.org+"/trash/"+id+"/restore", map[string]any{"name": "live"})
	c.put(202, c.admin, "live", map[string]string{"DB": "evil"})
	c.expect(403, c.admin, "PATCH", c.p+"/envs/live", map[string]any{"approval": false})

	// a project with a protected environment in its own trash is still protected from being purged by one admin
	c.expect(200, c.owner, "DELETE", c.p+"/envs/live", nil)
	pid := c.expect(200, c.admin, "DELETE", c.p, nil)["id"].(string)
	c.expect(403, c.admin, "DELETE", c.org+"/trash/"+pid, nil)
	c.expect(200, c.owner, "DELETE", c.org+"/trash/"+pid, nil)

	// closed to the admin: they may neither purge nor restore it
	c.expect(201, c.owner, "POST", c.org+"/projects", map[string]any{"name": "p"})
	c.expect(200, c.owner, "PATCH", c.p+"/envs/stage", map[string]any{"read_role": "owner", "write_role": "owner"})
	id = c.expect(200, c.owner, "DELETE", c.p+"/envs/stage", nil)["id"].(string)
	if it := c.trashed(c.admin)["env stage"]; it["can_purge"] != false || it["can_restore"] != false {
		t.Fatal(it)
	}
	c.expect(403, c.admin, "DELETE", c.org+"/trash/"+id, nil)
	c.expect(403, c.admin, "POST", c.org+"/trash/"+id+"/restore", nil)
}

// fill gives a project one of everything that hangs on it.
func (c *team) fill() {
	c.t.Helper()
	for _, svc := range []string{"", "api"} {
		c.expect(200, c.owner, "PUT", c.p+"/secrets", map[string]any{"env": "stage", "service": svc, "set": map[string]string{"NEEDLENAME": "NEEDLEVALUE"}})
		c.expect(200, c.owner, "PUT", c.p+"/secrets", map[string]any{"env": "stage", "service": svc, "set": map[string]string{"NEEDLENAME": "NEEDLEVALUE2"}})
		c.expect(200, c.owner, "GET", c.p+"/secrets?env=stage&service="+svc, nil)
		c.expect(201, c.owner, "POST", c.p+"/tokens", map[string]any{"name": "NEEDLETOKEN", "env": "stage", "service": svc})
	}
	c.expect(200, c.owner, "PATCH", c.p+"/envs/dev", map[string]any{"approval": true}) // so stage is where own values live
	for _, svc := range []string{"", "api"} {
		c.expect(200, c.owner, "PUT", c.p+"/secrets/personal", map[string]any{"env": "stage", "service": svc, "set": map[string]string{"NEEDLEOWN": "NEEDLEMINE"}})
	}
	c.sql(`INSERT INTO trusts(id,project_id,name,issuer,subject,env_id,service_id,created_at) SELECT 'trust-'||e.id,e.project_id,'NEEDLETRUST','https://token.actions.githubusercontent.com','acme/NEEDLEREPO',e.id,s.id,1
	  FROM environments e JOIN projects p ON p.id=e.project_id JOIN services s ON s.project_id=p.id WHERE p.slug='p' AND e.slug='stage'`)
	c.sql(`INSERT INTO sync_targets(id,project_id,env_id,service_id,gh_environment,created_at) SELECT 'target-'||e.id,e.project_id,e.id,s.id,'NEEDLEGHENV',1
	  FROM environments e JOIN projects p ON p.id=e.project_id JOIN services s ON s.project_id=p.id WHERE p.slug='p' AND e.slug='stage'`)
	c.sql(`INSERT OR IGNORE INTO integrations(id,project_id,repo,token_enc,created_by,created_at) SELECT 'int-'||id,id,'acme/shop',X'00','owner@x.io',1 FROM projects WHERE slug='p'`)
	c.expect(200, c.owner, "PATCH", c.p+"/envs/stage", map[string]any{"approval": true}) // one change that waits
	c.expect(202, c.owner, "PUT", c.p+"/secrets", map[string]any{"env": "stage", "service": "api", "set": map[string]string{"NEEDLECHANGE": "NEEDLEVALUE3"}, "note": "NEEDLENOTE"})
	c.expect(200, c.owner, "PATCH", c.p+"/envs/stage", map[string]any{"approval": false, "read_role": "admin", "write_role": "admin"})
	c.expect(201, c.member, "POST", c.p+"/grants", map[string]any{"env": "stage", "reason": "NEEDLEREASON"})
}

// leftovers counts the rows of every table that has them, so a new table can't be forgotten.
func (c *team) leftovers(col, id string) map[string]int {
	c.t.Helper()
	db, out := appOf(c.tc).db, map[string]int{}
	var tables []string
	if err := appOf(c.tc).each(`SELECT m.name,'' FROM sqlite_master m JOIN pragma_table_info(m.name) i WHERE m.type='table' AND i.name=? AND m.name<>'audit'`, []any{col}, func(n, _ string, _ int) { tables = append(tables, n) }); err != nil {
		c.t.Fatal(err)
	}
	for _, name := range tables {
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM `+name+` WHERE `+col+`=?`, id).Scan(&n); err != nil {
			c.t.Fatal(err)
		}
		if n > 0 {
			out[name] = n
		}
	}
	return out
}

func TestPurgeLeavesNothing(t *testing.T) {
	for kind, path := range map[string]string{"project": "", "env": "/envs/stage", "service": "/services/api"} {
		t.Run(kind, func(t *testing.T) {
			c := newTeam(t)
			c.fill()
			col := map[string]string{"project": "project_id", "env": "env_id", "service": "service_id"}[kind]
			id := c.expect(200, c.owner, "DELETE", c.p+path, nil)["id"].(string)
			if n := c.leftovers(col, id); len(n) < 7 {
				t.Fatal("the test doesn't cover enough tables", n)
			}
			c.expect(200, c.owner, "DELETE", c.org+"/trash/"+id, nil)
			if n := c.leftovers(col, id); len(n) != 0 {
				t.Fatal("left behind", n)
			}
			if n := c.count(`SELECT COUNT(*) FROM reads WHERE env_id NOT IN (SELECT id FROM environments)`); n != 0 {
				t.Fatal("reads", n)
			}
			ev := c.log("action=trash.purge")
			if len(ev) != 1 || ev[0]["project"] != "p" || ev[0]["actor"] != "owner@x.io" {
				t.Fatal("the log should still name the project", ev)
			}
			c.expect(404, c.owner, "POST", c.org+"/trash/"+id+"/restore", nil)
			if kind != "project" { // the rest of the project is untouched
				if n := c.count(`SELECT COUNT(*) FROM secrets`); n != 1 && kind == "service" {
					t.Fatal(n)
				}
				c.expect(200, c.owner, "GET", c.p, nil)
			}
			if !c.expect(200, c.owner, "GET", c.org+"/audit/verify", nil)["ok"].(bool) {
				t.Fatal("audit log broken")
			}
		})
	}
}

func TestTrashEmptiesItself(t *testing.T) {
	c := newTeam(t)
	c.fill()
	a := appOf(c.tc)
	c.expect(200, c.owner, "DELETE", c.p+"/envs/stage", nil)
	c.expect(201, c.owner, "POST", c.org+"/projects", map[string]any{"name": "young"})
	c.expect(200, c.owner, "DELETE", c.p, nil)
	c.expect(200, c.owner, "DELETE", c.org+"/projects/young", nil)
	a.emptyTrash()
	if len(c.trashed(c.owner)) != 3 {
		t.Fatal("emptied too early")
	}
	c.sql(`UPDATE projects SET deleted_at=deleted_at-31*86400 WHERE old_slug='p'`)
	c.sql(`UPDATE environments SET deleted_at=deleted_at-32*86400 WHERE deleted_at>0`)
	a.emptyTrash()
	if l := c.trashed(c.owner); len(l) != 1 || l["project young"] == nil {
		t.Fatal(l)
	}
	ev := c.log("action=trash.purge")
	if len(ev) == 0 || ev[0]["actor"] != "envx" || ev[0]["project"] != "p" || !strings.Contains(ev[0]["detail"].(string), "after 30 days") {
		t.Fatal(ev)
	}
	if n := c.count(`SELECT COUNT(*) FROM secret_versions`); n != 0 {
		t.Fatal("versions left", n)
	}
}

func TestDeletingAnOrganizationWithTrash(t *testing.T) {
	c := newTeam(t)
	c.fill()
	c.expect(200, c.owner, "DELETE", c.p+"/services/api", nil)
	c.expect(409, c.owner, "DELETE", c.org, map[string]any{"confirm": "team"})
	c.expect(200, c.owner, "DELETE", c.p, nil)
	c.expect(200, c.owner, "DELETE", c.org, map[string]any{"confirm": "team"})
	for _, table := range []string{"projects", "environments", "services", "secrets", "secret_versions", "personal_values", "trusts", "sync_targets", "integrations", "change_requests", "grants", "reads", "usage_daily"} {
		if n := c.count(`SELECT COUNT(*) FROM ` + table); n != 0 {
			t.Error(table, "has leftovers:", n)
		}
	}
	if n := c.count(`SELECT COUNT(*) FROM tokens WHERE kind='service'`); n != 0 {
		t.Error("tokens left", n)
	}
}

func TestOffboardingReachesIntoTheTrash(t *testing.T) {
	c := newTeam(t)
	c.put(200, c.owner, "dev", map[string]string{"SEEN": "1"})
	tok := c.expect(201, c.admin, "POST", c.p+"/tokens", map[string]any{"name": "ci", "env": "dev"})["token"].(string)
	c.export(200, c.admin, "dev")
	id := c.expect(200, c.owner, "DELETE", c.p, nil)["id"].(string)
	c.expect(200, c.owner, "DELETE", c.org+"/members/"+c.id("admin@x.io")+"?flag=1", nil)
	c.expect(200, c.owner, "POST", c.org+"/trash/"+id+"/restore", nil)
	c.export(401, tok, "dev") // nobody was asked about it, so it must not come back to life
	if s := list(c.expect(200, c.owner, "GET", c.p+"/secrets?env=dev", nil), "secrets")[0]; !strings.Contains(fmt.Sprint(s["flagged"]), "admin@x.io") {
		t.Fatal("a value the person knew isn't marked after the restore", s)
	}
}

func TestSyncDoesNotReachIntoTheTrash(t *testing.T) {
	gh := newFakeGitHub(t)
	c := newTeamWith(t, func(cfg *Config) { cfg.GitHubAPI = gh.srv.URL; cfg.SyncDelay = 20 * time.Millisecond })
	startSync(t, appOf(c.tc))
	c.put(200, c.owner, "dev", map[string]string{"A": "1"})
	c.expect(200, c.owner, "PUT", c.p+"/github", map[string]any{"repo": "acme/shop", "token": "ghp_test"})
	c.expect(201, c.owner, "POST", c.p+"/github/targets", map[string]any{"env": "dev", "service": "api"})
	c.put(200, c.owner, "dev", map[string]string{"A": "2"})
	waitFor(t, "the first sync", func() bool { v, _ := gh.get(gh.repoSecrets, "A"); return v == "2" })
	waitFor(t, "its status", func() bool { return c.count(`SELECT COUNT(*) FROM sync_targets WHERE last_status LIKE 'ok%'`) == 1 })

	id := c.expect(200, c.owner, "DELETE", c.p+"/services/api", nil)["id"].(string)
	c.put(200, c.owner, "dev", map[string]string{"A": "3"}) // would have gone to the service's target
	if l := list(c.expect(200, c.owner, "GET", c.p+"/github", nil), "targets"); len(l) != 0 {
		t.Fatal(l)
	}
	time.Sleep(100 * time.Millisecond)
	if v, _ := gh.get(gh.repoSecrets, "A"); v != "2" {
		t.Fatal("a change went to GitHub for a service in the trash:", v)
	}
	// restoring catches up with what happened to the shared variables meanwhile
	c.expect(200, c.owner, "POST", c.org+"/trash/"+id+"/restore", nil)
	waitFor(t, "the sync after the restore", func() bool { v, _ := gh.get(gh.repoSecrets, "A"); return v == "3" })
}

// ---------- nothing reaches into the trash ----------

// getRoutes reads the GET routes from the source, so a new one is covered the moment it is written.
func getRoutes(t *testing.T) []string {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatal("no source files", err)
	}
	reg, vars := regexp.MustCompile(`HandleFunc\("GET ([^"]*)"((?:\s*\+\s*(?:"[^"]*"|\w+))*)\s*,`), regexp.MustCompile(`(\w+)\s*:?=\s*"(/[^"]*)"`)
	part := regexp.MustCompile(`"([^"]*)"|(\w+)`)
	var out []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src, known := string(b), map[string]string{}
		for _, m := range vars.FindAllStringSubmatch(src, -1) {
			known[m[1]] = m[2]
		}
		for _, m := range reg.FindAllStringSubmatch(src, -1) {
			path := m[1]
			for _, x := range part.FindAllStringSubmatch(m[2], -1) {
				if x[2] != "" && known[x[2]] == "" {
					t.Errorf("%s: can't work out the route %s; define %s as a plain string in the same file", f, m[0], x[2])
				}
				path += x[1] + known[x[2]]
			}
			out = append(out, path)
		}
	}
	return out
}

func (c *tc) raw(tok, path string) (int, string) {
	c.t.Helper()
	req, _ := http.NewRequest("GET", c.ts.URL+path, nil)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	cl := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if z, err := zip.NewReader(bytes.NewReader(b), int64(len(b))); err == nil { // look inside, compressed bytes say nothing
		b = nil
		for _, f := range z.File {
			if f.Name == "audit.csv" {
				continue // the log keeps names on purpose
			}
			r, _ := f.Open()
			x, _ := io.ReadAll(r)
			if f.Name == "changes.csv" { // so do past decisions, but never values or the internal names
				x = bytes.ReplaceAll(bytes.ReplaceAll(x, []byte("NEEDLECHANGE"), nil), []byte("NEEDLENOTE"), nil)
			}
			b = append(append(b, f.Name+"\n"...), x...)
		}
	}
	return resp.StatusCode, string(b)
}

func TestNothingRevealsWhatIsInTheTrash(t *testing.T) {
	routes := getRoutes(t)
	if len(routes) < 35 {
		t.Fatal("found only", routes)
	}
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer hook.Close()
	for kind, path := range map[string]string{"project": "", "env": "/envs/stage", "service": "/services/api"} {
		t.Run(kind, func(t *testing.T) {
			c := newTeam(t)
			c.fill()
			if kind == "service" { // the shared scope of stage stays, so it must not contain the needles
				c.sql(`DELETE FROM secrets WHERE service_id=''`)
				c.sql(`DELETE FROM secret_versions WHERE service_id=''`)
				c.sql(`DELETE FROM personal_values WHERE service_id=''`)
				c.sql(`DELETE FROM grants`)
				c.sql(`DELETE FROM tokens WHERE kind='service' AND service_id=''`)
			}
			var change string
			appOf(c.tc).db.QueryRow(`SELECT id FROM change_requests`).Scan(&change)
			tokens := map[string]string{"any": c.token(map[string]any{}), "stage": c.token(map[string]any{"env": "stage"}), "api": c.token(map[string]any{"service": "api"}), "stage/api": c.token(map[string]any{"env": "stage", "service": "api"})}
			callers := map[string]string{"owner": c.owner, "member": c.member, "browser": asBrowser(c.tc, c.signin("owner@x.io"))}
			for who, tok := range tokens {
				callers["token "+who] = tok
			}
			sweep := func(callers map[string]string, visit func(who, url string, code int, body string)) {
				for _, r := range routes {
					u := strings.NewReplacer("{org}", "team", "{proj}", "p", "{env}", "stage", "{svc}", "api", "{uid}", c.id("owner@x.io")).Replace(r)
					u = regexp.MustCompile(`\{\w+(\.\.\.)?\}`).ReplaceAllString(u, change)
					for _, q := range []string{"", "?env=stage&project=p", "?env=stage&service=api&key=NEEDLENAME&format=json&days=30", "?env=dev&service=api&resolved=1&format=csv"} {
						for who, tok := range callers {
							code, body := c.raw(tok, u+q)
							visit(who, u+q, code, body)
						}
					}
				}
			}
			// first make sure the needles would be found
			hits := map[string]bool{}
			sweep(map[string]string{"owner": c.owner}, func(who, url string, code int, body string) {
				if strings.Contains(body, "NEEDLE") {
					hits[strings.SplitN(url, "?", 2)[0]] = true
				}
			})
			for who, tok := range tokens {
				if _, body := c.raw(tok, c.p+"/secrets/export?env=stage&service=api"); !strings.Contains(body, "NEEDLEVALUE2") {
					t.Fatal("token", who, "should work before", body)
				}
			}
			if len(hits) < 9 {
				t.Fatal("the sweep is blind, it only finds", hits)
			}
			gone := "~" + c.expect(200, c.owner, "DELETE", c.p+path, nil)["id"].(string)
			for _, r := range routes { // the names things have in the trash don't open them either
				hid := map[string]string{"project": "p", "env": "stage", "service": "api"}
				hid[kind] += gone
				u := strings.NewReplacer("{org}", "team", "{proj}", hid["project"], "{env}", hid["env"], "{svc}", hid["service"], "{id}", change).Replace(r)
				if _, body := c.raw(c.owner, u+"?env="+hid["env"]+"&service="+hid["service"]+"&key=NEEDLENAME"); strings.Contains(body, "NEEDLE") && !strings.HasPrefix(u, c.org+"/audit") {
					t.Errorf("%s: %.300s", u, body)
				}
			}
			sweep(callers, func(who, url string, code int, body string) {
				if strings.HasPrefix(url, c.org+"/audit") {
					return // the log keeps names on purpose; it never had values
				}
				for _, n := range []string{"NEEDLE", "~"} {
					if strings.Contains(body, n) {
						t.Errorf("%s gets %d with %q from %s: %.300s", who, code, n, url, body[max(0, strings.Index(body, n)-150):])
					}
				}
				bound := strings.HasPrefix(who, "token ") && (kind == "project" || (kind == "env" && strings.Contains(who, "stage")) || (kind == "service" && strings.Contains(who, "api")))
				if bound && strings.HasPrefix(url, c.org) && code != 401 {
					t.Errorf("%s still gets %d from %s", who, code, url)
				}
				if code >= 500 {
					t.Errorf("%d from %s for %s: %s", code, url, who, body)
				}
			})
			// nor do writes find it
			c.expect(404, c.owner, "GET", c.p+"/changes/"+change, nil)
			c.expect(404, c.owner, "POST", c.p+"/changes/"+change+"/reject", nil)
			c.expect(404, c.owner, "PUT", c.p+"/secrets", map[string]any{"env": "stage", "service": "api", "set": map[string]string{"A": "1"}})
			c.expect(404, c.owner, "POST", c.p+"/secrets/rollback", map[string]any{"env": "stage", "service": "api", "key": "NEEDLENAME", "version": 1})
			c.expect(404, c.owner, "PATCH", c.p+"/secrets/meta", map[string]any{"env": "stage", "service": "api", "key": "NEEDLENAME", "note": "x"})
			c.expect(404, c.owner, "POST", c.p+"/tokens", map[string]any{"name": "x", "env": "stage", "service": "api"})
		})
	}
}

func (c *team) signin(email string) string {
	c.t.Helper()
	return c.expect(200, "", "POST", "/api/auth/login", map[string]any{"email": email, "password": "correct-horse-battery", "client": "cli"})["token"].(string)
}
