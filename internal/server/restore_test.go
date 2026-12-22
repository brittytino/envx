package server

import (
	"fmt"
	"maps"
	"math/rand"
	"slices"
	"strings"
	"testing"
)

func (c *team) stored(env, svc string) map[string]string {
	c.t.Helper()
	out := map[string]string{}
	for _, s := range list(c.expect(200, c.owner, "GET", c.p+"/secrets?env="+env+"&service="+svc, nil), "secrets") {
		out[s["key"].(string)] = s["value"].(string)
	}
	return out
}

func (c *team) back(want int, tok, env, svc string, at int64, dry bool) map[string]any {
	c.t.Helper()
	return c.expect(want, tok, "POST", c.p+"/secrets/restore", map[string]any{"env": env, "service": svc, "at": at, "dry_run": dry})
}

func names(m map[string]any, k string) []string {
	out := []string{}
	for _, x := range m[k].([]any) {
		out = append(out, x.(string))
	}
	return out
}

// diffOf writes the difference between two states the way a dry run does.
func diffOf(now, then map[string]string, unknown []string) []string {
	out := []string{}
	for k, v := range then {
		if cur, ok := now[k]; !ok {
			out = append(out, k+" add")
		} else if cur != v {
			out = append(out, k+" change")
		}
	}
	for k := range now {
		if _, ok := then[k]; !ok && !slices.Contains(unknown, k) {
			out = append(out, k+" remove")
		}
	}
	slices.Sort(out)
	return out
}

// A simple model of two scopes gets the same random changes as the server. After any of them, going back to any
// earlier moment must give exactly what the model had then, except for variables whose past was forgotten.
func TestGoingBackMatchesAModel(t *testing.T) {
	seed := rand.Int63()
	t.Logf("seed %d", seed)
	rnd := rand.New(rand.NewSource(seed))
	c := newTeam(t)
	type scope map[string]string
	type forgotten struct{ from int64 } // known from this moment on
	base := now() - 100000
	live := map[string]scope{"": {}, "api": {}}
	past := map[string]map[int64]scope{"": {}, "api": {}}
	written := map[string]int64{} // svc/key -> moment of its newest version
	first := map[string]int64{}   // svc/key -> moment of its first version
	lost := map[string]forgotten{}
	keys := []string{"A", "B", "C", "D", "E", "F"}
	vals := []string{"a", "b", "", "${A}", "${B}/x", "a/x", "b/x", "$${A}", "line\nbreak"}
	pick := func() string { return keys[rnd.Intn(len(keys))] }
	lastID := 0
	step := base

	// what a write does, in five lines: an unchanged or merely expanded value doesn't count as a change
	write := func(svc string, set map[string]string, del []string, exact bool) {
		all := map[string]string{}
		maps.Copy(all, live[""])
		maps.Copy(all, live[svc])
		full := expandRefs(all)
		next := maps.Clone(live[svc])
		for k, v := range set {
			if cur, ok := live[svc][k]; !ok || (cur != v && (exact || !strings.Contains(cur, "${") || full[k] != v)) {
				next[k] = v
			}
		}
		for _, k := range del {
			delete(next, k)
		}
		for _, k := range keys {
			a, had := live[svc][k]
			if b, has := next[k]; had != has || a != b {
				id := svc + "/" + k
				written[id] = step
				if first[id] == 0 {
					first[id] = step
				}
			}
		}
		live[svc] = next
	}

	for i := 0; i < 250; i++ {
		step += int64(1 + rnd.Intn(5))
		svc := []string{"", "api"}[rnd.Intn(2)]
		body := map[string]any{"env": "dev", "service": svc}
		switch n := rnd.Intn(20); {
		case n < 9: // set some, delete some
			set, del := map[string]string{}, []string{}
			for range 1 + rnd.Intn(3) {
				set[pick()] = vals[rnd.Intn(len(vals))]
			}
			if k := pick(); rnd.Intn(3) == 0 && set[k] == "" {
				delete(set, k)
				del = append(del, k)
			}
			body["set"], body["delete"] = set, del
			c.expect(200, c.owner, "PUT", c.p+"/secrets", body)
			write(svc, set, del, false)
		case n < 12: // delete
			k := pick()
			body["delete"] = []string{k}
			c.expect(200, c.owner, "PUT", c.p+"/secrets", body)
			write(svc, nil, []string{k}, false)
		case n < 13: // replace everything
			set := map[string]string{pick(): vals[rnd.Intn(len(vals))]}
			body["set"], body["replace"] = set, true
			c.expect(200, c.owner, "PUT", c.p+"/secrets", body)
			var del []string
			for k := range live[svc] {
				if _, keep := set[k]; !keep {
					del = append(del, k)
				}
			}
			write(svc, set, del, false)
		case n < 16: // roll one variable back to a version from its history
			k := pick()
			vs := list(c.expect(200, c.owner, "GET", c.p+"/secrets/history?env=dev&service="+svc+"&key="+k, nil), "versions")
			if len(vs) == 0 {
				continue
			}
			v := vs[rnd.Intn(len(vs))]
			body["key"], body["version"] = k, v["version"]
			c.expect(200, c.owner, "POST", c.p+"/secrets/rollback", body)
			if v["value"] == nil {
				write(svc, nil, []string{k}, true)
			} else {
				write(svc, map[string]string{k: v["value"].(string)}, nil, true)
			}
		case n < 17: // forget
			k := pick()
			id := svc + "/" + k
			body["key"] = k
			if first[id] == 0 {
				c.expect(404, c.owner, "POST", c.p+"/secrets/forget", body)
				continue
			}
			got := c.expect(200, c.owner, "POST", c.p+"/secrets/forget", body)["removed"].(float64)
			if (got > 0) != (first[id] < written[id] && lost[id].from < written[id]) {
				t.Fatal("removed", got, id, first[id], written[id], lost[id])
			}
			if first[id] < written[id] {
				lost[id] = forgotten{written[id]}
			}
		default: // go back
			var at int64
			switch rnd.Intn(4) {
			case 0:
				at = base + int64(rnd.Intn(int(step-base))) // any moment, also between changes
			case 1:
				at = base - 10 // before there was anything
			default:
				if at = step - 1 - int64(rnd.Intn(int(min(step-base, 60)))); at < 1 {
					at = 1
				}
			}
			then := scope{}
			for m := at; m >= base; m-- {
				if s, ok := past[svc][m]; ok {
					then = maps.Clone(s)
					break
				}
			}
			unknown := []string{}
			for _, k := range keys { // its past is gone: it stays as it is
				if at < lost[svc+"/"+k].from {
					unknown = append(unknown, k)
					delete(then, k)
				}
			}
			dry := c.back(200, c.owner, "dev", svc, at, true)
			got := []string{}
			for _, x := range list(dry, "changes") {
				got = append(got, x["key"].(string)+" "+x["action"].(string))
			}
			if want := diffOf(live[svc], then, unknown); !slices.Equal(got, want) || !slices.Equal(names(dry, "unknown"), unknown) {
				t.Fatalf("step %d, %q at %d: got %v unknown %v, want %v unknown %v", i, svc, at-base, got, dry["unknown"], want, unknown)
			}
			c.back(200, c.owner, "dev", svc, at, false)
			for _, k := range unknown {
				if v, ok := live[svc][k]; ok {
					then[k] = v
				}
			}
			var del []string
			for k := range live[svc] {
				if _, ok := then[k]; !ok {
					del = append(del, k)
				}
			}
			write(svc, then, del, true)
		}
		// give this step its own moment
		c.sql(`UPDATE secret_versions SET at=? WHERE id>?`, step, lastID)
		lastID = c.count(`SELECT COALESCE(MAX(id),0) FROM secret_versions`)
		past[svc][step] = maps.Clone(live[svc])
		for s, want := range live {
			if got := c.stored("dev", s); !maps.Equal(got, want) {
				t.Fatalf("step %d: %q is %q, want %q", i, s, got, want)
			}
		}
	}
}

func TestGoingBack(t *testing.T) {
	c := newTeam(t)
	c.put(200, c.owner, "dev", map[string]string{"HOST": "db", "URL": "pg://db", "GONE": "1"})
	c.sql(`UPDATE secret_versions SET at=at-1000`)
	t0 := now() - 1000
	c.put(200, c.member, "dev", map[string]string{"URL": "pg://${HOST}", "NEW": "x"})
	c.expect(200, c.member, "PUT", c.p+"/secrets", map[string]any{"env": "dev", "delete": []string{"GONE"}})
	c.sql(`UPDATE secret_versions SET at=at-500 WHERE at>?`, t0)

	tl := c.expect(200, c.viewer, "GET", c.p+"/secrets/timeline?env=dev", nil)
	if m := list(tl, "moments"); len(m) != 2 || m[0]["changes"].(float64) != 3 || m[0]["by"] != "member@x.io" || m[1]["changes"].(float64) != 3 || m[1]["by"] != "owner@x.io" || m[1]["at"].(float64) != float64(t0) || tl["since"].(float64) != 0 {
		t.Fatal(tl)
	}
	dry := c.back(200, c.member, "dev", "", t0, true)
	if s := fmt.Sprint(dry["changes"]); s != "[map[action:add key:GONE] map[action:remove key:NEW] map[action:change key:URL]]" || dry["same"].(float64) != 1 {
		t.Fatal(dry)
	}
	if b := fmt.Sprint(dry); strings.Contains(b, "pg://") {
		t.Fatal("a preview shows values")
	}
	if c.export(200, c.owner, "dev")["NEW"] != "x" {
		t.Fatal("a preview changed something")
	}
	// who may: reading and writing, and never a token
	c.back(403, c.viewer, "dev", "", t0, false)
	c.back(403, c.viewer, "dev", "", t0, true)
	c.back(404, c.guest, "dev", "", t0, true)
	c.back(403, c.token(map[string]any{}), "dev", "", t0, true)
	c.back(400, c.member, "dev", "", 0, true)
	c.back(400, c.member, "dev", "", now()+100, true)
	c.expect(403, c.member, "GET", c.p+"/secrets/timeline?env=main", nil)
	c.expect(403, c.member, "GET", c.p+"/secrets/deleted?env=main", nil)
	c.expect(403, c.token(map[string]any{}), "GET", c.p+"/secrets/timeline?env=dev", nil)

	res := c.back(200, c.member, "dev", "", t0, false)
	if len(names(res, "created")) != 1 || len(names(res, "updated")) != 1 || len(names(res, "deleted")) != 1 {
		t.Fatal(res)
	}
	// exactly as it was: the reference that gives the same text today is replaced by what was there
	if s := c.stored("dev", ""); !maps.Equal(s, map[string]string{"HOST": "db", "URL": "pg://db", "GONE": "1"}) {
		t.Fatal(s)
	}
	ev := c.log("action=secrets.restore")
	if len(ev) != 1 || ev[0]["target"] != "dev/shared" || !strings.HasPrefix(ev[0]["detail"].(string), "back to ") || !strings.Contains(ev[0]["detail"].(string), "1 changed, 1 deleted, 1 added") {
		t.Fatal(ev)
	}
	// and it can be undone like any other change
	c.back(200, c.member, "dev", "", now()-100, false)
	if s := c.stored("dev", ""); !maps.Equal(s, map[string]string{"HOST": "db", "URL": "pg://${HOST}", "NEW": "x"}) {
		t.Fatal(s)
	}
	if r := c.back(200, c.member, "dev", "", now(), true); len(list(r, "changes")) != 0 || r["same"].(float64) != 3 {
		t.Fatal(r)
	}
}

func TestGoingBackWithApproval(t *testing.T) {
	c := newTeam(t)
	c.put(200, c.owner, "main", map[string]string{"DB": "old"})
	c.sql(`UPDATE secret_versions SET at=at-1000`)
	c.put(200, c.owner, "main", map[string]string{"DB": "new"})
	c.policy(map[string]any{"main_approval": true})
	at := now() - 500
	c.back(403, c.member, "main", "", at, true) // may propose, but not read what was there
	c.back(403, c.member, "main", "", at, false)
	id := c.back(202, c.admin, "main", "", at, false)["id"].(string)
	if s := c.stored("main", ""); s["DB"] != "new" {
		t.Fatal("applied without a second person")
	}
	view := c.expect(200, c.owner, "GET", c.p+"/changes/"+id, nil)
	if view["set"].(map[string]any)["DB"] != "old" || !strings.HasPrefix(view["note"].(string), "Back to how it was on ") {
		t.Fatal(view)
	}
	c.expect(403, c.admin, "POST", c.p+"/changes/"+id+"/approve", nil)
	c.expect(200, c.owner, "POST", c.p+"/changes/"+id+"/approve", nil)
	if s := c.stored("main", ""); s["DB"] != "old" {
		t.Fatal(s)
	}
	if ev := c.log("action=secrets.restore"); len(ev) != 1 || ev[0]["actor"] != "owner@x.io" {
		t.Fatal(ev)
	}
}

func TestDeletedVariablesAndForgetting(t *testing.T) {
	c := newTeam(t)
	c.put(200, c.owner, "dev", map[string]string{"A": "1", "B": "1"})
	c.put(200, c.owner, "dev", map[string]string{"A": "leaked"})
	c.put(200, c.owner, "dev", map[string]string{"A": "3"})
	c.expect(200, c.member, "PUT", c.p+"/secrets", map[string]any{"env": "dev", "delete": []string{"A"}})
	gone := func() []map[string]any {
		return list(c.expect(200, c.viewer, "GET", c.p+"/secrets/deleted?env=dev", nil), "deleted")
	}
	l := gone()
	if len(l) != 1 || l[0]["key"] != "A" || l[0]["version"].(float64) != 3 || l[0]["deleted_by"] != "member@x.io" || l[0]["deleted_at"].(float64) == 0 {
		t.Fatal(l)
	}
	c.expect(200, c.member, "POST", c.p+"/secrets/rollback", map[string]any{"env": "dev", "key": "A", "version": l[0]["version"]})
	if c.stored("dev", "")["A"] != "3" || len(gone()) != 0 {
		t.Fatal("not brought back")
	}

	forget := func(want int, tok, env, key string) map[string]any {
		t.Helper()
		return c.expect(want, tok, "POST", c.p+"/secrets/forget", map[string]any{"env": env, "key": key})
	}
	history := func(key string) (out []string) {
		for _, v := range list(c.expect(200, c.owner, "GET", c.p+"/secrets/history?env=dev&key="+key, nil), "versions") {
			out = append(out, fmt.Sprint(v["version"], v["action"], v["value"]))
		}
		return
	}
	forget(403, c.member, "dev", "A")
	forget(403, c.token(map[string]any{}), "dev", "A")
	forget(404, c.admin, "dev", "NOPE")
	if n := forget(200, c.admin, "dev", "A")["removed"].(float64); n != 4 {
		t.Fatal(n)
	}
	if h := history("A"); fmt.Sprint(h) != "[5create3]" || c.stored("dev", "")["A"] != "3" {
		t.Fatal(h)
	}
	if n := forget(200, c.admin, "dev", "A")["removed"].(float64); n != 0 {
		t.Fatal(n)
	}
	if ev := c.log("action=secrets.forget"); len(ev) != 1 || !strings.Contains(ev[0]["detail"].(string), "A: 4 old") {
		t.Fatal(ev)
	}
	c.put(200, c.owner, "dev", map[string]string{"A": "4"}) // numbering goes on
	if h := history("A"); fmt.Sprint(h) != "[6update4 5create3]" {
		t.Fatal(h)
	}
	// a deleted variable: every value goes, only the fact stays
	c.expect(200, c.member, "PUT", c.p+"/secrets", map[string]any{"env": "dev", "delete": []string{"A"}})
	forget(200, c.admin, "dev", "A")
	if h := history("A"); fmt.Sprint(h) != "[7delete<nil>]" || len(gone()) != 0 {
		t.Fatal(h, gone())
	}
	if n := c.count(`SELECT COUNT(*) FROM secret_versions WHERE key='A' AND value IS NOT NULL`); n != 0 {
		t.Fatal(n)
	}
	// and going back says what it can't know
	c.sql(`UPDATE secret_versions SET at=at-100 WHERE key='A'`)
	c.sql(`UPDATE secret_versions SET at=at-1000 WHERE key='B'`)
	r := c.back(200, c.owner, "dev", "", now()-500, true)
	if fmt.Sprint(r["unknown"]) != "[A]" || r["since"].(float64) < float64(now()-200) || len(list(r, "changes")) != 0 {
		t.Fatal(r)
	}
}

func TestForgettingIsGuarded(t *testing.T) {
	c := newTeam(t)
	c.put(200, c.owner, "main", map[string]string{"DB": "1"})
	c.policy(map[string]any{"main_approval": true})
	id := c.put(202, c.admin, "main", map[string]string{"DB": "leaked", "OTHER": "stays"})["id"].(string)
	c.expect(200, c.owner, "POST", c.p+"/changes/"+id+"/approve", nil)
	id2 := c.put(202, c.admin, "main", map[string]string{"DB": "3"})["id"].(string)
	c.expect(200, c.owner, "POST", c.p+"/changes/"+id2+"/approve", nil)
	waiting := c.put(202, c.admin, "main", map[string]string{"DB": "4"})["id"].(string)

	body := map[string]any{"env": "main", "key": "DB"}
	c.expect(403, c.admin, "POST", c.p+"/secrets/forget", body)
	c.expect(200, c.owner, "POST", c.p+"/secrets/forget", body)
	// the request that brought the leaked value doesn't keep it either; one that still waits is left alone
	view := c.expect(200, c.admin, "GET", c.p+"/changes/"+id, nil)
	if s := view["set"].(map[string]any); s["DB"] != nil || s["OTHER"] != "stays" {
		t.Fatal(view)
	}
	if s := c.expect(200, c.admin, "GET", c.p+"/changes/"+waiting, nil)["set"].(map[string]any); s["DB"] != "4" {
		t.Fatal(s)
	}
	c.expect(200, c.owner, "PATCH", c.p+"/envs/stage", map[string]any{"read_role": "owner", "write_role": "owner"})
	c.expect(403, c.admin, "POST", c.p+"/secrets/forget", map[string]any{"env": "stage", "key": "DB"})
}

// Everything in use within the last history_days days stays, so going back that far is exact. Older values are gone,
// also from decided change requests and from the trash. The newest version of a variable is never touched.
func TestHistoryRetention(t *testing.T) {
	c := newTeam(t)
	a := appOf(c.tc)
	const day, days = 86400, 40
	rnd := rand.New(rand.NewSource(7))
	past, live, last := map[int]map[string]string{}, map[string]string{}, 0
	for d := days; d >= 0; d-- { // one change a day, the newest today
		k := []string{"A", "B", "C", "D"}[rnd.Intn(4)]
		if _, ok := live[k]; ok && rnd.Intn(3) == 0 {
			c.expect(200, c.owner, "PUT", c.p+"/secrets", map[string]any{"env": "dev", "delete": []string{k}})
			delete(live, k)
		} else {
			live[k] = fmt.Sprint("day", d)
			c.put(200, c.owner, "dev", map[string]string{k: live[k]})
		}
		c.sql(`UPDATE secret_versions SET at=? WHERE id>?`, now()-int64(d)*day-60, last)
		last = c.count(`SELECT MAX(id) FROM secret_versions`)
		past[d] = maps.Clone(live)
	}
	c.expect(200, c.owner, "PATCH", c.p+"/envs/stage", map[string]any{"approval": true})
	var ids []string
	for range 2 {
		id := c.put(202, c.owner, "stage", map[string]string{"X": "1"})["id"].(string)
		c.expect(200, c.admin, "POST", c.p+"/changes/"+id+"/approve", nil)
		ids = append(ids, id)
	}
	c.sql(`UPDATE change_requests SET reviewed_at=reviewed_at-20*86400 WHERE id=?`, ids[0])

	before := c.count(`SELECT COUNT(*) FROM secret_versions`)
	a.emptyTrash()
	if c.count(`SELECT COUNT(*) FROM secret_versions`) != before {
		t.Fatal("something was removed although nobody asked for it")
	}
	newest := c.count(`SELECT SUM(id) FROM secret_versions v WHERE version=(SELECT MAX(version) FROM secret_versions x WHERE x.env_id=v.env_id AND x.service_id=v.service_id AND x.key=v.key)`)
	c.policy(map[string]any{"history_days": 10})
	a.emptyTrash()
	last = c.count(`SELECT MAX(id) FROM secret_versions`)
	after := c.count(`SELECT COUNT(*) FROM secret_versions`)
	if after >= before || after > 4+11+2 {
		t.Fatal("old values are still there", before, after)
	}
	if c.count(`SELECT SUM(id) FROM secret_versions v WHERE version=(SELECT MAX(version) FROM secret_versions x WHERE x.env_id=v.env_id AND x.service_id=v.service_id AND x.key=v.key)`) != newest {
		t.Fatal("a newest version was removed")
	}
	if !maps.Equal(c.stored("dev", ""), live) {
		t.Fatal("live values changed")
	}
	for d := 9; d >= 0; d-- {
		r := c.back(200, c.owner, "dev", "", now()-int64(d)*day, true)
		if len(names(r, "unknown")) != 0 {
			t.Fatal(d, r)
		}
		c.back(200, c.owner, "dev", "", now()-int64(d)*day, false)
		if !maps.Equal(c.stored("dev", ""), past[d]) {
			t.Fatal(d, c.stored("dev", ""), past[d])
		}
		c.sql(`DELETE FROM secret_versions WHERE id>?`, last) // forget this visit to the past again
		c.sql(`DELETE FROM secrets WHERE env_id=(SELECT env_id FROM secret_versions WHERE key='A' LIMIT 1)`)
	}
	if v := c.expect(200, c.owner, "GET", c.p+"/changes/"+ids[0], nil); len(v["set"].(map[string]any)) != 0 || v["values_removed"] != true {
		t.Fatal("an old request still has its values", v)
	}
	if v := c.expect(200, c.owner, "GET", c.p+"/changes/"+ids[1], nil); v["set"].(map[string]any)["X"] != "1" || v["values_removed"] != false {
		t.Fatal(v)
	}

	// what is in the trash gets no older than the rest
	c.expect(201, c.owner, "POST", c.org+"/projects", map[string]any{"name": "q"})
	for _, v := range []string{"1", "2"} {
		c.expect(200, c.owner, "PUT", c.org+"/projects/q/secrets", map[string]any{"env": "dev", "set": map[string]string{"INTRASH": v}})
	}
	c.expect(200, c.owner, "DELETE", c.org+"/projects/q", nil)
	c.sql(`UPDATE secret_versions SET at=at-11*86400 WHERE key='INTRASH'`)
	a.emptyTrash()
	if n := c.count(`SELECT COUNT(*) FROM secret_versions WHERE key='INTRASH'`); n != 1 {
		t.Fatal(n)
	}
}
