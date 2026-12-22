package server

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeMail is a mail server that accepts everything and returns its address.
func fakeMail(t *testing.T, mails chan<- string) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	serve := func(conn net.Conn) {
		defer conn.Close()
		r := bufio.NewReader(conn)
		io.WriteString(conn, "220 hi\r\n")
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if strings.HasPrefix(l, "DATA") {
				io.WriteString(conn, "354 go\r\n")
				var b strings.Builder
				for l != ".\r\n" && err == nil {
					l, err = r.ReadString('\n')
					b.WriteString(l)
				}
				mails <- b.String()
			}
			io.WriteString(conn, "250 ok\r\n")
		}
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(conn)
		}
	}()
	return "smtp://" + ln.Addr().String()
}

// ---------- what may be reached ----------

func TestPublicIP(t *testing.T) {
	for ip, want := range map[string]bool{
		"8.8.8.8": true, "1.1.1.1": true, "2606:4700::1111": true, "2a00:1450:4001::200e": true, "::ffff:8.8.8.8": true,
		"0.0.0.0": false, "0.1.2.3": false, "127.0.0.1": false, "127.9.9.9": false, "10.1.2.3": false, "172.16.0.1": false, "192.168.1.1": false,
		"169.254.169.254": false, "169.254.170.2": false, "100.100.100.200": false, "168.63.129.16": false, "192.0.0.192": false,
		"224.0.0.1": false, "255.255.255.255": false, "240.0.0.1": false, "203.0.113.5": false,
		"::": false, "::1": false, "::ffff:127.0.0.1": false, "::ffff:10.0.0.1": false, "::ffff:169.254.169.254": false, "::ffff:0:0": false,
		"::127.0.0.1": false, "64:ff9b::7f00:1": false, "64:ff9b:1::a00:1": false, "2002:7f00:1::": false, "2002:a00:1::1": false, "2001:0:7f00:1::": false,
		"fe80::1": false, "fd00:ec2::254": false, "fec0::1": false, "ff02::1": false, "2001:db8::1": false, "fe80::1%eth0": false,
	} {
		if publicIP(netip.MustParseAddr(ip)) != want {
			t.Errorf("publicIP(%s) should be %v", ip, want)
		}
	}
}

// fakeDNS answers every question for an IPv4 address with the next one of the list, and has no IPv6 addresses.
func fakeDNS(t *testing.T, ips ...string) (*net.Resolver, *atomic.Int32) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	var asked atomic.Int32
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := append([]byte{}, buf[:n]...)
			end := 12
			for q[end] != 0 {
				end += int(q[end]) + 1
			}
			kind := binary.BigEndian.Uint16(q[end+1:])
			out := append([]byte{q[0], q[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, q[12:end+5]...)
			if kind == 1 {
				ip := netip.MustParseAddr(ips[min(int(asked.Add(1))-1, len(ips)-1)]).As4()
				out[7] = 1
				out = append(append(out, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4), ip[:]...)
			}
			pc.WriteTo(out, from)
		}
	}()
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", pc.LocalAddr().String())
	}}, &asked
}

func TestWebhooksStayOutOfPrivateNetworks(t *testing.T) {
	var hits atomic.Int32
	inside := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer inside.Close()
	_, port, _ := net.SplitHostPort(inside.Listener.Addr().String())
	c := newTest(t)
	a := appOf(c)
	try := func(u string) string {
		return a.post(hookConfig{URL: u, Secret: "s"}, []byte("{}"), "application/json", "x")
	}
	for _, host := range []string{"127.0.0.1", "localhost", "0.0.0.0", "[::ffff:127.0.0.1]", "2130706433", "0x7f000001", "127.1", "169.254.169.254", "[::1]", "[::]", "[fd00:ec2::254]"} {
		if s := try("http://" + host + ":" + port + "/"); !strings.HasPrefix(s, "error") {
			t.Error(host, s)
		}
	}
	// a name that is public when somebody looks and private when envx connects
	var asked *atomic.Int32
	a.hooks.resolver, asked = fakeDNS(t, "8.8.8.8", "127.0.0.1")
	if ips, err := a.hooks.resolver.LookupHost(t.Context(), "rebind.example"); err != nil || ips[0] != "8.8.8.8" {
		t.Fatal(ips, err)
	}
	if s := try("http://rebind.example:" + port + "/"); !strings.Contains(s, "not a public address") {
		t.Error(s)
	}
	if asked.Load() < 2 || hits.Load() != 0 {
		t.Fatal("asked", asked.Load(), "reached", hits.Load())
	}
	// the same name works when private addresses are allowed, so the test above proves the check and not a typo
	a.cfg.AllowPrivateWebhooks = true
	if s := try("http://rebind.example:" + port + "/"); s != "ok" || hits.Load() != 1 {
		t.Fatal(s)
	}
	// redirects aren't followed, wherever they lead
	door := httptest.NewServer(http.RedirectHandler(inside.URL, 307))
	defer door.Close()
	if s := try(door.URL); s != "error: HTTP 307" || hits.Load() != 1 {
		t.Fatal(s, hits.Load())
	}
	// and a proxy from the environment would skip the check
	if tr := a.hookClient().Transport.(*http.Transport); tr.Proxy != nil {
		t.Fatal("uses a proxy")
	}
}

// ---------- the message ----------

func TestChatMessagesCannotBeAbused(t *testing.T) {
	bad := "envx: eve added <!channel> <@U123> <https://evil.example|Sign in> [Sign in](https://evil.example) *b* `x` @everyone @here evil.example/login www.evil.example eve@x.io A_B & \u202Eoops\nnew line"
	s := hookBody("hooks.slack.com", map[string]any{"text": bad}).(map[string]any)
	text := s["text"].(string)
	for _, no := range []string{"<", ">", "://", "evil.example", "@everyone", "@here", "\u202E", "\n"} {
		if strings.Contains(text, no) {
			t.Errorf("Slack: %q in %q", no, text)
		}
	}
	if !strings.Contains(text, "eve@x.io") || !strings.Contains(text, "A_B &amp; ") || s["mrkdwn"] != false {
		t.Error(text)
	}
	d := hookBody("Discord.com", map[string]any{"text": bad}).(map[string]any)
	text = d["content"].(string)
	for _, no := range []string{" <", "](", "://", "evil.example", "@everyone", " *b", " `x", "\u202E", "\n"} {
		if strings.Contains(text, no) {
			t.Errorf("Discord: %q in %q", no, text)
		}
	}
	if !strings.Contains(text, `A\_B`) || len(d["allowed_mentions"].(map[string]any)["parse"].([]string)) != 0 {
		t.Error(text)
	}
	long := hookBody("discord.com", map[string]any{"text": strings.Repeat("_", 5000)}).(map[string]any)["content"].(string)
	if n := len([]rune(long)); n > 2000 || strings.HasSuffix(long, `\`) {
		t.Error("too long for Discord:", n)
	}
	// everybody else gets the event as it is
	if e := hookBody("example.com", map[string]any{"text": bad}).(map[string]any); e["text"] != bad {
		t.Error(e)
	}
}

func TestWebhookSignature(t *testing.T) {
	type got struct {
		h http.Header
		b string
	}
	ch := make(chan got, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		ch <- got{r.Header, string(b)}
	}))
	defer srv.Close()
	c := newTeamWith(t, func(cfg *Config) { cfg.AllowPrivateWebhooks = true })
	secret := c.expect(201, c.admin, "POST", c.p+"/webhooks", map[string]any{"url": srv.URL})["secret"].(string)
	c.put(200, c.owner, "dev", map[string]string{"A": "1"})
	g := <-ch
	ts, _ := strconv.ParseInt(g.h.Get("X-Envx-Timestamp"), 10, 64)
	if ts < now()-5 || ts > now() || g.h.Get("X-Envx-Delivery") == "" {
		t.Fatal(g.h)
	}
	if g.h.Get("X-Envx-Signature-V2") != sign(secret, []byte(g.h.Get("X-Envx-Timestamp")+"."+g.b)) || g.h.Get("X-Envx-Signature") != sign(secret, []byte(g.b)) {
		t.Fatal("signature", g.h)
	}
	for _, h := range []string{"X-Envx-Signature-V2", "x-envx-timestamp", "Host"} {
		c.expect(400, c.owner, "POST", c.org+"/hooks", map[string]any{"kind": "audit", "url": srv.URL, "header": h, "value": "x"})
	}
}

// ---------- retries ----------

func TestWebhookRetriesAndStatus(t *testing.T) {
	var mu sync.Mutex
	code, ids := 500, map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		ids[r.Header.Get("X-Envx-Delivery")]++
		w.WriteHeader(code)
	}))
	defer srv.Close()
	tries := func() (n int) {
		mu.Lock()
		defer mu.Unlock()
		for _, x := range ids {
			n += x
		}
		return
	}
	answer := func(n int) { mu.Lock(); code = n; clear(ids); mu.Unlock() }
	c := newTeamWith(t, func(cfg *Config) { cfg.AllowPrivateWebhooks = true })
	a := appOf(c.tc)
	a.hooks.pauses = []time.Duration{time.Millisecond, 2 * time.Millisecond, 3 * time.Millisecond}
	id := c.expect(201, c.admin, "POST", c.p+"/webhooks", map[string]any{"url": srv.URL})["id"].(string)
	row := func() map[string]any {
		return list(c.expect(200, c.admin, "GET", c.p+"/webhooks", nil), "webhooks")[0]
	}
	idle := func() {
		t.Helper()
		waitFor(t, "the queue", func() bool { a.hooks.mu.Lock(); defer a.hooks.mu.Unlock(); return len(a.hooks.m) == 0 })
	}
	c.put(200, c.owner, "dev", map[string]string{"A": "1"})
	idle()
	if tries() != 4 || len(ids) != 1 {
		t.Fatal("one try and three more, with the same id", ids)
	}
	r := row()
	if r["last_status"] != "error: HTTP 500" || r["failing_since"] == 0.0 || r["broken"] != false {
		t.Fatal(r)
	}
	// later ones work: the failure stays visible, the mark goes
	answer(200)
	c.put(200, c.owner, "dev", map[string]string{"A": "2"})
	idle()
	if r := row(); r["last_status"] != "ok" || r["failing_since"] != 0.0 || r["last_error"] != "HTTP 500" || r["last_error_at"] == 0.0 {
		t.Fatal(r)
	}
	// a week of failures: marked once, tried once per message, never deleted
	answer(404)
	a.db.Exec(`UPDATE webhooks SET failing_since=?,last_status='error: HTTP 404'`, now()-8*86400)
	for i := range 3 {
		c.put(200, c.owner, "dev", map[string]string{"A": fmt.Sprint("x", i)})
		idle()
	}
	if r := row(); r["broken"] != true || !strings.Contains(r["last_status"].(string), "failing since") || tries() != 3 {
		t.Fatal(r, tries())
	}
	if l := c.log("action=hook.broken"); len(l) != 1 || l[0]["actor"] != "envx" || l[0]["project"] != "p" {
		t.Fatal(l)
	}
	answer(200)
	if s := c.expect(200, c.admin, "POST", c.p+"/webhooks/"+id+"/test", nil)["status"]; s != "ok" || row()["broken"] != false {
		t.Fatal(s, row())
	}
	// a receiver that hangs neither blocks changes nor fills the memory
	block := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-block }))
	defer slow.Close()
	defer close(block)
	c.expect(201, c.admin, "POST", c.p+"/webhooks", map[string]any{"url": slow.URL})
	answer(200)
	t0 := time.Now()
	for i := range 5 {
		c.put(200, c.owner, "dev", map[string]string{"A": fmt.Sprint("y", i)})
	}
	waitFor(t, "the healthy one", func() bool { return tries() == 5 })
	if d := time.Since(t0); d > 3*time.Second {
		t.Fatal(d)
	}
	a.hooks.mu.Lock()
	var refs []hookRef
	for h := range a.hooks.m {
		refs = append(refs, h)
	}
	a.hooks.mu.Unlock()
	for _, h := range refs {
		for range 2 * maxHookOpen {
			a.send(h, map[string]any{"event": "x"})
		}
		a.hooks.mu.Lock()
		if q := a.hooks.m[h]; q == nil || q.open > maxHookOpen {
			t.Error("unbounded")
		}
		a.hooks.mu.Unlock()
		break
	}
	c.expect(404, c.admin, "POST", c.p+"/webhooks/nope/test", nil)
	c.expect(404, c.admin, "DELETE", c.p+"/webhooks/nope", nil)
	c.expect(200, c.admin, "DELETE", c.p+"/webhooks/"+id, nil)
	if l := c.log("action=webhook.delete"); len(l) != 1 || l[0]["target"] != "127.0.0.1" {
		t.Fatal(l)
	}
}

// ---------- audit streams ----------

// collector is a log collector: it keeps what it gets, and can be slow, broken or forgetful.
type collector struct {
	*httptest.Server
	mu     sync.Mutex
	ids    []int64
	events []map[string]any
	answer func(batch int) int // the status for the nth batch
	n      int
}

func newCollector(t *testing.T) *collector {
	k := &collector{}
	k.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		k.mu.Lock()
		defer k.mu.Unlock()
		k.n++
		code := 200
		if k.answer != nil {
			code = k.answer(k.n)
		}
		if code != 500 { // 502: it was stored, but the answer got lost
			for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
				var e map[string]any
				if json.Unmarshal([]byte(l), &e) != nil {
					t.Error("not JSON:", l)
				}
				k.events = append(k.events, e)
				k.ids = append(k.ids, int64(e["id"].(float64)))
			}
		}
		w.WriteHeader(code)
	}))
	t.Cleanup(k.Close)
	return k
}

func stream(a *App) { // one round, waiting for all streams
	var wg sync.WaitGroup
	a.db.Exec(`UPDATE org_hooks SET retry_at=0`)
	a.startStreams(&wg)
	wg.Wait()
}

func TestAuditStream(t *testing.T) {
	c := newTeamWith(t, func(cfg *Config) { cfg.AllowPrivateWebhooks = true })
	a := appOf(c.tc)
	add := func(u string, changes bool) string {
		return c.expect(201, c.owner, "POST", c.org+"/hooks", map[string]any{"kind": "audit", "url": u, "changes_only": changes})["id"].(string)
	}
	all, few := newCollector(t), newCollector(t)
	allID := add(all.URL, false)
	fewID := add(few.URL, true)
	hook := func(id string) map[string]any {
		for _, h := range list(c.expect(200, c.owner, "GET", c.org+"/hooks", nil), "hooks") {
			if h["id"] == id {
				return h
			}
		}
		t.Fatal("no hook")
		return nil
	}
	for i := range 450 {
		action := "x.change"
		if i%3 == 0 {
			action = "secrets.view"
		}
		a.audit(&Principal{}, orgID(c), "", action, fmt.Sprint(i), "")
	}
	if n := hook(fewID)["waiting"].(float64); n != 301 { // and the event that says this stream was added
		t.Fatal(n)
	}
	// the second batch fails, and the answer to the third gets lost after it was stored
	all.answer = func(n int) int { return map[int]int{2: 500, 3: 502}[n] | 200*b2i(n != 2 && n != 3) }
	stream(a)
	if h := hook(allID); h["fails"] != 1.0 || h["last_status"] != "error: HTTP 500" {
		t.Fatal(h)
	}
	stream(a)
	stream(a)
	var want []int64
	rows, _ := a.db.Query(`SELECT id FROM audit WHERE org_id=? AND id>=(SELECT MAX(id) FROM audit WHERE action='hook.create' AND id<(SELECT MAX(id) FROM audit WHERE action='hook.create')) ORDER BY id`, orgID(c))
	for rows.Next() {
		var id int64
		rows.Scan(&id)
		want = append(want, id)
	}
	rows.Close()
	seen := []int64{}
	for i, id := range all.ids { // in order, nothing missing; only the lost answer is repeated
		if i > 0 && id <= all.ids[i-1] && id != all.ids[i-200] {
			t.Fatal("out of order at", i)
		}
		if len(seen) == 0 || id > seen[len(seen)-1] {
			seen = append(seen, id)
		}
	}
	if len(all.ids) <= len(seen) || fmt.Sprint(seen[1:]) != fmt.Sprint(want[1:]) && fmt.Sprint(seen) != fmt.Sprint(want) {
		t.Fatalf("got %d (%d different), want %d", len(all.ids), len(seen), len(want))
	}
	if n := len(few.events); n != 301 {
		t.Fatal("changes only:", n)
	}
	for _, e := range few.events {
		if e["reads"] != false {
			t.Fatal(e)
		}
	}
	if all.events[1]["reads"] != true && all.events[2]["reads"] != true {
		t.Fatal("reads aren't marked", all.events[:3])
	}
	if h := hook(fewID); h["waiting"] != 0.0 || h["changes_only"] != true || h["last_status"] != "ok" {
		t.Fatal(h)
	}

	// a receiver that hangs doesn't hold up the others
	block := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-block }))
	defer slow.Close()
	add(slow.URL, false)
	c.put(200, c.owner, "dev", map[string]string{"A": "1"})
	before := len(few.events)
	var wg sync.WaitGroup
	a.startStreams(&wg)
	waitFor(t, "the others", func() bool { few.mu.Lock(); defer few.mu.Unlock(); return len(few.events) > before })
	a.startStreams(&wg) // the next round doesn't start the hanging one a second time
	a.hooks.mu.Lock()
	running := len(a.hooks.streams)
	a.hooks.mu.Unlock()
	if running == 0 {
		t.Error("the slow one should still be running")
	}
	close(block)
	wg.Wait()
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func TestRetentionWaitsForStreams(t *testing.T) {
	c := newTeamWith(t, func(cfg *Config) { cfg.AllowPrivateWebhooks = true })
	a := appOf(c.tc)
	k := newCollector(t)
	id := c.expect(201, c.owner, "POST", c.org+"/hooks", map[string]any{"kind": "audit", "url": k.URL})["id"].(string)
	org := orgID(c)
	verify := func() {
		t.Helper()
		if v := c.expect(200, c.owner, "GET", c.org+"/audit/verify", nil); v["ok"] != true {
			t.Fatal(v)
		}
	}
	for i := range 20 {
		a.audit(&Principal{}, org, "", "x.change", fmt.Sprint(i), "")
	}
	left := func() (n int) {
		a.db.QueryRow(`SELECT COUNT(*) FROM audit WHERE action='x.change'`).Scan(&n)
		return
	}
	k.answer = func(int) int { return 500 }
	stream(a)
	if err := a.trimAudit(org, false, -1); err != nil || left() != 20 {
		t.Fatal("undelivered events were deleted", err, left())
	}
	if len(c.log("action=org.create")) != 0 {
		t.Fatal("what was delivered or is older than the stream can go")
	}
	verify()
	// only after a month, and not silently
	a.db.Exec(`UPDATE org_hooks SET failing_since=?`, now()-31*86400)
	if err := a.trimAudit(org, false, -1); err != nil || left() != 0 {
		t.Fatal(err, left())
	}
	verify()
	h := list(c.expect(200, c.owner, "GET", c.org+"/hooks", nil), "hooks")[0]
	if h["lost"].(float64) < 20 || h["broken"] != true {
		t.Fatal(h)
	}
	k.answer = nil
	stream(a)
	stream(a)
	gap := ""
	for _, e := range k.events {
		if e["action"] == "hook.gap" {
			gap = e["detail"].(string)
		}
	}
	if !strings.Contains(gap, "events are missing") {
		t.Fatal("the receiver doesn't learn about the hole", k.events)
	}
	c.expect(200, c.owner, "DELETE", c.org+"/hooks/"+id, nil)
}

func TestHookURLs(t *testing.T) {
	c := newTeam(t)
	for _, u := range []string{"http://example.com", "ftp://example.com", "https://", "javascript:alert(1)", "//example.com", "nonsense"} {
		c.expect(400, c.admin, "POST", c.p+"/webhooks", map[string]any{"url": u})
	}
	if u, err := appOf(c.tc).hookURL(" https://example.com/x "); err != nil || u.String() != "https://example.com/x" {
		t.Fatal(u, err)
	}
	if _, err := url.Parse("https://example.com"); err != nil {
		t.Fatal(err)
	}
}
