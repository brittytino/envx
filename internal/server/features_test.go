package server

import (
	"bufio"
	b32 "encoding/base32"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func project(t *testing.T, c *tc, tok string) string {
	b := "/api/orgs/" + firstOrg(t, c, tok) + "/projects"
	c.expect(201, tok, "POST", b, map[string]any{"name": "p"})
	return b + "/p"
}

func TestEnvAccessChangeIsSaved(t *testing.T) {
	c := newTest(t)
	a := c.signup("a@x.io", "")
	b := project(t, c, a)
	c.expect(200, a, "PATCH", b+"/envs/development", map[string]any{"read_role": "admin", "write_role": "owner"})
	for _, e := range c.expect(200, a, "GET", b, nil)["envs"].([]any) {
		m := e.(map[string]any)
		if m["slug"] == "dev" && (m["read_role"] != "admin" || m["write_role"] != "owner") {
			t.Fatalf("access change silently ignored: %v", m)
		}
	}
}

func TestExpandRefs(t *testing.T) {
	got := expandRefs(map[string]string{"A": "${B}/x", "B": "b", "LIT": "$${B}", "UNK": "${NOPE}", "C1": "${C2}", "C2": "${C1}", "SHELL": "$B"})
	for k, want := range map[string]string{"A": "b/x", "LIT": "${B}", "UNK": "${NOPE}", "SHELL": "$B"} {
		if got[k] != want {
			t.Errorf("%s = %q, want %q", k, got[k], want)
		}
	}
	bomb := map[string]string{"X0": strings.Repeat("a", 1000)}
	for i := 1; i < 20; i++ {
		bomb["X"+string(rune('0'+i))] = strings.Repeat("${X"+string(rune('0'+i-1))+"}", 20)
	}
	for k, v := range expandRefs(bomb) {
		if len(v) > maxExpanded {
			t.Fatalf("%s expanded to %d bytes", k, len(v))
		}
	}
}

// pull followed by push must not replace a stored reference with its expanded value.
func TestPullPushKeepsReferences(t *testing.T) {
	c := newTest(t)
	a := c.signup("a@x.io", "")
	b := project(t, c, a)
	put := func(set map[string]string) {
		c.expect(200, a, "PUT", b+"/secrets", map[string]any{"env": "development", "set": set})
	}
	put(map[string]string{"HOST": "db", "URL": "pg://${HOST}/x"})
	put(map[string]string{"HOST": "db", "URL": "pg://db/x"})
	put(map[string]string{"HOST": "db2"})
	if u := c.expect(200, a, "GET", b+"/secrets/export?env=development&format=json", nil)["URL"]; u != "pg://db2/x" {
		t.Fatalf("reference was lost: %v", u)
	}
}

func TestApprovals(t *testing.T) {
	c := newTest(t)
	owner := c.signup("a@x.io", "")
	c.expect(201, owner, "POST", "/api/orgs", map[string]any{"name": "Team"})
	join := func(email, role string) string {
		l := c.expect(201, owner, "POST", "/api/orgs/team/invites", map[string]any{"email": email, "role": role})["link"].(string)
		return c.signup(email, l[strings.LastIndex(l, "/")+1:])
	}
	admin, member := join("b@x.io", "admin"), join("m@x.io", "member")
	c.expect(201, owner, "POST", "/api/orgs/team/projects", map[string]any{"name": "p"})
	b := "/api/orgs/team/projects/p"
	c.expect(200, owner, "PATCH", b+"/envs/production", map[string]any{"approval": true})
	id := c.expect(202, owner, "PUT", b+"/secrets", map[string]any{"env": "production", "set": map[string]string{"K": "NEEDLE"}})["id"].(string)
	c.expect(202, owner, "POST", b+"/secrets/import", map[string]any{"env": "production", "content": "Z=1"})
	export := func() map[string]any {
		return c.expect(200, owner, "GET", b+"/secrets/export?env=production&format=json", nil)
	}
	if len(export()) != 0 {
		t.Fatal("unapproved change was applied")
	}
	var blob []byte
	appOf(c).db.QueryRow(`SELECT payload FROM change_requests WHERE id=?`, id).Scan(&blob)
	if len(blob) == 0 || strings.Contains(string(blob), "NEEDLE") {
		t.Fatal("pending value is not encrypted")
	}
	c.expect(403, owner, "POST", b+"/changes/"+id+"/approve", nil)  // own change
	c.expect(403, member, "POST", b+"/changes/"+id+"/approve", nil) // may not write production
	c.expect(403, member, "GET", b+"/changes/"+id, nil)             // nor read it
	c.expect(200, admin, "POST", b+"/changes/"+id+"/approve", nil)
	c.expect(409, admin, "POST", b+"/changes/"+id+"/approve", nil)
	if m := export(); m["K"] != "NEEDLE" || m["Z"] != nil {
		t.Fatalf("after approval: %v", m)
	}
}

func Test2FA(t *testing.T) {
	c := newTest(t)
	a := c.signup("a@x.io", "")
	c.expect(403, a, "POST", "/api/me/2fa/setup", nil) // a terminal token must not be able to lock its owner out
	asBrowser(c, a)
	raw, _ := b32.StdEncoding.WithPadding(b32.NoPadding).DecodeString(c.expect(200, a, "POST", "/api/me/2fa/setup", nil)["secret"].(string))
	login := func(want int, otp string) map[string]any {
		return c.expect(want, "", "POST", "/api/auth/login", map[string]any{"email": "a@x.io", "password": "correct-horse-battery", "client": "cli", "otp": otp})
	}
	login(200, "") // not enabled yet
	code := totpAt(raw, now()/30)
	rec := c.expect(200, a, "POST", "/api/me/2fa/enable", map[string]any{"code": code})["recovery_codes"].([]any)
	if login(401, "")["otp_required"] != true {
		t.Fatal("client is not told that a code is needed")
	}
	login(401, code) // replay of the code used to enable
	login(401, "000")
	next := totpAt(raw, now()/30+1)
	login(200, next)
	login(401, next)
	login(200, strings.ToUpper(rec[0].(string)))
	login(401, rec[0].(string)) // recovery codes are single use
	c.expect(400, a, "POST", "/api/me/2fa/disable", map[string]any{"code": "1"})
	c.expect(200, a, "POST", "/api/me/2fa/disable", map[string]any{"code": rec[1]})
	login(200, "")
}

func TestTOTPVector(t *testing.T) { // RFC 6238 appendix B
	if g := totpAt([]byte("12345678901234567890"), 59/30); g != "287082" {
		t.Fatal(g)
	}
}

func TestSetupCode(t *testing.T) {
	c := newTestWith(t, func(cfg *Config) { cfg.SetupCode = "s3cret" })
	body := map[string]any{"email": "a@x.io", "password": "correct-horse-battery", "client": "cli"}
	c.expect(403, "", "POST", "/api/auth/signup", body)
	if c.expect(200, "", "GET", "/api/config", nil)["setup_code"] != true {
		t.Fatal("UI is not told about the setup code")
	}
	c.signup("a@x.io", "s3cret")
	body["email"], body["invite"] = "b@x.io", "s3cret"
	if code, _ := c.do("", "POST", "/api/auth/signup", body); code < 400 {
		t.Fatal("setup code works more than once")
	}
}

func TestWebhooks(t *testing.T) {
	got := make(chan string, 4)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- r.Header.Get("X-Envx-Signature") + " " + string(b)
	}))
	defer hook.Close()
	c := newTestWith(t, func(cfg *Config) { cfg.AllowPrivateWebhooks = true })
	a := c.signup("a@x.io", "")
	b := project(t, c, a)
	id := c.expect(201, a, "POST", b+"/webhooks", map[string]any{"url": hook.URL + "/PATHSECRET"})["id"].(string)
	c.expect(200, a, "PUT", b+"/secrets", map[string]any{"env": "development", "set": map[string]string{"KEYNAME": "VALUENEEDLE"}})
	m := <-got
	if !strings.HasPrefix(m, "sha256=") || !strings.Contains(m, "KEYNAME") || strings.Contains(m, "VALUENEEDLE") {
		t.Fatalf("payload: %s", m)
	}
	l, _ := json.Marshal(c.expect(200, a, "GET", b+"/webhooks", nil))
	if strings.Contains(string(l), "PATHSECRET") {
		t.Fatal("webhook URL leaked")
	}
	appOf(c).cfg.AllowPrivateWebhooks = false
	if s := c.expect(200, a, "POST", b+"/webhooks/"+id+"/test", nil)["status"].(string); !strings.HasPrefix(s, "error") {
		t.Fatal("private address was reachable: " + s)
	}
	c.expect(400, a, "POST", b+"/webhooks", map[string]any{"url": "http://example.com"})
	for ip, want := range map[string]bool{"169.254.169.254": false, "10.0.0.1": false, "127.0.0.1": false, "::1": false, "::ffff:10.0.0.1": false, "fd00:ec2::254": false, "100.64.0.1": false, "0.0.0.0": false, "8.8.8.8": true} {
		if publicIP(netip.MustParseAddr(ip)) != want {
			t.Errorf("publicIP(%s) should be %v", ip, want)
		}
	}
}

func TestPasswordResetByEmail(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	mails := make(chan string, 4)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			r := bufio.NewReader(conn)
			io.WriteString(conn, "220 hi\r\n")
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					break
				}
				if strings.HasPrefix(l, "DATA") {
					io.WriteString(conn, "354 go\r\n")
					var b strings.Builder
					for l != ".\r\n" {
						l, _ = r.ReadString('\n')
						b.WriteString(l)
					}
					mails <- b.String()
				}
				io.WriteString(conn, "250 ok\r\n")
			}
			conn.Close()
		}
	}()
	c := newTestWith(t, func(cfg *Config) {
		cfg.SMTPURL, cfg.SMTPFrom, cfg.PublicURL = "smtp://"+ln.Addr().String(), "envx@x.io", "https://env.x.io"
	})
	a := c.signup("a@x.io", "")
	c.expect(200, "", "POST", "/api/auth/forgot", map[string]any{"email": "nobody@x.io"}) // same answer as a real account
	c.expect(200, "", "POST", "/api/auth/forgot", map[string]any{"email": "a@x.io"})
	m := <-mails
	i := strings.Index(m, "https://env.x.io/#/reset/")
	if i < 0 {
		t.Fatal(m)
	}
	tok := strings.TrimSpace(strings.SplitN(m[i+len("https://env.x.io/#/reset/"):], "\r\n", 2)[0])
	c.expect(200, "", "POST", "/api/auth/reset", map[string]any{"token": tok, "password": "a-brand-new-password"})
	c.expect(400, "", "POST", "/api/auth/reset", map[string]any{"token": tok, "password": "a-brand-new-password2"})
	c.expect(401, a, "GET", "/api/me", nil) // signed out everywhere
	c.expect(200, "", "POST", "/api/auth/login", map[string]any{"email": "a@x.io", "password": "a-brand-new-password", "client": "cli"})
}

func TestStandardEnvironmentsAndAliases(t *testing.T) {
	c := newTest(t)
	a := c.signup("a@x.io", "")
	b := project(t, c, a)
	got := []string{}
	for _, e := range c.expect(200, a, "GET", b, nil)["envs"].([]any) {
		got = append(got, e.(map[string]any)["slug"].(string))
	}
	if strings.Join(got, " ") != "dev stage main" {
		t.Fatal(got)
	}
	// names used before v0.2 still find the same environment
	c.expect(200, a, "PUT", b+"/secrets", map[string]any{"env": "production", "set": map[string]string{"K": "v"}})
	if c.expect(200, a, "GET", b+"/secrets/export?env=main&format=json", nil)["K"] != "v" {
		t.Fatal("alias points somewhere else")
	}
	c.expect(404, a, "GET", b+"/secrets?env=nope", nil)
}

func TestMembersCanProposeWhereTheyCannotWrite(t *testing.T) {
	c := newTest(t)
	a := c.signup("a@x.io", "")
	c.expect(201, a, "POST", "/api/orgs", map[string]any{"name": "Team"})
	c.expect(201, a, "POST", "/api/orgs/team/projects", map[string]any{"name": "p"})
	b := "/api/orgs/team/projects/p"
	join := func(email, role string) string {
		link := c.expect(201, a, "POST", "/api/orgs/team/invites", map[string]any{"email": email, "role": role})["link"].(string)
		return c.signup(email, link[strings.LastIndex(link, "/")+1:])
	}
	dev, viewer := join("dev@x.io", "member"), join("v@x.io", "viewer")
	c.expect(200, a, "PUT", b+"/secrets", map[string]any{"env": "main", "set": map[string]string{"OLD": "admins-only"}})
	put := map[string]any{"env": "main", "set": map[string]string{"NEW": "from-dev"}}

	c.expect(403, dev, "PUT", b+"/secrets", put)                                // approval off: main stays closed
	c.expect(400, a, "PATCH", b+"/envs/main", map[string]any{"approval": true}) // nobody else could approve
	join("b@x.io", "admin")
	c.expect(200, a, "PATCH", b+"/envs/main", map[string]any{"approval": true})
	c.expect(403, viewer, "PUT", b+"/secrets", put)
	id := c.expect(202, dev, "PUT", b+"/secrets", put)["id"].(string)

	// proposing opens nothing else
	c.expect(403, dev, "GET", b+"/secrets?env=main", nil)
	c.expect(403, dev, "GET", b+"/secrets/export?env=main&format=json", nil)
	c.expect(403, dev, "POST", b+"/secrets/rollback", map[string]any{"env": "main", "key": "OLD", "version": 1})
	c.expect(403, dev, "PUT", b+"/secrets", map[string]any{"env": "main", "replace": true, "set": map[string]string{"X": "1"}})
	// the author sees their own request, cannot approve it, and nobody else without access can
	if s := c.expect(200, dev, "GET", b+"/changes/"+id, nil)["set"].(map[string]any); s["NEW"] != "from-dev" {
		t.Fatal(s)
	}
	c.expect(403, dev, "POST", b+"/changes/"+id+"/approve", nil)
	c.expect(403, viewer, "GET", b+"/changes/"+id, nil)
	if l := c.expect(200, viewer, "GET", b+"/changes", nil)["changes"].([]any); len(l) != 0 {
		t.Fatal("viewer sees a change to main", l)
	}
	other := c.expect(202, a, "PUT", b+"/secrets", map[string]any{"env": "main", "set": map[string]string{"S": "secret"}})["id"].(string)
	c.expect(403, dev, "GET", b+"/changes/"+other, nil)
	c.expect(403, dev, "POST", b+"/changes/"+other+"/approve", nil)

	c.expect(200, a, "POST", b+"/changes/"+id+"/approve", nil)
	if m := c.expect(200, a, "GET", b+"/secrets/export?env=main&format=json", nil); m["NEW"] != "from-dev" || m["OLD"] != "admins-only" {
		t.Fatal(m)
	}
}

// asBrowser turns a test's terminal token into a web session.
func asBrowser(c *tc, tok string) string {
	appOf(c).db.Exec(`UPDATE tokens SET kind='session' WHERE hash=?`, hashToken(tok))
	return tok
}
