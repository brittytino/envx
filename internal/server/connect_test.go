package server

import (
	b32 "encoding/base32"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// visit is a small browser: it keeps the cookies of one person.
type visitor struct {
	t   *testing.T
	c   *tc
	jar map[string]string
}

func (v *visitor) github() string {
	v.t.Helper()
	r := githubLogin(v.t, v.c, "good-code", "")
	v.keep(r)
	return r.Header.Get("Location")
}

func (v *visitor) keep(r *http.Response) {
	for _, ck := range r.Cookies() {
		v.jar[ck.Name] = ck.Value
		if ck.Name == connectCookie && (!ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode) {
			v.t.Fatal("the ticket must stay out of reach of scripts and other sites")
		}
	}
}

func (v *visitor) call(method, path string, in any) (int, map[string]any) {
	v.t.Helper()
	b, _ := json.Marshal(in)
	req, _ := http.NewRequest(method, v.c.ts.URL+path, strings.NewReader(string(b)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "envx")
	for k, s := range v.jar {
		if s != "" {
			req.AddCookie(&http.Cookie{Name: k, Value: s})
		}
	}
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		v.t.Fatal(err)
	}
	defer r.Body.Close()
	v.keep(r)
	out := map[string]any{}
	json.NewDecoder(r.Body).Decode(&out)
	return r.StatusCode, out
}

func TestGitHubConnectsAfterOnePasswordSignIn(t *testing.T) {
	gh := newFakeGitHub(t)
	c := newTestWith(t, func(cfg *Config) {
		cfg.GitHubURL, cfg.GitHubAPI = gh.srv.URL, gh.srv.URL
		cfg.GitHubClientID, cfg.GitHubClientSecret = "cid", "csecret"
	})
	maya := c.signup("maya@acme.com", "")
	leo := c.signup2(maya, "leo@acme.com")
	c.expect(201, maya, "POST", "/api/orgs", map[string]any{"name": "Acme"})
	pw := "correct-horse-battery"
	// Maya uses a private address on GitHub, so nothing there says that she has an account here.
	gh.profile = map[string]any{"id": 77, "login": "maya-gh", "name": "Maya"}
	gh.emails = []map[string]any{{"email": "private@example.com", "verified": true, "primary": true}}

	v := &visitor{t, c, map[string]string{}}
	if to := v.github(); to != "/#/login?connect=1" || v.jar[cookieName] != "" {
		t.Fatalf("unknown GitHub account: %s", to)
	}
	if code, d := v.call("GET", "/api/auth/connect", nil); code != 200 || d["login"] != "maya-gh" || d["email"] != "" || d["invited"] != "" {
		t.Fatalf("connect info: %d %v", code, d)
	}
	if code, _ := (&visitor{t, c, map[string]string{}}).call("GET", "/api/auth/connect", nil); code != 410 {
		t.Fatalf("another browser sees the waiting account: %d", code)
	}
	// A wrong password connects nothing and leaves the ticket for the next try.
	if code, _ := v.call("POST", "/api/auth/login", map[string]any{"email": "maya@acme.com", "password": "wrong", "connect": true}); code != 401 {
		t.Fatalf("wrong password: %d", code)
	}
	// Signing in without asking for it connects nothing either.
	if code, d := v.call("POST", "/api/auth/login", map[string]any{"email": "leo@acme.com", "password": pw}); code != 200 || d["connected"] != nil {
		t.Fatalf("plain sign-in: %d %v", code, d)
	}
	if n := len(c.expect(200, leo, "GET", "/api/me/identities", nil)["identities"].([]any)); n != 0 {
		t.Fatal("GitHub was connected without asking")
	}
	if code, d := v.call("POST", "/api/auth/login", map[string]any{"email": "maya@acme.com", "password": pw, "connect": true}); code != 200 || d["connected"] != "maya-gh" {
		t.Fatalf("connect: %d %v", code, d)
	}
	// From now on GitHub is enough.
	r := githubLogin(t, c, "good-code", "")
	if ck := sessionCookie(r); ck == nil {
		t.Fatalf("GitHub should sign in now: %s", r.Header.Get("Location"))
	} else if _, me := meWithCookie(t, c, ck); me["user"].(map[string]any)["email"] != "maya@acme.com" {
		t.Fatalf("wrong account: %v", me)
	}
	// The ticket works once: a second person on the same computer can sign in, but gets nothing connected.
	if code, d := v.call("POST", "/api/auth/login", map[string]any{"email": "leo@acme.com", "password": pw, "connect": true}); code != 200 || d["connected"] != nil || d["connect_error"] == nil {
		t.Fatalf("used ticket: %d %v", code, d)
	}

	// Somebody with an open invitation is told so, and an address that has an account is filled in.
	c.expect(201, maya, "POST", "/api/orgs/acme/invites", map[string]any{"email": "sam@acme.com"})
	gh.profile = map[string]any{"id": 78, "login": "sam-gh"}
	gh.emails = []map[string]any{{"email": "sam@acme.com", "verified": true, "primary": true}, {"email": "leo@acme.com", "verified": false}}
	s := &visitor{t, c, map[string]string{}}
	s.github()
	if _, d := s.call("GET", "/api/auth/connect", nil); d["invited"] != "Acme" || d["email"] != "" {
		t.Fatalf("invited, and an unconfirmed address says nothing: %v", d)
	}
	gh.emails = []map[string]any{{"email": "leo@acme.com", "verified": true}}
	s.github()
	if _, d := s.call("GET", "/api/auth/connect", nil); d["email"] != "leo@acme.com" {
		t.Fatalf("the known address: %v", d)
	}
}

// An account with two-factor owes its code before GitHub is connected to it.
func TestConnectNeedsTheSecondFactor(t *testing.T) {
	gh := newFakeGitHub(t)
	c := newTestWith(t, func(cfg *Config) {
		cfg.GitHubURL, cfg.GitHubAPI = gh.srv.URL, gh.srv.URL
		cfg.GitHubClientID, cfg.GitHubClientSecret = "cid", "csecret"
	})
	maya := c.signup("maya@acme.com", "")
	asBrowser(c, maya)
	secret, _ := b32.StdEncoding.WithPadding(b32.NoPadding).DecodeString(c.expect(200, maya, "POST", "/api/me/2fa/setup", nil)["secret"].(string))
	first := c.expect(200, maya, "POST", "/api/me/2fa/enable", map[string]any{"code": totpAt(secret, now()/30-1)})["recovery_codes"].([]any)
	gh.profile, gh.emails = map[string]any{"id": 77, "login": "maya-gh"}, []map[string]any{{"email": "maya@acme.com", "verified": true}}
	v := &visitor{t, c, map[string]string{}}
	v.github()
	in := map[string]any{"email": "maya@acme.com", "password": "correct-horse-battery", "connect": true}
	if code, d := v.call("POST", "/api/auth/login", in); code != 401 || d["otp_required"] != true {
		t.Fatalf("no code: %d %v", code, d)
	}
	if n := len(c.expect(200, maya, "GET", "/api/me/identities", nil)["identities"].([]any)); n != 0 {
		t.Fatal("connected before the code")
	}
	in["otp"] = first[0]
	if code, d := v.call("POST", "/api/auth/login", in); code != 200 || d["connected"] != "maya-gh" {
		t.Fatalf("with a code: %d %v", code, d)
	}

	// New recovery codes need a code, and the old ones stop working.
	c.expect(400, maya, "POST", "/api/me/2fa/codes", map[string]any{"code": "000000"})
	fresh := c.expect(200, maya, "POST", "/api/me/2fa/codes", map[string]any{"code": first[1]})["recovery_codes"].([]any)
	if len(fresh) != 8 {
		t.Fatalf("codes: %v", fresh)
	}
	c.expect(400, maya, "POST", "/api/me/2fa/codes", map[string]any{"code": first[2]})
	c.expect(200, maya, "POST", "/api/me/2fa/codes", map[string]any{"code": fresh[0]})
}
