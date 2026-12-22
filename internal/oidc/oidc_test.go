package oidc_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/brittytino/envx/internal/oidc"
	"github.com/brittytino/envx/internal/oidc/oidctest"
)

var ctx = context.Background()

func TestVerify(t *testing.T) {
	p := oidctest.New(t)
	c := oidc.New(http.DefaultClient)
	now := time.Now().Unix()
	with := func(kv ...any) map[string]any {
		m := map[string]any{"aud": "me", "sub": "u1"}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	good := p.Token(with())
	part := strings.Split(good, ".")
	other := strings.Split(p.Token(with("sub", "u2")), ".")
	for name, x := range map[string]struct{ tok, want string }{
		"good":                     {good, ""},
		"ES256":                    {p.TokenWith("ES256", "ec", with()), ""},
		"list of one":              {p.Token(with("aud", []string{"me"})), ""},
		"several with azp":         {p.Token(with("aud", []string{"x", "me"}, "azp", "me")), ""},
		"just expired":             {p.Token(with("exp", now-30)), ""},
		"clock a bit ahead":        {p.Token(with("nbf", now+30, "iat", now+30)), ""},
		"no key id, one candidate": {p.TokenWith("RS256", "", with()), ""},

		"wrong audience":            {p.Token(with("aud", "you")), "made for you"},
		"no audience":               {p.Token(with("aud", nil)), "made for nobody"},
		"several without azp":       {p.Token(with("aud", []string{"x", "me"})), "several services"},
		"several for another party": {p.Token(with("aud", []string{"x", "me"}, "azp", "x")), "several services"},
		"wrong issuer":              {p.Token(with("iss", "https://evil.example")), "comes from https://evil.example"},
		"issuer with a slash":       {p.Token(with("iss", p.URL+"/")), "comes from"},
		"expired":                   {p.Token(with("exp", now-90)), "expired"},
		"no end":                    {p.Token(with("exp", nil)), "no end date"},
		"end as text":               {p.Token(with("exp", "9999999999")), "no end date"},
		"not yet":                   {p.Token(with("nbf", now+90)), "not valid yet"},
		"made in the future":        {p.Token(with("iat", now+90)), "not valid yet"},
		"no start":                  {p.Token(with("iat", nil)), "when it was made"},
		"alg none":                  {p.TokenWith("none", "one", with()), `signed with "none"`},
		"alg None":                  {p.TokenWith("None", "one", with()), "signed with"},
		"alg missing":               {p.TokenWith("", "one", with()), "signed with"},
		"HS256 with the public key": {p.TokenWith("HS256", "one", with()), `signed with "HS256"`},
		"RS256 for the EC key":      {p.TokenWith("RS256", "ec", with()), "doesn't publish"},
		"ES256 for the RSA key":     {p.TokenWith("ES256", "one", with()), "doesn't publish"},
		"unknown key":               {p.TokenWith("RS256", "nope", with()), "doesn't publish"},
		"another token's body":      {part[0] + "." + other[1] + "." + part[2], "signature"},
		"no signature":              {part[0] + "." + part[1] + ".", "signature"},
		"padding":                   {good + "=", "not an identity token"},
		"garbage":                   {"a.b.c", "not an identity token"},
		"empty":                     {"", "not an identity token"},
		"too large":                 {p.Token(with("x", strings.Repeat("a", 40000))), "too large"},
	} {
		_, err := c.Verify(ctx, p.URL, x.tok, "me")
		if x.want == "" && err != nil {
			t.Errorf("%s: %v", name, err)
		}
		var r oidc.Refusal
		if x.want != "" && (err == nil || !strings.Contains(err.Error(), x.want) || !errors.As(err, &r)) {
			t.Errorf("%s: got %v, want %q", name, err, x.want)
		}
	}
	if _, err := c.Verify(ctx, p.URL, p.Token(with("aud", "")), ""); err == nil {
		t.Error("an empty audience matched")
	}
	// names of claims are compared exactly, unlike encoding/json does for structs
	if cl, _ := c.Verify(ctx, p.URL, p.Token(with("EMAIL", "x")), "me"); cl.String("email") != "" || cl.String("EMAIL") != "x" {
		t.Error("claim names")
	}
}

func TestKeyRotation(t *testing.T) {
	p := oidctest.New(t)
	c := oidc.New(http.DefaultClient)
	at := time.Now()
	c.Now = func() time.Time { return at }
	ok := func(want bool, tok string) {
		t.Helper()
		if _, err := c.Verify(ctx, p.URL, tok, "me"); (err == nil) != want {
			t.Fatal(err)
		}
	}
	tok := func(kid string) string {
		return p.TokenWith("RS256", kid, map[string]any{"aud": "me", "exp": at.Unix() + 300})
	}
	ok(true, tok("one"))
	ok(true, tok("one"))
	if p.Fetched() != 1 {
		t.Fatal("keys aren't remembered", p.Fetched())
	}
	p.Rotate()
	at = at.Add(30 * time.Second)
	for range 5 {
		ok(false, tok("two")) // we just looked
	}
	if p.Fetched() != 1 {
		t.Fatal("anybody can make envx ask the provider again and again", p.Fetched())
	}
	at = at.Add(time.Minute)
	ok(true, tok("two"))
	ok(false, tok("one")) // the old key is gone
	if p.Fetched() != 2 {
		t.Fatal(p.Fetched())
	}
	// the provider is down: known keys go on working, but not forever
	p.Down(true)
	at = at.Add(3 * time.Hour)
	ok(true, tok("two"))
	ok(true, tok("two"))
	if p.Fetched() != 3 {
		t.Fatal(p.Fetched())
	}
	at = at.Add(24 * time.Hour)
	ok(false, tok("two"))
	at = at.Add(2 * time.Minute)
	p.Down(false)
	ok(true, tok("two"))
	// somebody who hangs up while envx asks doesn't spoil the answer for the others
	at = at.Add(2 * time.Minute)
	gone, cancel := context.WithCancel(ctx)
	cancel()
	p.Publish("three", nil)
	n := p.Fetched()
	c.Verify(gone, p.URL, tok("three"), "me")
	if p.Fetched() != n+1 {
		t.Fatal("the refresh stopped with the caller")
	}
}

func TestDiscovery(t *testing.T) {
	p := oidctest.New(t)
	c := oidc.New(http.DefaultClient)
	try := func(doc map[string]any, want string) {
		t.Helper()
		p.Document(doc)
		_, err := c.Discover(ctx, p.URL)
		if (want == "" && err != nil) || (want != "" && (err == nil || !strings.Contains(err.Error(), want))) {
			t.Fatalf("%v: %v", doc, err)
		}
	}
	try(nil, "")
	try(map[string]any{"issuer": p.URL + "/"}, "") // Auth0 and authentik end with a slash
	if _, err := c.Verify(ctx, p.URL, p.Token(map[string]any{"aud": "me"}), "me"); err == nil {
		t.Fatal("tokens must carry exactly the name the provider publishes")
	}
	if _, err := c.Verify(ctx, p.URL, p.Token(map[string]any{"aud": "me", "iss": p.URL + "/"}), "me"); err != nil {
		t.Fatal(err)
	}
	try(map[string]any{"issuer": "https://other.example"}, "calls itself")
	try(map[string]any{"issuer": "https://login.microsoftonline.com/{tenantid}/v2.0"}, "tenant id")
	try(map[string]any{"issuer": nil}, "doesn't look like")
	try(map[string]any{"jwks_uri": nil}, "jwks_uri")
	try(map[string]any{"jwks_uri": "http://keys.example"}, "jwks_uri")
	try(map[string]any{"token_endpoint": "ftp://x"}, "token_endpoint")

	redirect := httptest.NewServer(http.RedirectHandler(p.URL+"/.well-known/openid-configuration", 302))
	defer redirect.Close()
	if _, err := c.Discover(ctx, redirect.URL); err == nil || !strings.Contains(err.Error(), "302") {
		t.Fatal("followed a redirect", err)
	}
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(make([]byte, 2<<20)) }))
	defer big.Close()
	if _, err := c.Discover(ctx, big.URL); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "login.example.com", "http://login.example.com", "http://10.0.0.1", "file:///etc/passwd", "https://u:p@x.io", "https://x.io/#a", "https://x.io/a|b", "https://"} {
		if oidc.CheckURL(bad) == nil {
			t.Error("accepted", bad)
		}
	}
}

func TestTokenID(t *testing.T) {
	p := oidctest.New(t)
	a := p.Token(map[string]any{"jti": nil})
	if id := oidc.ID(a); !strings.HasPrefix(id, "sha256:") || oidc.ID(a[:strings.LastIndex(a, ".")+1]) != id {
		t.Fatal("the signature must not be part of the name of a token")
	}
	if oidc.ID(p.Token(map[string]any{"jti": "7"})) != "jti:7" {
		t.Fatal("jti")
	}
}
