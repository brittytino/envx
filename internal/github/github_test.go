package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func fake(t *testing.T, h http.HandlerFunc) *Client {
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	c := NewClient(s.URL, "tok")
	c.Pause = time.Millisecond
	return c
}

func answer(code int, msg string, header ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		for i := 0; i < len(header); i += 2 {
			w.Header().Set(header[i], header[i+1])
		}
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(map[string]string{"message": msg})
	}
}

func TestRefusalsSayWhatToDo(t *testing.T) {
	ctx := context.Background()
	repo, env := SecretsTarget{Repo: "acme/shop"}, SecretsTarget{Repo: "acme/shop", RepoID: 1, Env: "prod"}
	for _, x := range []struct {
		h    http.HandlerFunc
		st   SecretsTarget
		want []string
		wait time.Duration
	}{
		{answer(403, "Resource not accessible by personal access token"), repo, []string{`"Secrets: Read and write" for acme/shop`, "HTTP 403"}, 0},
		{answer(403, "Resource not accessible by personal access token"), env, []string{`"Environments: Read and write"`, `"prod"`}, 0},
		{answer(404, "Not Found"), repo, []string{"can't find acme/shop", "Secrets: Read and write"}, 0},
		{answer(401, "Bad credentials"), repo, []string{"expired or was revoked", "new token"}, 0},
		{answer(403, "Resource protected by organization SAML enforcement.", "X-GitHub-SSO", "required; url=https://github.com/orgs/acme/sso?authorization_request=x"), repo, []string{"single sign-on", "Configure SSO"}, 0},
		{answer(403, "Although you appear to have the correct authorization credentials, the `acme` organization has an IP allow list enabled"), repo, []string{"address of the envx server"}, 0},
		{answer(403, "slow", "Retry-After", "17"), repo, []string{"slow down"}, 17 * time.Second},
		{answer(429, "slow"), repo, []string{"slow down"}, time.Minute},
		{answer(403, "You have exceeded a secondary rate limit"), repo, []string{"slow down"}, time.Minute},
		{answer(403, "API rate limit exceeded", "X-RateLimit-Remaining", "0", "X-RateLimit-Reset", fmt.Sprint(time.Now().Unix()+600)), repo, []string{"slow down"}, 10 * time.Minute},
		{answer(403, "x", "Retry-After", "99999999"), repo, nil, 2 * time.Hour},
	} {
		c := fake(t, x.h)
		_, err := c.PublicKey(ctx, x.st)
		var e *Error
		if !errors.As(err, &e) {
			t.Fatal(err)
		}
		for _, w := range x.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%q doesn't say %q", err, w)
			}
		}
		if d := e.Wait - x.wait; d > 2*time.Second || d < -2*time.Second {
			t.Errorf("%v: wait %v, want %v", err, e.Wait, x.wait)
		}
		if strings.Contains(err.Error(), "SAML") && (e.SSOURL == "" || strings.Contains(err.Error(), "authorization_request")) {
			t.Error("the link belongs to the token's owner only", e)
		}
	}
	if _, err := fake(t, answer(404, "Not Found")).Repo(ctx, "acme/shop"); !strings.Contains(err.Error(), "the token includes this repository") {
		t.Error(err)
	}
	// a message can't bring its own lines or grow without end
	_, err := fake(t, answer(422, "a\nb"+strings.Repeat("x", 5000))).PublicKey(ctx, repo)
	if strings.Contains(err.Error(), "\n") || len(err.Error()) > 400 {
		t.Error(err)
	}
}

func TestRepeatsOnlyWhatMayHelp(t *testing.T) {
	ctx, n := context.Background(), 0
	codes := []int{502, 503, 200}
	c := fake(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(codes[min(n, 2)])
		n++
		w.Write([]byte("{}"))
	})
	c.Retries = 2
	if err := c.DeleteSecret(ctx, SecretsTarget{Repo: "a/b"}, "X"); err != nil || n != 3 {
		t.Fatal(err, n)
	}
	n, codes = 0, []int{403, 200, 200}
	if err := c.DeleteSecret(ctx, SecretsTarget{Repo: "a/b"}, "X"); err == nil || n != 1 {
		t.Fatal(err, n)
	}
	// nobody there, or too slow
	gone := httptest.NewServer(nil)
	gone.Close()
	c = NewClient(gone.URL, "tok")
	c.Retries, c.Pause = 1, time.Millisecond
	if _, err := c.Repo(ctx, "acme/shop"); err == nil || !strings.HasPrefix(err.Error(), "cannot reach GitHub") {
		t.Fatal(err)
	}
	c = fake(t, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	c.HTTP.Timeout = 30 * time.Millisecond
	if _, err := c.Repo(ctx, "acme/shop"); err == nil {
		t.Fatal("no timeout")
	}
	short, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	c.HTTP.Timeout, c.Retries = time.Minute, 50
	if _, err := c.Repo(short, "acme/shop"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

func TestRedirects(t *testing.T) {
	ctx := context.Background()
	stolen := ""
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stolen = r.Header.Get("Authorization")
		w.Write([]byte(`{"id":1,"full_name":"a/b"}`))
	}))
	defer other.Close()
	reached := []string{}
	c := fake(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/repos/acme/old"):
			http.Redirect(w, r, "/repositories/7"+strings.TrimPrefix(r.URL.Path, "/repos/acme/old"), map[bool]int{true: 301, false: 307}[r.Method == "GET"])
		case r.URL.Path == "/repos/acme/evil":
			http.Redirect(w, r, other.URL, 301)
		default:
			reached = append(reached, r.Method)
			w.Write([]byte(`{"id":7,"full_name":"acme/new"}`))
		}
	})
	if r, err := c.Repo(ctx, "acme/old"); err != nil || r.FullName != "acme/new" {
		t.Fatal(r, err)
	}
	pk := &PublicKey{KeyID: "k", Key: "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}
	if err := c.PutSecret(ctx, SecretsTarget{Repo: "acme/old"}, "X", pk, "v"); err == nil || !strings.Contains(err.Error(), "moved or renamed") {
		t.Fatal(err)
	}
	if err := c.DeleteSecret(ctx, SecretsTarget{Repo: "acme/old"}, "X"); err == nil {
		t.Fatal("a delete was redirected")
	}
	if len(reached) != 1 {
		t.Fatal("a write followed a redirect", reached)
	}
	if _, err := c.Repo(ctx, "acme/evil"); err == nil || stolen != "" {
		t.Fatal("followed to another server", stolen)
	}
}

func TestEnvironments(t *testing.T) {
	ctx := context.Background()
	for n, want := range map[string]bool{"production": true, "prod eu": true, "review/pr-12": true, "Прод": true, "a": true, strings.Repeat("x", 255): true,
		"": false, ".": false, "..": false, " x": false, "x ": false, `a"b`: false, "a;b": false, "a,b": false, `a\b`: false, "a\nb": false, "a\u202Eb": false, strings.Repeat("x", 256): false} {
		if ValidEnvName(n) != want {
			t.Errorf("ValidEnvName(%q) should be %v", n, want)
		}
	}
	for n, want := range map[string]bool{"acme/shop": true, "a/.github": true, "acme": false, "a/b/c": false, "../x": false, "a/..": false, "./x": false, "a/b?x": false} {
		if ValidRepo(n) != want {
			t.Errorf("ValidRepo(%q) should be %v", n, want)
		}
	}
	var seen []string
	exists, mayCreate := true, false
	c := fake(t, func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.EscapedPath())
		switch {
		case strings.Contains(r.URL.Path, "/secrets/"):
			w.WriteHeader(204)
		case r.Method == "GET" && !exists:
			answer(404, "Not Found")(w, r)
		case r.Method == "PUT" && !mayCreate:
			answer(403, "Resource not accessible by personal access token")(w, r)
		default:
			w.Write([]byte("{}"))
		}
	})
	// one that exists is never written to: that would reset its protection rules
	if err := c.EnsureEnvironment(ctx, "acme/shop", "review/pr 12"); err != nil || len(seen) != 1 || seen[0] != "GET /repos/acme/shop/environments/review%2Fpr%2012" {
		t.Fatal(err, seen)
	}
	exists = false
	if err := c.EnsureEnvironment(ctx, "acme/shop", "prod"); err == nil || !strings.Contains(err.Error(), "Administration: Read and write") || !strings.Contains(err.Error(), "Settings, Environments") {
		t.Fatal(err)
	}
	mayCreate = true
	if err := c.EnsureEnvironment(ctx, "acme/shop", "prod"); err != nil || !strings.HasPrefix(seen[len(seen)-1], "PUT ") {
		t.Fatal(err, seen)
	}
	c.DeleteSecret(ctx, SecretsTarget{Repo: "acme/shop", RepoID: 9, Env: "a/b c"}, "X")
	if s := seen[len(seen)-1]; s != "DELETE /repositories/9/environments/a%2Fb%20c/secrets/X" {
		t.Fatal(s)
	}
}

func TestSecretNamesReadsAllPages(t *testing.T) {
	c := fake(t, func(w http.ResponseWriter, r *http.Request) {
		page := 0
		fmt.Sscan(r.URL.Query().Get("page"), &page)
		out := []map[string]string{}
		for i := (page - 1) * 100; i < min(page*100, 230); i++ {
			out = append(out, map[string]string{"name": fmt.Sprint("n", i)})
		}
		json.NewEncoder(w).Encode(map[string]any{"total_count": 230, "secrets": out})
	})
	l, err := c.SecretNames(context.Background(), SecretsTarget{Repo: "a/b"})
	if err != nil || len(l) != 230 || !l["N229"] {
		t.Fatal(len(l), err)
	}
}
