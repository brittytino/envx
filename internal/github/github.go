// Package github is a tiny GitHub REST client: just what envx needs for
// OAuth login and for syncing variables to GitHub Actions secrets.
package github

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/nacl/box"
)

const (
	DefaultURL = "https://github.com"
	DefaultAPI = "https://api.github.com"
)

var (
	repoRe   = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$`)
	secretRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

func ValidRepo(r string) bool {
	if !repoRe.MatchString(r) || strings.Contains(r, "..") {
		return false
	}
	owner, name, _ := strings.Cut(r, "/")
	return owner != "." && name != "."
}

// ValidEnvName follows GitHub's own rule: nearly everything is allowed, spaces and slashes included.
func ValidEnvName(n string) bool {
	if n == "" || n == "." || n == ".." || !utf8.ValidString(n) || utf8.RuneCountInString(n) > 255 || strings.TrimSpace(n) != n || strings.ContainsAny(n, "'\"`,;\\") {
		return false
	}
	return !strings.ContainsFunc(n, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) })
}

// ValidSecretName reports whether GitHub accepts this Actions secret name.
func ValidSecretName(n string) bool {
	return secretRe.MatchString(n) && !strings.HasPrefix(strings.ToUpper(n), "GITHUB_")
}

// Error is a refusal by GitHub, explained so that the person who set up the connection can do something about it.
type Error struct {
	Status  int
	Message string        // GitHub's own words
	Hint    string        // what it means and what to do
	Wait    time.Duration // more than 0: GitHub asked for a pause (rate limit)
	SSOURL  string        // where the token's owner authorizes it for an organization with single sign-on
}

func (e *Error) Error() string {
	if e.Hint == "" {
		return fmt.Sprintf("GitHub: %s (HTTP %d)", e.Message, e.Status)
	}
	return fmt.Sprintf("%s (GitHub: %s, HTTP %d)", e.Hint, e.Message, e.Status)
}

// IsStatus reports whether err is GitHub's answer with one of these codes.
func IsStatus(err error, codes ...int) bool {
	var e *Error
	if errors.As(err, &e) {
		for _, c := range codes {
			if e.Status == c {
				return true
			}
		}
	}
	return false
}

type Client struct {
	API   string
	Token string
	HTTP  *http.Client
	// Retries is how often a request is repeated after a network problem or an error on GitHub's side, with growing
	// pauses that start at Pause. Everything envx sends can be repeated safely.
	Retries int
	Pause   time.Duration
	// Before, if set, runs ahead of every request. It can wait to keep a sensible pace, or refuse.
	Before func(ctx context.Context, write bool) error
}

func NewClient(api, token string) *Client {
	if api == "" {
		api = DefaultAPI
	}
	return &Client{API: strings.TrimRight(api, "/"), Token: token, Pause: time.Second,
		HTTP: &http.Client{Timeout: 30 * time.Second, CheckRedirect: checkRedirect}}
}

// checkRedirect: GitHub redirects the old name of a renamed repository. That is fine for looking something up on the
// same server. A write must never end up somewhere else than where it was sent.
func checkRedirect(req *http.Request, via []*http.Request) error {
	first := via[0]
	if first.Method != http.MethodGet || len(via) > 3 || req.URL.Host != first.URL.Host || req.URL.Scheme != first.URL.Scheme {
		return http.ErrUseLastResponse
	}
	return nil
}

type call struct {
	method, path string
	in, out      any
	need         string // the permission a fine-grained token needs for this
	where        string // what it is about, for error texts
}

func (c *Client) do(ctx context.Context, q call) error {
	var body []byte
	if q.in != nil {
		body, _ = json.Marshal(q.in)
	}
	for try := 0; ; try++ {
		if c.Before != nil {
			if err := c.Before(ctx, q.method != http.MethodGet); err != nil {
				return err
			}
		}
		again, err := c.once(ctx, q, body)
		if err == nil || !again || try >= c.Retries {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(c.Pause << try):
		}
	}
}

// once sends the request a single time. again says that repeating it may help.
func (c *Client) once(ctx context.Context, q call, body []byte) (again bool, err error) {
	req, err := http.NewRequestWithContext(ctx, q.method, c.API+q.path, bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "envx")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	if q.in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the address says nothing new
		}
		return true, fmt.Errorf("cannot reach GitHub: %w", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 {
		e := explain(resp, b, q)
		return resp.StatusCode >= 500 && e.Wait == 0, e
	}
	if err != nil {
		return true, fmt.Errorf("GitHub's answer was cut off: %w", err)
	}
	if q.out != nil && len(b) > 0 {
		if err := json.Unmarshal(b, q.out); err != nil {
			return false, fmt.Errorf("GitHub's answer can't be read: %w", err)
		}
	}
	return false, nil
}

// explain turns GitHub's answer into something a person can act on.
func explain(resp *http.Response, body []byte, q call) *Error {
	var m struct{ Message string }
	json.Unmarshal(body, &m)
	e := &Error{Status: resp.StatusCode, Message: oneLine(m.Message, 200)}
	if e.Message == "" {
		e.Message = http.StatusText(resp.StatusCode)
	}
	if e.Wait = pauseWanted(resp, m.Message); e.Wait > 0 {
		e.Hint = "GitHub asks envx to slow down"
		return e
	}
	switch code := resp.StatusCode; {
	case code < 400:
		e.Hint = "The repository was moved or renamed just now"
	case code == 401:
		e.Hint = "GitHub doesn't accept the token: it is wrong, has expired or was revoked. Connect again with a new token"
	case code == 403 && strings.HasPrefix(resp.Header.Get("X-GitHub-SSO"), "required"):
		e.Hint = "This organization uses single sign-on, and the token isn't authorized for it yet. Its owner does that in GitHub under Settings, Developer settings: open the token and choose Configure SSO"
		if _, u, ok := strings.Cut(resp.Header.Get("X-GitHub-SSO"), "url="); ok && strings.HasPrefix(u, "https://") {
			e.SSOURL = u
		}
	case code == 403 && strings.Contains(m.Message, "IP allow list"):
		e.Hint = "This organization only accepts certain addresses. Its owner has to add the address of the envx server to the IP allow list"
	case code == 403 && q.need != "":
		e.Hint = fmt.Sprintf("The token isn't allowed to do this. It needs the permission %q for %s", q.need, q.where)
	case code == 404 && q.need != "":
		e.Hint = fmt.Sprintf("GitHub can't find %s, or the token lacks the permission %q for it", q.where, q.need)
	}
	return e
}

const maxPause = 2 * time.Hour

// pauseWanted recognizes GitHub's rate limits: Retry-After, an empty hourly budget, or the "secondary" limit, which
// may come without any header.
func pauseWanted(resp *http.Response, msg string) time.Duration {
	after := time.Duration(0)
	if s := resp.Header.Get("Retry-After"); s != "" {
		if n, err := strconv.Atoi(s); err == nil {
			after = max(time.Duration(n)*time.Second, time.Second)
		} else if t, err := http.ParseTime(s); err == nil {
			after = max(time.Until(t), time.Second)
		}
	}
	switch code := resp.StatusCode; {
	case code >= 500:
		return min(after, maxPause)
	case code != 403 && code != 429:
		return 0
	case after > 0:
	case resp.Header.Get("X-RateLimit-Remaining") == "0":
		n, _ := strconv.ParseInt(resp.Header.Get("X-RateLimit-Reset"), 10, 64)
		after = max(time.Until(time.Unix(n, 0))+time.Second, time.Second)
	case code == 429, strings.Contains(strings.ToLower(msg), "rate limit"), strings.Contains(strings.ToLower(msg), "abuse detection"):
		after = time.Minute // what GitHub's documentation asks for
	}
	return min(after, maxPause)
}

func oneLine(s string, n int) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s))
	if r := []rune(s); len(r) > n {
		s = string(r[:n]) + "…"
	}
	return s
}

// ---------- OAuth (login) ----------

type OAuth struct {
	URL, API, ClientID, ClientSecret string
}

func (o OAuth) AuthorizeURL(state, redirect string) string {
	base := o.URL
	if base == "" {
		base = DefaultURL
	}
	v := url.Values{"client_id": {o.ClientID}, "redirect_uri": {redirect}, "state": {state}, "scope": {"read:user user:email"}, "allow_signup": {"true"}}
	return strings.TrimRight(base, "/") + "/login/oauth/authorize?" + v.Encode()
}

// Check finds out whether GitHub knows this client ID and secret. It offers a code that can't exist: GitHub complains
// about the code only after it has accepted the rest.
func (o OAuth) Check(redirect string) error {
	base := strings.TrimRight(o.URL, "/")
	if base == "" {
		base = DefaultURL
	}
	form := url.Values{"client_id": {o.ClientID}, "client_secret": {o.ClientSecret}, "code": {"envx-check"}, "redirect_uri": {redirect}}
	req, _ := http.NewRequest("POST", base+"/login/oauth/access_token", strings.NewReader(form.Encode()))
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach GitHub: %v", err)
	}
	defer resp.Body.Close()
	var out struct{ Error string }
	json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out)
	switch {
	case out.Error == "bad_verification_code":
		return nil
	case resp.StatusCode == 404:
		return errors.New("GitHub doesn't know this client ID")
	case out.Error == "incorrect_client_credentials":
		return errors.New("GitHub says the client secret doesn't belong to this client ID")
	case out.Error == "redirect_uri_mismatch":
		return errors.New("the callback address of the app on GitHub is not " + redirect)
	}
	return fmt.Errorf("GitHub gave an unexpected answer (%d %s). Try again in a moment", resp.StatusCode, out.Error)
}

// Exchange trades the callback code for an access token.
func (o OAuth) Exchange(code, redirect string) (string, error) {
	base := o.URL
	if base == "" {
		base = DefaultURL
	}
	form := url.Values{"client_id": {o.ClientID}, "client_secret": {o.ClientSecret}, "code": {code}, "redirect_uri": {redirect}}
	req, _ := http.NewRequest("POST", strings.TrimRight(base, "/")+"/login/oauth/access_token", strings.NewReader(form.Encode()))
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return "", fmt.Errorf("cannot reach GitHub: %v", err)
	}
	defer resp.Body.Close()
	var out struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out)
	if out.AccessToken == "" {
		if out.Description != "" {
			return "", fmt.Errorf("%s", out.Description)
		}
		return "", fmt.Errorf("GitHub did not return a token (%s)", out.Error)
	}
	return out.AccessToken, nil
}

type Profile struct {
	ID     int64
	Login  string
	Name   string
	Emails []string // verified only
}

// Profile loads the signed-in user and their VERIFIED email addresses.
func (c *Client) Profile() (*Profile, error) {
	var u struct {
		ID    int64  `json:"id"`
		Login string `json:"login"`
		Name  string `json:"name"`
	}
	ctx := context.Background()
	if err := c.do(ctx, call{method: "GET", path: "/user", out: &u}); err != nil {
		return nil, err
	}
	var emails []struct {
		Email    string `json:"email"`
		Verified bool   `json:"verified"`
		Primary  bool   `json:"primary"`
	}
	if err := c.do(ctx, call{method: "GET", path: "/user/emails?per_page=100", out: &emails}); err != nil {
		return nil, err
	}
	p := &Profile{ID: u.ID, Login: u.Login, Name: u.Name}
	// primary first
	for _, pass := range []bool{true, false} {
		for _, e := range emails {
			if e.Verified && e.Primary == pass {
				p.Emails = append(p.Emails, strings.ToLower(e.Email))
			}
		}
	}
	return p, nil
}

// ---------- Actions secrets ----------

type Repo struct {
	ID       int64  `json:"id"`
	FullName string `json:"full_name"`
	Private  bool   `json:"private"`
	Archived bool   `json:"archived"`
}

func (c *Client) repo(ctx context.Context, path, where string) (*Repo, error) {
	var r Repo
	err := c.do(ctx, call{method: "GET", path: path, out: &r, need: "Metadata: Read-only", where: where})
	var e *Error
	if errors.As(err, &e) && e.Status == 404 {
		e.Hint = "GitHub can't find " + where + " with this token. Check the name and that the token includes this repository; an organization may have to approve the token first"
	}
	if err == nil && (r.ID == 0 || !ValidRepo(r.FullName)) {
		err = errors.New("GitHub's answer about " + where + " can't be read")
	}
	return &r, err
}

// Repo looks a repository up by name. For a renamed repository the answer carries its new name.
func (c *Client) Repo(ctx context.Context, repo string) (*Repo, error) {
	return c.repo(ctx, "/repos/"+repo, repo)
}

// RepoByID looks a repository up by GitHub's number, which it keeps when it is renamed.
func (c *Client) RepoByID(ctx context.Context, id int64, name string) (*Repo, error) {
	return c.repo(ctx, fmt.Sprintf("/repositories/%d", id), name)
}

// EnsureEnvironment creates a GitHub deployment environment if it doesn't exist. It looks first, because creating one
// that exists would reset its protection rules.
func (c *Client) EnsureEnvironment(ctx context.Context, repo, name string) error {
	path, where := "/repos/"+repo+"/environments/"+url.PathEscape(name), fmt.Sprintf("the environment %q of %s", name, repo)
	err := c.do(ctx, call{method: "GET", path: path, need: "Environments: Read and write", where: where})
	if !IsStatus(err, 404) {
		return err
	}
	err = c.do(ctx, call{method: "PUT", path: path, in: map[string]any{}, need: "Administration: Read and write", where: where})
	var e *Error
	if errors.As(err, &e) && (e.Status == 403 || e.Status == 404) && e.Wait == 0 && e.SSOURL == "" {
		e.Hint = fmt.Sprintf("%s has no environment called %q. Create it on GitHub under Settings, Environments, or give the token the permission \"Administration: Read and write\" so that envx can", repo, name)
	}
	return err
}

// SecretsTarget addresses either a repository's secrets or a GitHub environment's secrets.
type SecretsTarget struct {
	Repo   string // owner/name
	RepoID int64  // required for environment secrets
	Env    string // "" = repository-level
}

func (t SecretsTarget) call(method, path string) call {
	if t.Env == "" {
		return call{method: method, path: "/repos/" + t.Repo + "/actions/secrets" + path, need: "Secrets: Read and write", where: t.Repo}
	}
	return call{method: method, path: fmt.Sprintf("/repositories/%d/environments/%s/secrets", t.RepoID, url.PathEscape(t.Env)) + path,
		need: "Environments: Read and write", where: fmt.Sprintf("the environment %q of %s", t.Env, t.Repo)}
}

type PublicKey struct {
	KeyID string `json:"key_id"`
	Key   string `json:"key"`
}

func (c *Client) PublicKey(ctx context.Context, t SecretsTarget) (*PublicKey, error) {
	var k PublicKey
	q := t.call("GET", "/public-key")
	q.out = &k
	return &k, c.do(ctx, q)
}

// SecretNames lists every secret of the target, in capitals as GitHub stores them.
func (c *Client) SecretNames(ctx context.Context, t SecretsTarget) (map[string]bool, error) {
	const size = 100
	out := map[string]bool{}
	for page := 1; ; page++ {
		var l struct {
			Secrets []struct {
				Name string `json:"name"`
			} `json:"secrets"`
		}
		q := t.call("GET", fmt.Sprintf("?per_page=%d&page=%d", size, page))
		q.out = &l
		if err := c.do(ctx, q); err != nil {
			return nil, err
		}
		for _, s := range l.Secrets {
			out[strings.ToUpper(s.Name)] = true
		}
		if len(l.Secrets) < size || page == 100 {
			return out, nil
		}
	}
}

// Seal encrypts value for GitHub with libsodium's sealed box (crypto_box_seal).
func Seal(publicKeyB64, value string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(publicKeyB64)
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("invalid repository public key")
	}
	var pk [32]byte
	copy(pk[:], raw)
	out, err := box.SealAnonymous(nil, []byte(value), &pk, rand.Reader)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(out), nil
}

func (c *Client) PutSecret(ctx context.Context, t SecretsTarget, name string, pk *PublicKey, value string) error {
	enc, err := Seal(pk.Key, value)
	if err != nil {
		return err
	}
	q := t.call("PUT", "/"+url.PathEscape(name))
	q.in = map[string]string{"encrypted_value": enc, "key_id": pk.KeyID}
	return c.do(ctx, q)
}

// DeleteSecret removes one secret. One that is already gone is fine.
func (c *Client) DeleteSecret(ctx context.Context, t SecretsTarget, name string) error {
	err := c.do(ctx, t.call("DELETE", "/"+url.PathEscape(name)))
	if IsStatus(err, 404) {
		return nil
	}
	return err
}
