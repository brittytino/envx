// Package github is a tiny GitHub REST client: just what envx needs for
// OAuth login and for syncing variables to GitHub Actions secrets.
package github

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/nacl/box"
)

const (
	DefaultURL = "https://github.com"
	DefaultAPI = "https://api.github.com"
)

var (
	repoRe    = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$`)
	envNameRe = regexp.MustCompile(`^[A-Za-z0-9 _.-]{1,255}$`)
	secretRe  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

func ValidRepo(r string) bool    { return repoRe.MatchString(r) && !strings.Contains(r, "..") }
func ValidEnvName(n string) bool { return envNameRe.MatchString(n) }

// ValidSecretName reports whether GitHub accepts this Actions secret name.
func ValidSecretName(n string) bool {
	return secretRe.MatchString(n) && !strings.HasPrefix(strings.ToUpper(n), "GITHUB_")
}

type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string { return fmt.Sprintf("GitHub: %s (HTTP %d)", e.Message, e.Status) }

type Client struct {
	API   string
	Token string
	HTTP  *http.Client
}

func NewClient(api, token string) *Client {
	if api == "" {
		api = DefaultAPI
	}
	return &Client{API: strings.TrimRight(api, "/"), Token: token, HTTP: &http.Client{Timeout: 30 * time.Second}}
}

func (c *Client) do(method, path string, in, out any) (int, error) {
	var rd io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.API+path, rd)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "envx")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, fmt.Errorf("cannot reach GitHub: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 400 {
		var e struct{ Message string }
		json.Unmarshal(b, &e)
		if e.Message == "" {
			e.Message = http.StatusText(resp.StatusCode)
		}
		return resp.StatusCode, &Error{resp.StatusCode, e.Message}
	}
	if out != nil && len(b) > 0 {
		if err := json.Unmarshal(b, out); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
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
	if _, err := c.do("GET", "/user", nil, &u); err != nil {
		return nil, err
	}
	var emails []struct {
		Email    string `json:"email"`
		Verified bool   `json:"verified"`
		Primary  bool   `json:"primary"`
	}
	if _, err := c.do("GET", "/user/emails", nil, &emails); err != nil {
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
}

func (c *Client) Repo(repo string) (*Repo, error) {
	var r Repo
	_, err := c.do("GET", "/repos/"+repo, nil, &r)
	return &r, err
}

// EnsureEnvironment creates the GitHub deployment environment if needed.
func (c *Client) EnsureEnvironment(repo, name string) error {
	_, err := c.do("PUT", "/repos/"+repo+"/environments/"+url.PathEscape(name), map[string]any{}, nil)
	return err
}

// SecretsTarget addresses either a repository's secrets or a GitHub environment's secrets.
type SecretsTarget struct {
	Repo   string // owner/name
	RepoID int64  // required for environment secrets
	Env    string // "" = repository-level
}

func (t SecretsTarget) base() string {
	if t.Env == "" {
		return "/repos/" + t.Repo + "/actions/secrets"
	}
	return fmt.Sprintf("/repositories/%d/environments/%s/secrets", t.RepoID, url.PathEscape(t.Env))
}

type PublicKey struct {
	KeyID string `json:"key_id"`
	Key   string `json:"key"`
}

func (c *Client) PublicKey(t SecretsTarget) (*PublicKey, error) {
	var k PublicKey
	_, err := c.do("GET", t.base()+"/public-key", nil, &k)
	return &k, err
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

func (c *Client) PutSecret(t SecretsTarget, name string, pk *PublicKey, value string) error {
	enc, err := Seal(pk.Key, value)
	if err != nil {
		return err
	}
	_, err = c.do("PUT", t.base()+"/"+url.PathEscape(name), map[string]string{"encrypted_value": enc, "key_id": pk.KeyID}, nil)
	return err
}

func (c *Client) DeleteSecret(t SecretsTarget, name string) error {
	_, err := c.do("DELETE", t.base()+"/"+url.PathEscape(name), nil, nil)
	if e, ok := err.(*Error); ok && e.Status == 404 {
		return nil
	}
	return err
}
