// Package oidc checks identity tokens (OpenID Connect) with the standard library only. It does the two things envx
// needs: signing people in through a company's identity provider, and recognizing CI jobs by the token their
// platform signs.
package oidc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	leeway      = time.Minute    // clocks are never exactly equal
	keysFresh   = time.Hour      // ask for new keys after this
	keysAtMost  = 24 * time.Hour // keep using old keys this long while the provider can't be reached
	keysAgain   = time.Minute    // a token with an unknown key makes us look again, but not more often than this
	firstAgain  = 5 * time.Second
	maxToken    = 32 << 10
	maxDocument = 1 << 20
)

// Refusal says what is wrong with a token, in words for whoever has to fix it. Every other error of this package
// means that the provider couldn't be asked.
type Refusal string

func (r Refusal) Error() string { return string(r) }

func refuse(f string, a ...any) error { return Refusal(fmt.Sprintf(f, a...)) }

// Provider is the part of the discovery document that envx uses.
type Provider struct {
	Issuer      string   `json:"issuer"`
	AuthURL     string   `json:"authorization_endpoint"`
	TokenURL    string   `json:"token_endpoint"`
	UserInfoURL string   `json:"userinfo_endpoint"`
	KeysURL     string   `json:"jwks_uri"`
	TokenAuth   []string `json:"token_endpoint_auth_methods_supported"`
	Scopes      []string `json:"scopes_supported"`

	keys []key
	at   time.Time // when the keys were fetched
}

// Keys is the number of keys that can sign tokens for envx.
func (p *Provider) Keys() int { return len(p.keys) }

// Client talks to providers and remembers their keys. The memory grows with the number of issuers, so callers must
// only pass issuers that somebody with the right to do so has configured.
type Client struct {
	// HTTP must refuse addresses envx shouldn't reach. Redirects are never followed, whatever it says.
	HTTP *http.Client
	// Now can be replaced in tests.
	Now func() time.Time

	mu sync.Mutex
	m  map[string]*entry
}

type entry struct {
	fetch sync.Mutex // one request to a provider at a time

	mu    sync.Mutex
	cur   *Provider
	tried time.Time
	err   error
}

func New(hc *http.Client) *Client {
	c := *hc
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{HTTP: &c, Now: time.Now, m: map[string]*entry{}}
}

// CheckURL accepts https addresses, and http for this machine only.
func CheckURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || strings.ContainsAny(raw, " |\\") {
		return errors.New("enter an address like https://login.example.com")
	}
	if u.Scheme == "https" || (u.Scheme == "http" && loopback(u.Hostname())) {
		return nil
	}
	return errors.New("the address has to start with https://")
}

func loopback(host string) bool {
	ip, err := netip.ParseAddr(host)
	return host == "localhost" || (err == nil && ip.IsLoopback())
}

func (c *Client) entry(issuer string) *entry {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.m[issuer]
	if e == nil {
		e = &entry{}
		c.m[issuer] = e
	}
	return e
}

// Discover asks the provider now, ignoring what is remembered. It is for checking settings.
func (c *Client) Discover(ctx context.Context, issuer string) (*Provider, error) {
	p, err := c.discover(ctx, issuer)
	if err != nil {
		return nil, err
	}
	for _, name := range []string{issuer, p.Issuer} {
		e := c.entry(name)
		e.mu.Lock()
		e.cur, e.tried, e.err = p, p.at, nil
		e.mu.Unlock()
	}
	return p, nil
}

// Provider returns what is known about an issuer, asking it if necessary.
func (c *Client) Provider(ctx context.Context, issuer string) (*Provider, error) {
	return c.load(ctx, issuer, "")
}

// load returns the provider, with keys that include kid if there is any way to get them.
func (c *Client) load(ctx context.Context, issuer, kid string) (*Provider, error) {
	e := c.entry(issuer)
	look := func() (p *Provider, fresh, usable bool, tried time.Time, err error) {
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.cur != nil {
			age := c.Now().Sub(e.cur.at)
			known := kid == "" || e.cur.has(kid)
			fresh, usable = known && age < keysFresh, known && age < keysAtMost
		}
		return e.cur, fresh, usable, e.tried, e.err
	}
	cur, fresh, usable, _, _ := look()
	if fresh {
		return cur, nil
	}
	if !usable {
		e.fetch.Lock()
	} else if !e.fetch.TryLock() { // somebody is asking already; nobody else has to wait for the answer
		return cur, nil
	}
	defer e.fetch.Unlock()
	cur, fresh, usable, tried, last := look()
	wait := keysAgain
	if cur == nil {
		wait = firstAgain
	}
	if fresh || c.Now().Sub(tried) < wait {
		if cur == nil {
			return nil, last
		}
		if !usable && c.Now().Sub(cur.at) >= keysAtMost {
			return nil, last
		}
		return cur, nil
	}
	// The answer is for everybody, so whoever asked first can't spoil it by hanging up.
	ctx, done := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer done()
	p, err := c.discover(ctx, issuer)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.tried, e.err = c.Now(), err
	if err == nil {
		e.cur = p
		return p, nil
	}
	if cur != nil && c.Now().Sub(cur.at) < keysAtMost {
		return cur, nil
	}
	return nil, err
}

func (c *Client) discover(ctx context.Context, issuer string) (*Provider, error) {
	if err := CheckURL(issuer); err != nil {
		return nil, err
	}
	base := strings.TrimRight(issuer, "/")
	b, err := c.get(ctx, base+"/.well-known/openid-configuration", "")
	if err != nil {
		return nil, err
	}
	p := &Provider{at: c.Now()}
	if json.Unmarshal(b, p) != nil || p.Issuer == "" {
		return nil, fmt.Errorf("%s doesn't look like an OpenID Connect provider", issuer)
	}
	// Exactly the same name. Only a slash at the end may differ here, because the document is the same either way;
	// tokens are then compared with the name the provider gives itself.
	if strings.TrimSuffix(p.Issuer, "/") != base {
		if strings.Contains(p.Issuer, "{") {
			return nil, fmt.Errorf("that address is shared by many companies; use the one with your own tenant id, like %s", p.Issuer)
		}
		return nil, fmt.Errorf("the provider calls itself %s, not %s", p.Issuer, issuer)
	}
	for what, u := range map[string]string{"jwks_uri": p.KeysURL, "authorization_endpoint": p.AuthURL, "token_endpoint": p.TokenURL, "userinfo_endpoint": p.UserInfoURL} {
		if u == "" && what != "jwks_uri" { // CI platforms don't have the others
			continue
		}
		if err := CheckURL(u); err != nil {
			return nil, fmt.Errorf("the provider's %s is not a safe address", what)
		}
	}
	if b, err = c.get(ctx, p.KeysURL, ""); err != nil {
		return nil, err
	}
	if p.keys = parseKeys(b); len(p.keys) == 0 {
		return nil, errors.New("the provider publishes no key for RS256 or ES256, the two signatures envx accepts")
	}
	return p, nil
}

func (c *Client) get(ctx context.Context, addr, bearer string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", addr, nil)
	if err != nil {
		return nil, err
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	code, b, err := c.send(req)
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, &statusError{req.URL.Host, code}
	}
	return b, nil
}

type statusError struct {
	host string
	code int
}

func (e *statusError) Error() string { return fmt.Sprintf("%s answered with HTTP %d", e.host, e.code) }

func (c *Client) send(req *http.Request) (int, []byte, error) {
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "envx")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // without the address, which can hold a code
		}
		return 0, nil, fmt.Errorf("can't reach %s: %w", req.URL.Host, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxDocument+1))
	if err != nil {
		return 0, nil, fmt.Errorf("can't read the answer of %s: %w", req.URL.Host, err)
	}
	if len(b) > maxDocument {
		return 0, nil, fmt.Errorf("the answer of %s is too large", req.URL.Host)
	}
	return resp.StatusCode, b, nil
}

// ---------- the authorization code flow ----------

// AuthCodeURL is where the browser goes to sign in.
func (p *Provider) AuthCodeURL(clientID, redirect, state, nonce, challenge string, scopes ...string) string {
	u, _ := url.Parse(p.AuthURL)
	q := u.Query()
	for k, v := range map[string]string{"response_type": "code", "client_id": clientID, "redirect_uri": redirect, "state": state, "nonce": nonce,
		"code_challenge": challenge, "code_challenge_method": "S256", "scope": strings.Join(scopes, " ")} {
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// Exchange trades the code from the callback for tokens.
func (c *Client) Exchange(ctx context.Context, p *Provider, clientID, secret, code, redirect, verifier string) (idToken, accessToken string, err error) {
	if p.TokenURL == "" {
		return "", "", errors.New("the provider has no token endpoint")
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect}, "code_verifier": {verifier}}
	basic := len(p.TokenAuth) == 0 // the standard's default
	for _, m := range p.TokenAuth {
		basic = basic || m == "client_secret_basic"
	}
	if !basic {
		form.Set("client_id", clientID)
		form.Set("client_secret", secret)
	}
	req, err := http.NewRequestWithContext(ctx, "POST", p.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basic {
		req.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(secret))
	}
	status, b, err := c.send(req)
	if err != nil {
		return "", "", err
	}
	var out struct {
		ID     string `json:"id_token"`
		Access string `json:"access_token"`
		Error  string `json:"error"`
		Text   string `json:"error_description"`
	}
	json.Unmarshal(b, &out)
	switch {
	case out.Error == "invalid_client" || out.Error == "unauthorized_client":
		return "", "", refuse("the client id or secret was not accepted (%.200s)", out.Error+" "+out.Text)
	case out.Error != "":
		return "", "", refuse("the sign-in was not accepted (%.200s)", out.Error+" "+out.Text)
	case status != 200:
		return "", "", &statusError{req.URL.Host, status}
	case out.ID == "":
		return "", "", refuse("the provider sent no identity token")
	}
	return out.ID, out.Access, nil
}

// UserInfo asks for claims the provider leaves out of the identity token. They only count for the same subject.
func (c *Client) UserInfo(ctx context.Context, p *Provider, accessToken, sub string) (Claims, error) {
	b, err := c.get(ctx, p.UserInfoURL, accessToken)
	var no *statusError
	if errors.As(err, &no) && no.code >= 300 && no.code < 500 {
		return nil, refuse("%v", err) // it won't tell, today or tomorrow
	} else if err != nil {
		return nil, err
	}
	cl, err := parseClaims(b)
	if err != nil {
		return nil, err
	}
	if cl.String("sub") != sub || sub == "" {
		return nil, refuse("the provider described somebody else")
	}
	return cl, nil
}

func decode(s string) ([]byte, error) { return base64.RawURLEncoding.Strict().DecodeString(s) }
