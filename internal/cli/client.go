package cli

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/brittytino/envx/internal/brand"
)

type client struct {
	base    string
	token   string
	fromEnv bool // the token is ENVX_TOKEN
	hc      *http.Client
	head    http.Header // of the last answer
}

// newClient talks to one server. The address is checked here, so nothing is ever sent over a readable connection.
func newClient(server, token string) *client {
	check(checkServer(server))
	c := &client{base: strings.TrimRight(server, "/"), token: token}
	c.hc = &http.Client{Timeout: 60 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		// A redirect would carry the token, or the password being sent, along.
		if !sameServer(c.base, r.URL.String()) || via[0].Method != "GET" || len(via) > 5 {
			return &redirect{r.URL.Scheme + "://" + r.URL.Host}
		}
		return nil
	}}
	return c
}

// redirect is the refusal to follow the server somewhere else.
type redirect struct{ to string }

func (e *redirect) Error() string {
	return "it points to " + clean(e.to) + " instead. If that is right, use that address"
}

func sameServer(base, link string) bool {
	a, err1 := url.Parse(cleanURL(base))
	b, err2 := url.Parse(cleanURL(link))
	return err1 == nil && err2 == nil && a.Scheme == b.Scheme && a.Host == b.Host && b.User == nil
}

type apiError struct {
	Status int
	Msg    string
	Why    string // machine-readable reason
	OTP    bool   // the server wants a two-factor code
	hint   string // what to do about it
}

func (e *apiError) Error() string {
	if e.hint != "" {
		return e.Msg + "\n" + e.hint
	}
	return e.Msg
}

// status returns the HTTP status behind an error, or 0.
func status(err error) int {
	var ae *apiError
	if errors.As(err, &ae) {
		return ae.Status
	}
	return 0
}

func why(err error) string {
	var ae *apiError
	if errors.As(err, &ae) {
		return ae.Why
	}
	return ""
}

// explain adds what a person can do to the server's own words.
func (c *client) explain(e *apiError) *apiError {
	login := "Run: envx login"
	if c.fromEnv {
		login = "ENVX_TOKEN is used here. Unset it to use your own sign-in, or put a working token in it (envx token create)"
	}
	switch {
	case e.OTP:
	case e.Status == 401 && c.token != "":
		if e.Msg == "authentication required" {
			e.Msg = "your sign-in to " + c.base + " is no longer valid"
			if c.fromEnv {
				e.Msg = c.base + " doesn't know the token in ENVX_TOKEN. It may have been revoked"
			}
		}
		e.hint = login
	case e.Why == "need_2fa":
		e.hint = "Turn it on at " + c.base + "/#/account, then sign in again: envx login"
	case e.Why == "need_sso":
		e.hint = "Run: envx login --web, and choose single sign-on in the browser"
	case e.Why == "session_old" && !strings.Contains(e.Msg, "envx login"):
		e.hint = login
	case e.Why == "ip":
		e.hint = "Connect to the company network or VPN first, or ask an admin to add this address under the organization's rules"
	case e.Status == 429:
		e.hint = "Wait a moment before you try again"
	}
	return e
}

const retryFor = 10 * time.Second // reading is repeated for this long before giving up

var pause = time.Sleep // replaced in tests

// retryable: a server that is restarting, or a proxy in front of it, not a wrong name or a bad certificate.
func retryable(err error) bool {
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var rec tls.RecordHeaderError
	var red *redirect
	return !(errors.As(err, &dns) && dns.IsNotFound) && !errors.As(err, &cert) && !errors.As(err, &rec) && !errors.As(err, &red)
}

func (c *client) req(method, path string, body any) ([]byte, error) {
	var data []byte
	if body != nil {
		data, _ = json.Marshal(body)
	}
	start, waited := time.Now(), time.Duration(0)
	for try := 0; ; try++ {
		b, code, err := c.once(method, path, data)
		again := err != nil && (code == 502 || code == 503 || code == 504 || (code == 0 && retryable(err)))
		wait := time.Duration(float64(250*time.Millisecond<<try) * (0.75 + rand.Float64()/2))
		if s, e := strconv.Atoi(c.head.Get("Retry-After")); e == nil && s >= 0 && err != nil && code != 0 {
			wait, again = time.Duration(s)*time.Second, again || code == 429
		}
		if method != "GET" || !again || max(time.Since(start), waited)+wait > retryFor {
			return b, err
		}
		if try == 1 && isTerm(os.Stderr) {
			note("%s doesn't answer properly, trying again", c.base)
		}
		pause(wait)
		waited += wait
	}
}

func (c *client) once(method, path string, data []byte) ([]byte, int, error) {
	c.head = http.Header{}
	var rd io.Reader
	if data != nil {
		rd = bytes.NewReader(data)
	}
	r, err := http.NewRequest(method, c.base+path, rd)
	if err != nil {
		return nil, 0, err
	}
	if data != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	r.Header.Set("User-Agent", brand.Name+"/"+brand.Version)
	if c.token != "" {
		r.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.hc.Do(r)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the address is named below
		}
		return nil, 0, fmt.Errorf("cannot reach %s: %w", c.base, err)
	}
	defer resp.Body.Close()
	c.head = resp.Header
	b, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if err != nil {
		return nil, 0, fmt.Errorf("%s stopped in the middle of its answer: %w", c.base, err)
	}
	if resp.StatusCode >= 400 {
		var e struct {
			Error, Why string
			OTP        bool `json:"otp_required"`
		}
		json.Unmarshal(b, &e)
		if e.Error == "" {
			e.Error = fmt.Sprintf("%s answered %q", c.base, resp.Status)
		}
		return nil, resp.StatusCode, c.explain(&apiError{Status: resp.StatusCode, Msg: strings.TrimSpace(clean(e.Error)), Why: e.Why, OTP: e.OTP})
	}
	return b, resp.StatusCode, nil
}

func (c *client) do(method, path string, in, out any) error {
	b, err := c.req(method, path, in)
	if err != nil {
		return err
	}
	if out != nil && decode(b, out) != nil { // never show what came back: it may hold values
		return fmt.Errorf("%s doesn't answer like an envx server. Check the address", c.base)
	}
	return nil
}

func (c *client) get(path string) row {
	var out row
	check(c.do("GET", path, nil, &out))
	return out
}

// q builds a query string from pairs, leaving out empty values.
func q(kv ...string) string {
	v := url.Values{}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			v.Set(kv[i], kv[i+1])
		}
	}
	if len(v) == 0 {
		return ""
	}
	return "?" + v.Encode()
}

// ---------- signing requests ----------

// inCI reports whether this runs in a pipeline that can prove who it is.
func inCI() bool {
	return os.Getenv("CI") != "" || os.Getenv("GITHUB_ACTIONS") == "true" || os.Getenv("GITLAB_CI") != ""
}

// connect finds the credential for a server. project ("org/project"), env and svc let a CI job without a stored token
// exchange its own identity for one.
func (uc *userConfig) connect(t target, project, env, svc string) *client {
	if t.url == "" {
		fail("no server configured. Run: envx login")
	}
	check(checkServer(t.url))
	if tok := strings.TrimSpace(os.Getenv("ENVX_TOKEN")); tok != "" {
		uc.mayReceive(t, "the token in ENVX_TOKEN")
		c := newClient(t.url, tok)
		c.fromEnv = true
		return c
	}
	if tok := uc.Tokens[t.url]; tok != "" {
		return newClient(t.url, tok)
	}
	if inCI() && project != "" {
		if !uc.knows(t) {
			fail("ENVX_TOKEN isn't set. This job could prove who it is instead, but only to a server that the pipeline itself names, "+
				"because a pull request can change %s. If the address there is right, set ENVX_SERVER=%s", projectFileName, t.url)
		}
		tok, err := keylessToken(t.url, project, env, svc)
		check(err)
		if tok != "" {
			return newClient(t.url, tok)
		}
	}
	fail("not signed in to %s. Run: envx login   (on a server or in CI, set ENVX_TOKEN)", t.url)
	return nil
}
