// Package hosting copies variables to the places where programs run: Vercel, Netlify, Render, Railway, Fly.io,
// Heroku, Cloudflare Workers, AWS Parameter Store and Google Secret Manager. It uses their public HTTP APIs directly,
// so envx needs none of their SDKs.
package hosting

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Field is something the person fills in.
type Field struct {
	Key      string   `json:"key"`
	Label    string   `json:"label"`
	Help     string   `json:"help,omitempty"`
	Example  string   `json:"example,omitempty"`
	Options  []string `json:"options,omitempty"`
	Optional bool     `json:"optional,omitempty"`

	re *regexp.Regexp
}

// Provider describes one hosting company. The web app and the command line build their forms from it.
type Provider struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	Token     string  `json:"token"`      // what the secret is called there
	TokenHelp string  `json:"token_help"` // where to get it and what it must be allowed to do
	TokenURL  string  `json:"token_url,omitempty"`
	Account   []Field `json:"account"`
	Place     []Field `json:"place"`
	// Applies says when running programs get new values.
	Applies string `json:"applies"`
	// Deploy says how envx can make them take effect: "api" (envx asks for a new deployment), "hook" (with an address
	// that starts one), "self" (the provider does it) or "" (nothing to do).
	Deploy string `json:"deploy"`

	MaxValue int  `json:"-"` // bytes, 0 = no limit of its own
	NoEmpty  bool `json:"-"` // refuses empty values
	Batch    int  `json:"-"` // values per request

	base string
	open func(*conn) Place
}

// Place is one app, or one environment of an app, whose variables envx can change.
type Place interface {
	// Check makes sure that the token works for this place, and returns what it is called.
	Check(context.Context) (string, error)
	// Names lists the variables that are there.
	Names(context.Context) (map[string]bool, error)
	Set(context.Context, map[string]string) error
	Delete(context.Context, []string) error
}

// Deployer is a Place that can be told to deploy again.
type Deployer interface{ Deploy(context.Context) error }

// Providers in the order in which people see them.
var Providers = []*Provider{vercel, netlify, render, railway, cloudflare, fly, heroku, awsParams, googleSecrets}

func Find(id string) *Provider {
	i := slices.IndexFunc(Providers, func(p *Provider) bool { return p.ID == id })
	if i < 0 {
		return nil
	}
	return Providers[i]
}

// Clean checks what somebody filled in, and drops everything that isn't asked for.
func Clean(fields []Field, in map[string]string) (map[string]string, error) {
	out := map[string]string{}
	for _, f := range fields {
		v := strings.TrimSpace(in[f.Key])
		switch {
		case v == "" && f.Optional:
			continue
		case v == "":
			return nil, fmt.Errorf("fill in %s", strings.ToLower(f.Label[:1])+f.Label[1:])
		case len(v) > 300 || strings.ContainsAny(v, "\r\n\t\x00"):
			return nil, fmt.Errorf("%s is too long or has characters that can't be right", f.Label)
		case len(f.Options) > 0 && !slices.Contains(f.Options, v):
			return nil, fmt.Errorf("%s must be one of: %s", f.Label, strings.Join(f.Options, ", "))
		case f.re != nil && !f.re.MatchString(v):
			return nil, fmt.Errorf("%s doesn't look right. Example: %s", f.Label, f.Example)
		}
		out[f.Key] = v
	}
	return out, nil
}

// Open prepares a place. api replaces the provider's address in tests. deploy tells providers that deploy by
// themselves whether they should.
func (p *Provider) Open(client *http.Client, api, token string, account, place map[string]string, deploy bool) Place {
	if api == "" {
		api = p.base
	}
	f := map[string]string{}
	for _, m := range []map[string]string{account, place} {
		for k, v := range m {
			f[k] = v
		}
	}
	return p.open(&conn{p: p, http: client, base: strings.TrimRight(api, "/"), token: strings.TrimSpace(token), f: f, deploy: deploy})
}

// ---------- requests ----------

type conn struct {
	p      *Provider
	http   *http.Client
	base   string
	token  string
	f      map[string]string // account and place together
	deploy bool
}

// Error is an answer that says no.
type Error struct {
	Provider string
	Status   int
	Message  string
	Wait     time.Duration // the provider asked for a pause
}

func (e *Error) Error() string {
	msg := e.Message
	if r := []rune(msg); len(r) > 240 {
		msg = string(r[:240]) + "…"
	}
	switch {
	case e.Wait > 0:
		return e.Provider + " asked envx to slow down"
	case e.Status == 401 || e.Status == 403:
		msg = e.Provider + " refused the token. It may have expired, or it isn't allowed to change this. " + msg
	case e.Status == 404:
		msg = e.Provider + " can't find this. Check the names and IDs, and whether the token belongs to the right account or team. " + msg
	case e.Status >= 500:
		msg = fmt.Sprintf("%s has a problem of its own (%d). %s", e.Provider, e.Status, msg)
	default:
		msg = e.Provider + " said: " + orElse(msg, "error "+strconv.Itoa(e.Status))
	}
	return strings.TrimSpace(msg)
}

// Hide takes the values that were sent out of the message, in case the provider repeats them, in full or in part.
func (e *Error) Hide(values []string) {
	const piece = 8
	msg, gone := e.Message, make([]bool, len(e.Message))
	mark := func(i, n int) {
		for k := i; k < i+n; k++ {
			gone[k] = true
		}
	}
	for _, v := range values {
		quoted, _ := json.Marshal(v)
		for _, f := range []string{v, string(quoted[1 : len(quoted)-1]), base64.StdEncoding.EncodeToString([]byte(v))} {
			if len(f) < 4 {
				continue
			}
			n := min(piece, len(f))
			for i := 0; i+n <= len(msg); i++ {
				if strings.Contains(f, msg[i:i+n]) {
					mark(i, n)
				}
			}
		}
	}
	var b strings.Builder
	for i := range len(msg) {
		if !gone[i] {
			b.WriteByte(msg[i])
		} else if i == 0 || !gone[i-1] {
			b.WriteString("…")
		}
	}
	e.Message = strings.ToValidUTF8(b.String(), "")
}

func orElse(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func status(err error, codes ...int) bool {
	var e *Error
	return errors.As(err, &e) && slices.Contains(codes, e.Status)
}

func (c *conn) fail(code int, msg string) error {
	return &Error{Provider: c.p.Name, Status: code, Message: msg}
}

func bearer(c *conn) map[string]string {
	return map[string]string{"Authorization": "Bearer " + c.token}
}

// do sends one request with a JSON body and reads a JSON answer.
func (c *conn) do(ctx context.Context, method, path string, head map[string]string, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range head {
		req.Header.Set(k, v)
	}
	return c.send(req, out)
}

func (c *conn) send(req *http.Request, out any) error {
	req.Header.Set("User-Agent", "envx")
	resp, err := c.http.Do(req)
	if err != nil {
		if req.Context().Err() != nil {
			return req.Context().Err()
		}
		return fmt.Errorf("can't reach %s: %w", c.p.Name, unwrapURL(err))
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return fmt.Errorf("the answer from %s was cut off", c.p.Name)
	}
	if resp.StatusCode >= 300 {
		e := &Error{Provider: c.p.Name, Status: resp.StatusCode, Message: message(b)}
		if resp.StatusCode == 429 || resp.StatusCode == 503 {
			if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
				e.Wait = min(time.Duration(s)*time.Second, time.Hour)
			} else if resp.StatusCode == 429 {
				e.Wait = time.Minute
			}
		}
		return e
	}
	if out == nil || len(b) == 0 {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("%s sent an answer that envx doesn't understand", c.p.Name)
	}
	return nil
}

// unwrapURL leaves out the address: some hold ids that don't belong in a log.
func unwrapURL(err error) error {
	if u := errors.Unwrap(err); u != nil {
		return u
	}
	return err
}

// message finds the sentence for people in an error answer. Every provider puts it somewhere else.
func message(b []byte) string {
	var v struct {
		Message  string `json:"message"`
		Message2 string `json:"Message"`
		Error    any    `json:"error"`
		Errors   []struct {
			Message string `json:"message"`
		} `json:"errors"`
		Type string `json:"__type"`
	}
	if json.Unmarshal(b, &v) != nil {
		return ""
	}
	msg := orElse(v.Message, v.Message2)
	if m, ok := v.Error.(map[string]any); ok && msg == "" {
		msg, _ = m["message"].(string)
	} else if s, ok := v.Error.(string); ok && msg == "" {
		msg = s
	}
	if msg == "" && len(v.Errors) > 0 {
		msg = v.Errors[0].Message
	}
	if msg == "" && v.Type != "" {
		msg = v.Type[strings.LastIndexByte(v.Type, '#')+1:]
	}
	if r := []rune(msg); len(r) > 1000 { // Error cuts it shorter, but only after Hide
		msg = string(r[:1000])
	}
	return msg
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
