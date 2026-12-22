package oidc

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"strings"
	"time"
)

// key is one public key of a provider. alg is what the provider says it is for, "" if it doesn't say.
type key struct {
	kid, alg string
	rsa      *rsa.PublicKey
	ec       *ecdsa.PublicKey
}

func (p *Provider) has(kid string) bool {
	for _, k := range p.keys {
		if k.kid == kid {
			return true
		}
	}
	return false
}

// parseKeys keeps the keys that can check RS256 or ES256 and skips everything else.
func parseKeys(b []byte) []key {
	var set struct{ Keys []json.RawMessage }
	if json.Unmarshal(b, &set) != nil {
		return nil
	}
	var out []key
	for _, raw := range set.Keys {
		var j struct{ Kty, Kid, Use, Alg, N, E, Crv, X, Y string }
		if json.Unmarshal(raw, &j) != nil || (j.Use != "" && j.Use != "sig") || len(out) == 100 {
			continue
		}
		k := key{kid: j.Kid, alg: j.Alg}
		switch {
		case j.Kty == "RSA" && (j.Alg == "" || j.Alg == "RS256"):
			n, err1 := decode(strings.TrimRight(j.N, "="))
			e, err2 := decode(strings.TrimRight(j.E, "="))
			exp := new(big.Int).SetBytes(e)
			if err1 != nil || err2 != nil || !exp.IsInt64() || exp.Int64() < 3 || exp.Int64() > 1<<31-1 || exp.Bit(0) == 0 {
				continue
			}
			k.rsa = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(exp.Int64())}
			if bits := k.rsa.N.BitLen(); bits < 2048 || bits > 8192 {
				continue
			}
		case j.Kty == "EC" && j.Crv == "P-256" && (j.Alg == "" || j.Alg == "ES256"):
			x, err1 := decode(strings.TrimRight(j.X, "="))
			y, err2 := decode(strings.TrimRight(j.Y, "="))
			if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
				continue
			}
			pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...)) // checks that the point is on the curve
			if err != nil {
				continue
			}
			k.ec = pub
		default:
			continue
		}
		out = append(out, k)
	}
	return out
}

// checks reports whether the key made this signature. The type of the key decides which check runs, never the token.
func (k *key) checks(alg string, signed, sig []byte) bool {
	if k.alg != "" && k.alg != alg {
		return false
	}
	h := sha256.Sum256(signed)
	switch {
	case alg == "RS256" && k.rsa != nil:
		return rsa.VerifyPKCS1v15(k.rsa, crypto.SHA256, h[:], sig) == nil
	case alg == "ES256" && k.ec != nil && len(sig) == 64:
		return ecdsa.Verify(k.ec, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
	}
	return false
}

// ---------- claims ----------

// Claims are what a token says. Names are compared exactly.
type Claims map[string]any

func parseClaims(b []byte) (Claims, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var c Claims
	if d.Decode(&c) != nil || c == nil || d.More() {
		return nil, refuse("this is not an identity token")
	}
	return c, nil
}

// String returns a claim as text. Some platforms send numbers and yes/no values as text, others don't.
func (c Claims) String(name string) string {
	switch v := c[name].(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	case bool:
		if v {
			return "true"
		}
		return "false"
	}
	return ""
}

// Strings returns a claim that can be one text or a list of them.
func (c Claims) Strings(name string) []string {
	switch v := c[name].(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// Time returns a claim that holds a moment.
func (c Claims) Time(name string) (time.Time, bool) {
	n, ok := c[name].(json.Number)
	if !ok {
		return time.Time{}, false
	}
	f, err := n.Float64()
	if err != nil || f <= 0 || f > 1e11 {
		return time.Time{}, false
	}
	return time.Unix(int64(f), 0), true
}

// ---------- tokens ----------

type parts struct {
	alg, kid string
	claims   Claims
	signed   []byte
	sig      []byte
}

func split(raw string) (*parts, error) {
	bad := refuse("this is not an identity token")
	if len(raw) > maxToken {
		return nil, refuse("the identity token is too large")
	}
	s := strings.Split(raw, ".")
	if len(s) != 3 {
		return nil, bad
	}
	head, err1 := decode(s[0])
	body, err2 := decode(s[1])
	sig, err3 := decode(s[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, bad
	}
	h, err := parseClaims(head)
	if err != nil {
		return nil, err
	}
	if _, ok := h["crit"]; ok { // "refuse this if you don't understand it", and we don't
		return nil, bad
	}
	c, err := parseClaims(body)
	if err != nil {
		return nil, err
	}
	return &parts{alg: h.String("alg"), kid: h.String("kid"), claims: c, signed: []byte(s[0] + "." + s[1]), sig: sig}, nil
}

// Unverified reads a token WITHOUT checking anything. It is only good for finding out whom to ask.
func Unverified(raw string) (Claims, error) {
	t, err := split(raw)
	if err != nil {
		return nil, err
	}
	return t.claims, nil
}

// ID names a token for spotting a second use: its jti, or a hash of what was signed. The signature isn't part of the
// hash because one content can have several valid ones.
func ID(raw string) string {
	t, err := split(raw)
	if err != nil {
		return ""
	}
	if j := t.claims.String("jti"); j != "" {
		return "jti:" + j
	}
	h := sha256.Sum256(t.signed)
	return "sha256:" + hex.EncodeToString(h[:])
}

// Verify checks a token: signed by the issuer, for one of the audiences, valid now.
func (c *Client) Verify(ctx context.Context, issuer, raw string, audience ...string) (Claims, error) {
	t, err := split(raw)
	if err != nil {
		return nil, err
	}
	if t.alg != "RS256" && t.alg != "ES256" { // before anything else: "none" and the shared-secret kinds must never get further
		return nil, refuse("the token is signed with %.20q; envx accepts RS256 and ES256", t.alg)
	}
	p, err := c.load(ctx, issuer, t.kid)
	if err != nil {
		return nil, err
	}
	if err := p.signed(t); err != nil {
		return nil, err
	}
	if iss := t.claims.String("iss"); iss != p.Issuer {
		return nil, refuse("the token comes from %.200s, not from %s", iss, p.Issuer)
	}
	if err := checkAudience(t.claims, audience); err != nil {
		return nil, err
	}
	return t.claims, c.checkTime(t.claims)
}

func (p *Provider) signed(t *parts) error {
	var use []*key
	for i := range p.keys {
		k := &p.keys[i]
		if (t.alg == "RS256") == (k.rsa != nil) && (t.kid == "" || k.kid == t.kid) {
			use = append(use, k)
		}
	}
	if len(use) == 0 {
		return refuse("the token is signed with a key that %s doesn't publish", p.Issuer)
	}
	if t.kid == "" && len(use) > 1 {
		return refuse("the token doesn't say which key signed it")
	}
	for _, k := range use {
		if k.checks(t.alg, t.signed, t.sig) {
			return nil
		}
	}
	return refuse("the token's signature is not valid")
}

func checkAudience(c Claims, want []string) error {
	aud := c.Strings("aud")
	for _, w := range want {
		for _, a := range aud {
			if a != w || w == "" {
				continue
			}
			if len(aud) > 1 && c.String("azp") != w {
				return refuse("the token was made for several services at once")
			}
			return nil
		}
	}
	first := ""
	if len(want) > 0 {
		first = want[0]
	}
	return refuse("the token was made for %.200s, not for %s", orNobody(strings.Join(aud, ", ")), orNobody(first))
}

func orNobody(s string) string {
	if s == "" {
		return "nobody in particular"
	}
	return s
}

func (c *Client) checkTime(cl Claims) error {
	n := c.Now()
	exp, ok := cl.Time("exp")
	if !ok {
		return refuse("the token has no end date")
	}
	if n.After(exp.Add(leeway)) {
		return refuse("the token expired at %s; ask for a new one", exp.UTC().Format("15:04:05 on 2 January 2006 UTC"))
	}
	for _, name := range []string{"nbf", "iat"} {
		if _, sent := cl[name]; !sent && name == "nbf" {
			continue
		}
		at, ok := cl.Time(name)
		if !ok {
			return refuse("the token doesn't say when it was made")
		}
		if at.After(n.Add(leeway)) {
			return refuse("the token is not valid yet; compare the clocks of both servers")
		}
	}
	return nil
}
