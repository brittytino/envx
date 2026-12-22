// Package oidctest is a small identity provider for tests. It signs real tokens with real keys.
package oidctest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"
)

var (
	once       sync.Once
	key1, key2 *rsa.PrivateKey
	ecKey      *ecdsa.PrivateKey
)

// Provider answers like Okta or Keycloak: discovery, keys, token endpoint and userinfo.
type Provider struct {
	*httptest.Server
	Client, Secret string // what the token endpoint accepts

	mu       sync.Mutex
	kids     map[string]any // published keys
	fetched  int
	down     bool
	doc      map[string]any // overrides in the discovery document
	userinfo map[string]any
	next     map[string]any // claims for the next sign-in
	last     url.Values     // what the token endpoint received
	jti      int
}

func New(t testing.TB) *Provider {
	once.Do(func() {
		key1, _ = rsa.GenerateKey(rand.Reader, 2048)
		key2, _ = rsa.GenerateKey(rand.Reader, 2048)
		ecKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	})
	p := &Provider{Client: "envx-app", Secret: "s3cret +/&", kids: map[string]any{"one": key1, "ec": ecKey}}
	mux := http.NewServeMux()
	send := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.fetched++
		if p.down {
			send(w, 503, nil)
			return
		}
		d := map[string]any{"issuer": p.URL, "authorization_endpoint": p.URL + "/authorize", "token_endpoint": p.URL + "/token",
			"userinfo_endpoint": p.URL + "/userinfo", "jwks_uri": p.URL + "/keys"}
		maps.Copy(d, p.doc)
		send(w, 200, d)
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		keys := []any{map[string]any{"kty": "oct", "kid": "shared", "k": "c2VjcmV0"}, map[string]any{"kty": "RSA", "kid": "broken", "n": 5}}
		for kid, k := range p.kids {
			keys = append(keys, JWK(kid, k))
		}
		send(w, 200, map[string]any{"keys": keys})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		id, secret, _ := r.BasicAuth()
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
		if id == "" {
			id, secret = r.Form.Get("client_id"), r.Form.Get("client_secret")
		}
		p.mu.Lock()
		p.last = r.Form
		claims := p.next
		p.mu.Unlock()
		switch {
		case id != p.Client || secret != p.Secret:
			send(w, 401, map[string]any{"error": "invalid_client", "error_description": "wrong secret"})
		case r.Form.Get("code") != "good-code" || claims == nil:
			send(w, 400, map[string]any{"error": "invalid_grant", "error_description": "unknown code"})
		default:
			raw, _ := claims["raw"].(string) // a test's own token
			if raw == "" {
				raw = p.Token(claims)
			}
			send(w, 200, map[string]any{"id_token": raw, "access_token": "access", "token_type": "Bearer"})
		}
	})
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer access" || p.userinfo == nil {
			send(w, 401, nil)
			return
		}
		send(w, 200, p.userinfo)
	})
	p.Server = httptest.NewServer(mux)
	t.Cleanup(p.Close)
	return p
}

func (p *Provider) Set(f func(*Provider)) { p.mu.Lock(); defer p.mu.Unlock(); f(p) }

// Rotate replaces the RSA key "one" with "two".
func (p *Provider) Rotate() {
	p.Set(func(p *Provider) { delete(p.kids, "one"); p.kids["two"] = key2 })
}
func (p *Provider) Down(d bool)                 { p.Set(func(p *Provider) { p.down = d }) }
func (p *Provider) Document(m map[string]any)   { p.Set(func(p *Provider) { p.doc = m }) }
func (p *Provider) UserInfo(m map[string]any)   { p.Set(func(p *Provider) { p.userinfo = m }) }
func (p *Provider) NextSignIn(m map[string]any) { p.Set(func(p *Provider) { p.next = m }) }
func (p *Provider) Publish(kid string, k any)   { p.Set(func(p *Provider) { p.kids[kid] = k }) }

// Fetched is how often the discovery document was asked for.
func (p *Provider) Fetched() (n int) { p.Set(func(p *Provider) { n = p.fetched }); return }

// Received is the last request to the token endpoint.
func (p *Provider) Received() (v url.Values) { p.Set(func(p *Provider) { v = p.last }); return }

// JWK is how a public key is published.
func JWK(kid string, k any) map[string]any {
	b := base64.RawURLEncoding.EncodeToString
	switch k := k.(type) {
	case *rsa.PrivateKey:
		return map[string]any{"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "n": b(k.N.Bytes()), "e": b(big.NewInt(int64(k.E)).Bytes())}
	case *ecdsa.PrivateKey:
		pt, _ := k.PublicKey.Bytes()
		return map[string]any{"kty": "EC", "kid": kid, "crv": "P-256", "x": b(pt[1:33]), "y": b(pt[33:])}
	}
	return nil
}

// Token signs claims with the provider's current RSA key. Claims set to nil are left out.
func (p *Provider) Token(claims map[string]any) string {
	kid := "one"
	p.Set(func(p *Provider) {
		if p.kids["one"] == nil {
			kid = "two"
		}
	})
	return p.TokenWith("RS256", kid, claims)
}

// TokenWith signs with any algorithm and key name, including the ones that must be refused.
func (p *Provider) TokenWith(alg, kid string, claims map[string]any) string {
	n := time.Now().Unix()
	c := map[string]any{"iss": p.URL, "iat": n, "exp": n + 300}
	p.Set(func(p *Provider) { p.jti++; c["jti"] = "id-" + big.NewInt(int64(p.jti)).String() })
	for k, v := range claims {
		if c[k] = v; v == nil {
			delete(c, k)
		}
	}
	head := map[string]any{"alg": alg, "typ": "JWT"}
	if kid != "" {
		head["kid"] = kid
	}
	b := base64.RawURLEncoding.EncodeToString
	hb, _ := json.Marshal(head)
	cb, _ := json.Marshal(c)
	signed := b(hb) + "." + b(cb)
	h := sha256.Sum256([]byte(signed))
	var sig []byte
	switch alg {
	case "RS256":
		k := key1
		if kid == "two" {
			k = key2
		}
		sig, _ = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, h[:])
	case "ES256":
		r, s, _ := ecdsa.Sign(rand.Reader, ecKey, h[:])
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	case "HS256": // the classic trick: the public key as the shared secret
		der, _ := x509.MarshalPKIXPublicKey(&key1.PublicKey)
		m := hmac.New(sha256.New, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
		m.Write([]byte(signed))
		sig = m.Sum(nil)
	}
	return signed + "." + b(sig)
}
