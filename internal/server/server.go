// Package server implements the envx HTTP API and hosts the embedded web UI.
package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/brittytino/envx/internal/brand"
	"github.com/brittytino/envx/internal/db"
	"github.com/brittytino/envx/internal/vault"
)

type Config struct {
	Addr      string // listen address
	DataDir   string
	PublicURL string // e.g. https://env.example.com (used for invite links, secure cookies)
	Signup    string // "invite" (default) or "open"
	// TrustProxy makes the server believe X-Forwarded-For. Enable ONLY behind a reverse proxy you control.
	TrustProxy bool

	// GitHub OAuth login (optional). Create an OAuth App and set both values.
	GitHubClientID, GitHubClientSecret string
	// Override for GitHub Enterprise Server (and for tests).
	GitHubURL, GitHubAPI string
	// SyncDelay debounces automatic GitHub syncs (default 3s).
	SyncDelay time.Duration

	// SetupCode, when set, must be entered to create the very first account. It stops a stranger from
	// claiming a freshly deployed public server.
	SetupCode string
	// SMTPURL (smtp://user:pass@host:587 or smtps://…:465) enables invite e-mails and password resets.
	SMTPURL, SMTPFrom string
	// AllowPrivateWebhooks permits http:// and private/loopback webhook targets.
	AllowPrivateWebhooks bool
}

func ConfigFromEnv() Config {
	get := func(k, d string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return d
	}
	return Config{
		Addr:       get("ENVX_ADDR", ":8080"),
		DataDir:    get("ENVX_DATA_DIR", "./data"),
		PublicURL:  strings.TrimRight(get("ENVX_PUBLIC_URL", ""), "/"),
		Signup:     get("ENVX_SIGNUP", "invite"),
		TrustProxy: os.Getenv("ENVX_TRUST_PROXY") == "1",

		GitHubClientID:     os.Getenv("ENVX_GITHUB_CLIENT_ID"),
		GitHubClientSecret: os.Getenv("ENVX_GITHUB_CLIENT_SECRET"),
		GitHubURL:          get("ENVX_GITHUB_URL", "https://github.com"),
		GitHubAPI:          get("ENVX_GITHUB_API", "https://api.github.com"),

		SetupCode:            os.Getenv("ENVX_SETUP_CODE"),
		SMTPURL:              os.Getenv("ENVX_SMTP_URL"),
		SMTPFrom:             os.Getenv("ENVX_SMTP_FROM"),
		AllowPrivateWebhooks: os.Getenv("ENVX_ALLOW_PRIVATE_WEBHOOKS") == "1",
	}
}

type App struct {
	db  *sql.DB
	v   *vault.Vault
	cfg Config
	rl  *limiter

	cliAuth cliAuthStore // pending browser-approved CLI logins
	sync    syncState    // GitHub sync coordination
}

// New opens storage and builds the HTTP handler.
func New(cfg Config, ui fs.FS) (*App, http.Handler, error) {
	d, err := db.Open(cfg.DataDir)
	if err != nil {
		return nil, nil, err
	}
	v, err := vault.Load(cfg.DataDir)
	if err != nil {
		return nil, nil, err
	}
	a := &App{db: d, v: v, cfg: cfg, rl: newLimiter()}
	a.cliAuth.init()
	a.sync.init()
	if cfg.SyncDelay > 0 {
		a.sync.delay = cfg.SyncDelay
	}
	return a, a.routes(ui), nil
}

func Run(cfg Config, ui fs.FS) error {
	a, h, err := New(cfg, ui)
	if err != nil {
		return err
	}
	defer a.db.Close()
	go a.janitor()
	srv := &http.Server{
		Addr: cfg.Addr, Handler: h,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second,
	}
	go func() {
		c := make(chan os.Signal, 1)
		signal.Notify(c, os.Interrupt, syscall.SIGTERM)
		<-c
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
	}()
	log.Printf("%s %s listening on %s (data: %s, signup: %s)", brand.Name, brand.Version, cfg.Addr, cfg.DataDir, cfg.Signup)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// ---------- plumbing ----------

type apiErr struct {
	code int
	msg  string
}

func (e *apiErr) Error() string { return e.msg }
func errf(code int, f string, a ...any) *apiErr {
	return &apiErr{code, fmt.Sprintf(f, a...)}
}

var (
	errNotFound  = errf(404, "not found")
	errForbidden = errf(403, "you don't have permission to do that")
	errAuth      = errf(401, "authentication required")
)

type Principal struct {
	User      *User  // nil for service tokens
	Tok       *Token // the token used
	ViaCookie bool
	IP        string
}

type User struct {
	ID, Email, Name string
}
type Token struct {
	ID, Kind, Name, UserID, ProjectID, EnvID, ServiceID string
}

func (p *Principal) Actor() string {
	if p.User != nil {
		return p.User.Email
	}
	if p.Tok != nil {
		return "token:" + p.Tok.Name
	}
	return "anonymous"
}

type hfn func(w http.ResponseWriter, r *http.Request, p *Principal) error

// api wraps a handler with authentication, CSRF protection and error mapping.
func (a *App) api(auth bool, fn hfn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
		p := a.authenticate(r)
		if p == nil {
			p = &Principal{}
		}
		p.IP = a.clientIP(r)
		if auth && p.Tok == nil {
			writeErr(w, errAuth)
			return
		}
		if p.ViaCookie && r.Method != http.MethodGet && r.Header.Get("X-Requested-With") != brand.Name {
			writeErr(w, errf(403, "missing CSRF header"))
			return
		}
		if err := fn(w, r, p); err != nil {
			writeErr(w, err)
		}
	}
}

func writeErr(w http.ResponseWriter, err error) {
	var ae *apiErr
	if !errors.As(err, &ae) {
		var mb *http.MaxBytesError
		if errors.As(err, &mb) {
			ae = errf(413, "request too large")
		} else {
			log.Printf("internal error: %v", err)
			ae = errf(500, "internal error")
		}
	}
	writeJSON(w, ae.code, map[string]string{"error": ae.msg})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func readJSON(r *http.Request, v any) error {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return err
	}
	if len(b) == 0 {
		return nil
	}
	if err := json.Unmarshal(b, v); err != nil {
		return errf(400, "invalid JSON body")
	}
	return nil
}

func (a *App) clientIP(r *http.Request) string {
	if f := r.Header.Get("X-Forwarded-For"); f != "" && a.cfg.TrustProxy {
		parts := strings.Split(f, ",")
		return strings.TrimSpace(parts[len(parts)-1]) // the hop our own proxy appended
	}
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func now() int64 { return time.Now().Unix() }

func newID() string {
	b := make([]byte, 10)
	rand.Read(b)
	return strings.ToLower(base32(b))
}

func base32(b []byte) string {
	const al = "abcdefghijklmnopqrstuvwxyz234567"
	var out []byte
	var buf, bits uint
	for _, c := range b {
		buf = buf<<8 | uint(c)
		bits += 8
		for bits >= 5 {
			out = append(out, al[(buf>>(bits-5))&31])
			bits -= 5
		}
	}
	if bits > 0 {
		out = append(out, al[(buf<<(5-bits))&31])
	}
	return string(out)
}

func newToken(prefix string) string {
	b := make([]byte, 32)
	rand.Read(b)
	return prefix + "_" + base64.RawURLEncoding.EncodeToString(b)
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)

func slugify(s string) string {
	s = strings.Trim(slugRe.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if len(s) > 40 {
		s = strings.Trim(s[:40], "-")
	}
	return s
}

func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE")
}

// ---------- rate limiting ----------

type limiter struct {
	mu sync.Mutex
	m  map[string][]time.Time
}

func newLimiter() *limiter { return &limiter{m: map[string][]time.Time{}} }

func (l *limiter) allow(key string, max int, window time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cut := time.Now().Add(-window)
	var keep []time.Time
	for _, t := range l.m[key] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	if len(keep) >= max {
		l.m[key] = keep
		return false
	}
	l.m[key] = append(keep, time.Now())
	if len(l.m) > 10000 { // bound memory
		l.m = map[string][]time.Time{key: l.m[key]}
	}
	return true
}

// ---------- authentication ----------

const cookieName = "envx_session"

func (a *App) authenticate(r *http.Request) *Principal {
	var raw string
	cookie := false
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		raw = strings.TrimSpace(h[7:])
	} else if c, err := r.Cookie(cookieName); err == nil {
		raw, cookie = c.Value, true
	}
	if raw == "" {
		return nil
	}
	var t Token
	var exp, last int64
	err := a.db.QueryRow(`SELECT id,kind,name,user_id,project_id,env_id,service_id,expires_at,last_used FROM tokens WHERE hash=?`,
		hashToken(raw)).Scan(&t.ID, &t.Kind, &t.Name, &t.UserID, &t.ProjectID, &t.EnvID, &t.ServiceID, &exp, &last)
	if err != nil || (exp != 0 && exp < now()) {
		return nil
	}
	if last < now()-300 {
		a.db.Exec(`UPDATE tokens SET last_used=? WHERE id=?`, now(), t.ID)
	}
	p := &Principal{Tok: &t, ViaCookie: cookie}
	if t.UserID != "" {
		var u User
		if a.db.QueryRow(`SELECT id,email,name FROM users WHERE id=?`, t.UserID).Scan(&u.ID, &u.Email, &u.Name) != nil {
			return nil
		}
		p.User = &u
	}
	return p
}

func (a *App) audit(p *Principal, orgID, projID, action, target, detail string) {
	if len(detail) > 600 {
		detail = detail[:600] + "…"
	}
	_, err := a.db.Exec(`INSERT INTO audit(org_id,project_id,actor,action,target,detail,ip,at) VALUES(?,?,?,?,?,?,?,?)`,
		orgID, projID, p.Actor(), action, target, detail, p.IP, now())
	if err != nil {
		log.Printf("audit: %v", err)
	}
}

// ---------- roles ----------

var rank = map[string]int{"viewer": 1, "member": 2, "admin": 3, "owner": 4}

func validRole(r string) bool { _, ok := rank[r]; return ok }

type Org struct {
	ID, Name, Slug string
	Personal       bool
}

// orgFor returns the org and the caller's role. Only human members have access.
func (a *App) orgFor(p *Principal, slug string) (*Org, string, error) {
	if p.User == nil {
		return nil, "", errForbidden
	}
	var o Org
	var role string
	err := a.db.QueryRow(`SELECT o.id,o.name,o.slug,o.personal,m.role FROM orgs o JOIN members m ON m.org_id=o.id AND m.user_id=? WHERE o.slug=?`,
		p.User.ID, slug).Scan(&o.ID, &o.Name, &o.Slug, &o.Personal, &role)
	if err != nil {
		return nil, "", errNotFound
	}
	return &o, role, nil
}

type Project struct {
	ID, OrgID, Name, Slug, RepoURL string
	Wrapped                        []byte
}

type Access struct {
	Org  *Org
	Proj *Project
	Role string // viewer|member|admin|owner, or "service"
	Tok  *Token
}

func (a *App) projectFor(p *Principal, orgSlug, projSlug string) (*Access, error) {
	var o Org
	err := a.db.QueryRow(`SELECT id,name,slug,personal FROM orgs WHERE slug=?`, orgSlug).Scan(&o.ID, &o.Name, &o.Slug, &o.Personal)
	if err != nil {
		return nil, errNotFound
	}
	var pr Project
	err = a.db.QueryRow(`SELECT id,org_id,name,slug,repo_url,wrapped_dek FROM projects WHERE org_id=? AND slug=?`, o.ID, projSlug).
		Scan(&pr.ID, &pr.OrgID, &pr.Name, &pr.Slug, &pr.RepoURL, &pr.Wrapped)
	if err != nil {
		return nil, errNotFound
	}
	acc := &Access{Org: &o, Proj: &pr}
	if p.User != nil {
		err := a.db.QueryRow(`SELECT role FROM members WHERE org_id=? AND user_id=?`, o.ID, p.User.ID).Scan(&acc.Role)
		if err != nil {
			return nil, errNotFound
		}
	} else if p.Tok != nil && p.Tok.Kind == "service" && p.Tok.ProjectID == pr.ID {
		acc.Role, acc.Tok = "service", p.Tok
	} else {
		return nil, errNotFound
	}
	return acc, nil
}

func (acc *Access) atLeast(role string) bool { return rank[acc.Role] >= rank[role] }

type Env struct {
	ID, Slug, Name, ReadRole, WriteRole string
	Position                            int
	Approval                            bool // writes need a second person
}

// envAliases lets other common names (and envx's own names before v0.2) find the standard environments.
var envAliases = map[string]string{"development": "dev", "staging": "stage", "production": "main", "prod": "main",
	"dev": "development", "stage": "staging", "main": "production"}

func (a *App) envFor(projID, slug string) (*Env, error) {
	e, err := a.envExact(projID, slug)
	if err != nil && envAliases[slug] != "" {
		if e, err2 := a.envExact(projID, envAliases[slug]); err2 == nil {
			return e, nil
		}
	}
	return e, err
}

func (a *App) envExact(projID, slug string) (*Env, error) {
	var e Env
	err := a.db.QueryRow(`SELECT id,slug,name,read_role,write_role,position,approval FROM environments WHERE project_id=? AND slug=?`, projID, slug).
		Scan(&e.ID, &e.Slug, &e.Name, &e.ReadRole, &e.WriteRole, &e.Position, &e.Approval)
	if err != nil {
		return nil, errf(404, "environment %q not found", slug)
	}
	return &e, nil
}

// serviceFor maps a service name to its id. The empty name is the shared scope.
func (a *App) serviceFor(projID, name string) (string, error) {
	if name == "" || name == "shared" {
		return "", nil
	}
	var id string
	if a.db.QueryRow(`SELECT id FROM services WHERE project_id=? AND name=?`, projID, name).Scan(&id) != nil {
		return "", errf(404, "service %q not found", name)
	}
	return id, nil
}

func (acc *Access) canRead(e *Env, serviceID string) bool {
	if acc.Role == "service" {
		t := acc.Tok
		if t.EnvID != "" && t.EnvID != e.ID {
			return false
		}
		return t.ServiceID == "" || t.ServiceID == serviceID
	}
	return rank[acc.Role] >= rank[e.ReadRole]
}

// canPropose: where a second person approves every change anyway, any member may ask for one,
// even in an environment they can't open. They only ever see the values they typed themselves.
func (acc *Access) canPropose(e *Env) bool {
	return e.Approval && acc.Role != "service" && rank[acc.Role] >= rank["member"]
}

func (acc *Access) canWrite(e *Env) bool {
	return acc.Role != "service" && rank[acc.Role] >= rank[e.WriteRole]
}

// ---------- routes ----------

func (a *App) routes(ui fs.FS) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })

	// auth & session
	mux.HandleFunc("GET /api/config", a.api(false, a.handleConfig))
	mux.HandleFunc("POST /api/auth/signup", a.api(false, a.handleSignup))
	mux.HandleFunc("POST /api/auth/login", a.api(false, a.handleLogin))
	mux.HandleFunc("POST /api/auth/logout", a.api(false, a.handleLogout))
	mux.HandleFunc("GET /api/me", a.api(true, a.handleMe))
	mux.HandleFunc("POST /api/me/password", a.api(true, a.handlePassword))
	mux.HandleFunc("GET /api/auth/github/start", a.api(false, a.handleGitHubStart))
	mux.HandleFunc("GET /api/auth/github/callback", a.api(false, a.handleGitHubCallback))
	mux.HandleFunc("POST /api/auth/cli/start", a.api(false, a.handleCLIStart))
	mux.HandleFunc("POST /api/auth/cli/poll", a.api(false, a.handleCLIPoll))
	mux.HandleFunc("POST /api/auth/cli/approve", a.api(true, a.handleCLIApprove))
	mux.HandleFunc("POST /api/auth/forgot", a.api(false, a.handleForgot))
	mux.HandleFunc("POST /api/auth/reset", a.api(false, a.handleReset))
	mux.HandleFunc("GET /api/me/sessions", a.api(true, a.handleSessions))
	mux.HandleFunc("DELETE /api/me/sessions/{id}", a.api(true, a.handleSessionDelete))
	mux.HandleFunc("POST /api/me/2fa/setup", a.api(true, a.handle2FASetup))
	mux.HandleFunc("POST /api/me/2fa/enable", a.api(true, a.handle2FAEnable))
	mux.HandleFunc("POST /api/me/2fa/disable", a.api(true, a.handle2FADisable))
	mux.HandleFunc("GET /api/invites/{token}", a.api(false, a.handleInviteInfo))
	mux.HandleFunc("POST /api/invites/{token}/accept", a.api(true, a.handleInviteAccept))

	// orgs
	mux.HandleFunc("POST /api/orgs", a.api(true, a.handleOrgCreate))
	mux.HandleFunc("GET /api/orgs/{org}", a.api(true, a.handleOrgGet))
	mux.HandleFunc("POST /api/orgs/{org}/invites", a.api(true, a.handleInviteCreate))
	mux.HandleFunc("DELETE /api/orgs/{org}/invites/{id}", a.api(true, a.handleInviteDelete))
	mux.HandleFunc("PATCH /api/orgs/{org}/members/{uid}", a.api(true, a.handleMemberUpdate))
	mux.HandleFunc("DELETE /api/orgs/{org}/members/{uid}", a.api(true, a.handleMemberDelete))
	mux.HandleFunc("GET /api/orgs/{org}/audit", a.api(true, a.handleAudit))

	// projects
	pp := "/api/orgs/{org}/projects"
	mux.HandleFunc("GET "+pp, a.api(true, a.handleProjectList))
	mux.HandleFunc("POST "+pp, a.api(true, a.handleProjectCreate))
	mux.HandleFunc("GET "+pp+"/{proj}", a.api(true, a.handleProjectGet))
	mux.HandleFunc("PATCH "+pp+"/{proj}", a.api(true, a.handleProjectUpdate))
	mux.HandleFunc("DELETE "+pp+"/{proj}", a.api(true, a.handleProjectDelete))
	mux.HandleFunc("POST "+pp+"/{proj}/services", a.api(true, a.handleServiceCreate))
	mux.HandleFunc("PATCH "+pp+"/{proj}/services/{svc}", a.api(true, a.handleServiceUpdate))
	mux.HandleFunc("DELETE "+pp+"/{proj}/services/{svc}", a.api(true, a.handleServiceDelete))
	mux.HandleFunc("POST "+pp+"/{proj}/envs", a.api(true, a.handleEnvCreate))
	mux.HandleFunc("PATCH "+pp+"/{proj}/envs/{env}", a.api(true, a.handleEnvUpdate))
	mux.HandleFunc("DELETE "+pp+"/{proj}/envs/{env}", a.api(true, a.handleEnvDelete))
	mux.HandleFunc("GET "+pp+"/{proj}/github", a.api(true, a.handleGitHubGet))
	mux.HandleFunc("PUT "+pp+"/{proj}/github", a.api(true, a.handleGitHubConnect))
	mux.HandleFunc("DELETE "+pp+"/{proj}/github", a.api(true, a.handleGitHubDisconnect))
	mux.HandleFunc("POST "+pp+"/{proj}/github/targets", a.api(true, a.handleTargetCreate))
	mux.HandleFunc("DELETE "+pp+"/{proj}/github/targets/{id}", a.api(true, a.handleTargetDelete))
	mux.HandleFunc("POST "+pp+"/{proj}/github/sync", a.api(true, a.handleSyncNow))
	mux.HandleFunc("GET "+pp+"/{proj}/tokens", a.api(true, a.handleTokenList))
	mux.HandleFunc("POST "+pp+"/{proj}/tokens", a.api(true, a.handleTokenCreate))
	mux.HandleFunc("DELETE "+pp+"/{proj}/tokens/{id}", a.api(true, a.handleTokenDelete))

	// change requests & webhooks
	mux.HandleFunc("GET "+pp+"/{proj}/changes", a.api(true, a.handleChangeList))
	mux.HandleFunc("GET "+pp+"/{proj}/changes/{id}", a.api(true, a.handleChangeGet))
	mux.HandleFunc("POST "+pp+"/{proj}/changes/{id}/{verb}", a.api(true, a.handleChangeReview))
	mux.HandleFunc("GET "+pp+"/{proj}/webhooks", a.api(true, a.handleWebhookList))
	mux.HandleFunc("POST "+pp+"/{proj}/webhooks", a.api(true, a.handleWebhookCreate))
	mux.HandleFunc("POST "+pp+"/{proj}/webhooks/{id}/test", a.api(true, a.handleWebhookTest))
	mux.HandleFunc("DELETE "+pp+"/{proj}/webhooks/{id}", a.api(true, a.handleWebhookDelete))

	// secrets
	mux.HandleFunc("GET "+pp+"/{proj}/secrets", a.api(true, a.handleSecretsList))
	mux.HandleFunc("PUT "+pp+"/{proj}/secrets", a.api(true, a.handleSecretsPut))
	mux.HandleFunc("POST "+pp+"/{proj}/secrets/import", a.api(true, a.handleSecretsImport))
	mux.HandleFunc("GET "+pp+"/{proj}/secrets/export", a.api(true, a.handleSecretsExport))
	mux.HandleFunc("GET "+pp+"/{proj}/secrets/history", a.api(true, a.handleSecretsHistory))
	mux.HandleFunc("POST "+pp+"/{proj}/secrets/rollback", a.api(true, a.handleSecretsRollback))
	mux.HandleFunc("GET "+pp+"/{proj}/secrets/drift", a.api(true, a.handleSecretsDrift))

	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { writeErr(w, errNotFound) })

	static := http.FileServerFS(ui)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		static.ServeHTTP(w, r)
	})
	return secureHeaders(mux)
}

func secureHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		next.ServeHTTP(w, r)
	})
}
