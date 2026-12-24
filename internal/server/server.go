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
	"net/netip"
	"os"
	"os/signal"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/brittytino/envx/internal/brand"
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
	// Single sign-on (OpenID Connect). The server administrator can set the same things in the web app.
	OIDCIssuer, OIDCClientID, OIDCClientSecret string
	// Scheduled copies of the database.
	BackupDir               string
	BackupHours, BackupKeep int
	// AppHosts are websites, next to claude.ai, that people may connect to envx as an app (MCP).
	AppHosts []string
	// HostingAPI replaces the address of a hosting provider's API (for tests).
	HostingAPI map[string]string
	// MetricsToken protects GET /metrics; without it the page doesn't exist.
	MetricsToken string
	// LogRequests writes one line per request to the server's log.
	LogRequests bool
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
	num := func(k string, d int) int {
		if n, err := strconv.Atoi(os.Getenv(k)); err == nil && n > 0 {
			return n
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
		OIDCIssuer:           strings.TrimRight(os.Getenv("ENVX_OIDC_ISSUER"), "/"),
		OIDCClientID:         os.Getenv("ENVX_OIDC_CLIENT_ID"),
		OIDCClientSecret:     os.Getenv("ENVX_OIDC_CLIENT_SECRET"),
		BackupDir:            os.Getenv("ENVX_BACKUP_DIR"),
		BackupHours:          num("ENVX_BACKUP_HOURS", 24),
		BackupKeep:           num("ENVX_BACKUP_KEEP", 7),
		AppHosts:             strings.FieldsFunc(strings.ToLower(os.Getenv("ENVX_APP_HOSTS")), func(r rune) bool { return r == ',' || r == ' ' }),
		MetricsToken:         os.Getenv("ENVX_METRICS_TOKEN"),
		LogRequests:          os.Getenv("ENVX_LOG_REQUESTS") == "1",
		AllowPrivateWebhooks: os.Getenv("ENVX_ALLOW_PRIVATE_WEBHOOKS") == "1",
	}
}

type App struct {
	db  *sql.DB
	v   *vault.Vault
	cfg Config
	rl  *limiter

	cliAuth cliAuthStore // pending browser-approved CLI logins
	otp     otpStore     // signed in with GitHub, still owes a two-factor code
	waiting connectStore // GitHub accounts that wait for their owner to sign in once
	links   linkStore    // connecting an outside account to a signed-in person
	fed     federation   // identity providers for single sign-on and keyless CI
	sync    syncState    // GitHub sync coordination
	hooks   hookQueues   // webhook deliveries under way
	apps    appStore     // apps like Claude that are being connected
	hosting syncState    // copies at hosting providers
	mux     *http.ServeMux

	ctx     context.Context
	stop    context.CancelFunc
	auditMu sync.Mutex
	sealKey []byte   // seals the audit log
	keys    keyGate  // project keys while they are being replaced
	ops     opsState // metrics, backups, readiness
}

// New opens storage and builds the HTTP handler.
func New(cfg Config, ui fs.FS) (*App, http.Handler, error) {
	d, v, err := openStore(cfg.DataDir) // checks the master key before it changes anything
	if err != nil {
		return nil, nil, err
	}
	a := &App{db: d, v: v, cfg: cfg, rl: newLimiter()}
	a.ctx, a.stop = context.WithCancel(context.Background())
	a.cliAuth.init()
	a.otp.init()
	a.sync.init()
	a.hosting.init()
	a.apps.init()
	if a.sealKey, err = a.serverKey("audit_seal"); err != nil {
		return nil, nil, err
	}
	if cfg.SyncDelay > 0 {
		a.sync.delay, a.hosting.delay = cfg.SyncDelay, cfg.SyncDelay
	}
	return a, a.routes(ui), nil
}

func Run(cfg Config, ui fs.FS) error {
	lock, err := lockData(cfg.DataDir, 15*time.Second)
	if err != nil {
		return err
	}
	defer lock.Close()
	a, h, err := New(cfg, ui)
	if err != nil {
		return err
	}
	defer a.db.Close()
	defer a.stop()
	go a.janitor()
	go a.streamAudit()
	go a.syncLoop()
	go a.hostingLoop()
	go a.backupLoop()
	srv := &http.Server{
		Addr: cfg.Addr, Handler: h,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second,
	}
	drained := make(chan struct{})
	go func() {
		c := make(chan os.Signal, 1)
		signal.Notify(c, os.Interrupt, syscall.SIGTERM)
		<-c
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
		close(drained)
	}()
	if host, _, _ := net.SplitHostPort(cfg.Addr); cfg.SetupCode == "" && host != "localhost" && !net.ParseIP(host).IsLoopback() {
		var n int
		if a.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n) == nil && n == 0 {
			log.Printf("WARNING: whoever opens this server first becomes its administrator. If others can reach it, stop it and set ENVX_SETUP_CODE")
		}
	}
	log.Printf("%s %s listening on %s (data: %s, signup: %s)", brand.Name, brand.Version, cfg.Addr, cfg.DataDir, cfg.Signup)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-drained // ListenAndServe returns at once; requests that are still running get their ten seconds
	return nil
}

// ---------- plumbing ----------

type apiErr struct {
	code int
	msg  string
	why  string // machine-readable reason the UI acts on, e.g. "need_2fa"
}

func (e *apiErr) Error() string { return e.msg }
func errf(code int, f string, a ...any) *apiErr {
	return &apiErr{code: code, msg: fmt.Sprintf(f, a...)}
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
	System    bool // envx itself, for example a reminder
	IP        string

	held []*projectKey // released when the request is over (keygate.go)
}

type User struct {
	ID, Email, Name string
	ServerAdmin     bool
}
type Token struct {
	ID, Kind, Name, UserID, ProjectID, EnvID, ServiceID string
	Method                                              string // how the person signed in: password | github | sso
	MFA                                                 bool   // a second factor was checked for this session
	AllowedIPs                                          string
	CreatedAt                                           int64
	Values                                              bool // an app that may read values
}

// blind: an app that must not learn values. It isn't told either whether one that it sends was there already, because
// that would confirm a guess.
func (p *Principal) blind(o *Org) bool {
	return p.Tok != nil && p.Tok.Kind == "app" && (!p.Tok.Values || o.Policy.AIApps != "")
}

func (p *Principal) Actor() string {
	if p.System {
		return "envx"
	}
	if p.User != nil {
		return p.User.Email
	}
	if p.Tok != nil {
		return "token:" + p.Tok.Name
	}
	return "anonymous"
}

// ActorID identifies the caller even after a rename: a user id, or token:<id>.
func (p *Principal) ActorID() string {
	if p.User != nil {
		return p.User.ID
	}
	if p.Tok != nil && p.Tok.ID != "" {
		return "token:" + p.Tok.ID
	}
	return ""
}

type hfn func(w http.ResponseWriter, r *http.Request, p *Principal) error

// api wraps a handler with authentication, CSRF protection and error mapping.
func (a *App) api(auth bool, fn hfn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		limit := int64(4 << 20)
		if !auth {
			limit = 64 << 10 // strangers have nothing big to say
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		p, why := a.authenticate(r)
		if p == nil {
			p = &Principal{}
		}
		p.IP = a.clientIP(r)
		if auth && p.Tok == nil {
			if why == nil {
				why = errAuth
			}
			writeErr(w, why)
			return
		}
		if p.ViaCookie && r.Method != http.MethodGet && r.Header.Get("X-Requested-With") != brand.Name {
			writeErr(w, errf(403, "missing CSRF header"))
			return
		}
		defer p.release()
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
	out := map[string]string{"error": ae.msg}
	if ae.why != "" {
		out["why"] = ae.why
	}
	writeJSON(w, ae.code, out)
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
	if f := r.Header.Values("X-Forwarded-For"); len(f) > 0 && a.cfg.TrustProxy {
		parts := strings.Split(f[len(f)-1], ",")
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

// clip makes free text safe to show and to put in e-mails: one line, no control characters, limited length.
func clip(s string, max int) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s))
	if r := []rune(s); len(r) > max {
		s = strings.TrimSpace(string(r[:max]))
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

// ipKey groups an IPv6 network: one customer usually controls a whole /64.
func ipKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Unmap().Is4() {
		return ip
	}
	p, _ := a.WithZone("").Prefix(64)
	return p.String()
}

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
	if len(l.m) > 20000 { // bound memory: forget the counters that were quiet longest, never the busy ones
		type kv struct {
			k string
			t time.Time
		}
		all := make([]kv, 0, len(l.m))
		for k, v := range l.m {
			all = append(all, kv{k, v[len(v)-1]})
		}
		sort.Slice(all, func(i, j int) bool { return all[i].t.Before(all[j].t) })
		for _, x := range all[:len(all)/2] {
			if len(l.m[x.k]) < 3 {
				delete(l.m, x.k)
			}
		}
	}
	return true
}

// ---------- authentication ----------

const cookieName = "envx_session"

// unavailable: trouble with the database must never look like a revoked token or a missing project.
func unavailable(err error) error {
	log.Printf("database: %v", err)
	return errf(503, "envx can't read its database right now, try again shortly")
}

// authenticate finds out who is calling. The error says why a credential was refused, if there is more to say.
func (a *App) authenticate(r *http.Request) (*Principal, error) {
	if p, ok := r.Context().Value(insideCall{}).(*Principal); ok { // a tool of a connected app (mcp.go)
		q := *p
		q.held = nil
		return &q, nil
	}
	var raw string
	cookie := false
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		raw = strings.TrimSpace(h[7:])
	} else if c, err := r.Cookie(cookieName); err == nil {
		raw, cookie = c.Value, true
	}
	if raw == "" {
		return nil, nil
	}
	var t Token
	var exp, last int64
	var lastIP string
	err := a.db.QueryRow(`SELECT id,kind,name,user_id,project_id,env_id,service_id,method,mfa,allowed_ips,created_at,expires_at,last_used,last_ip FROM tokens WHERE hash=?`,
		hashToken(raw)).Scan(&t.ID, &t.Kind, &t.Name, &t.UserID, &t.ProjectID, &t.EnvID, &t.ServiceID, &t.Method, &t.MFA, &t.AllowedIPs, &t.CreatedAt, &exp, &last, &lastIP)
	switch {
	case err == sql.ErrNoRows:
		return nil, nil
	case err != nil:
		return nil, unavailable(err)
	case exp != 0 && exp < now():
		return nil, errf(401, "this %s expired on %s", map[bool]string{true: "token", false: "sign-in"}[t.Kind == "service"], time.Unix(exp, 0).UTC().Format("2 January 2006"))
	}
	ip := a.clientIP(r)
	if t.AllowedIPs != "" && !ipAllowed(ip, strings.Fields(t.AllowedIPs)) {
		return nil, errf(401, "this token can't be used from %s", ip)
	}
	if t.Kind == "service" {
		if err := a.tokenInTrash(&t); err != nil {
			return nil, err
		}
	}
	p := &Principal{Tok: &t, ViaCookie: cookie}
	if t.UserID != "" {
		var u User
		var disabled bool
		err := a.db.QueryRow(`SELECT id,email,name,server_admin,disabled FROM users WHERE id=?`, t.UserID).Scan(&u.ID, &u.Email, &u.Name, &u.ServerAdmin, &disabled)
		if err != nil && err != sql.ErrNoRows {
			return nil, unavailable(err)
		}
		if err != nil || disabled {
			return nil, nil
		}
		p.User = &u
	}
	if last < now()-300 || lastIP != ip {
		a.db.Exec(`UPDATE tokens SET last_used=?,last_ip=? WHERE id=?`, now(), ip, t.ID)
		if p.User != nil {
			a.db.Exec(`UPDATE members SET last_active=? WHERE user_id=?`, now(), p.User.ID)
		}
	}
	return p, nil
}

// ---------- roles ----------

// A guest belongs to the organization but sees only the projects they were added to.
var rank = map[string]int{"guest": 0, "viewer": 1, "member": 2, "admin": 3, "owner": 4}

func validRole(r string) bool { _, ok := rank[r]; return ok }

// validEnvRole: guests have no rights of their own, so an environment can't be opened to them.
func validEnvRole(r string) bool { return validRole(r) && r != "guest" }

type Org struct {
	ID, Name, Slug string
	Personal       bool
	Policy         Policy
}

func scanOrg(row interface{ Scan(...any) error }, extra ...any) (*Org, error) {
	var o Org
	var pol string
	if err := row.Scan(append([]any{&o.ID, &o.Name, &o.Slug, &o.Personal, &pol}, extra...)...); err != nil {
		return nil, err
	}
	o.Policy = parsePolicy(pol)
	return &o, nil
}

// orgFor returns the org and the caller's role. Only human members have access.
func (a *App) orgFor(p *Principal, slug string) (*Org, string, error) {
	if p.User == nil {
		return nil, "", errForbidden
	}
	var role string
	o, err := scanOrg(a.db.QueryRow(`SELECT o.id,o.name,o.slug,o.personal,o.policy,m.role FROM orgs o JOIN members m ON m.org_id=o.id AND m.user_id=? WHERE o.slug=?`,
		p.User.ID, slug), &role)
	if err == sql.ErrNoRows {
		return nil, "", errNotFound
	} else if err != nil {
		return nil, "", unavailable(err)
	}
	if err := enforce(p, o, role); err != nil {
		return nil, "", err
	}
	return o, role, nil
}

// orgAdmin is orgFor for the administration endpoints.
func (a *App) orgAdmin(p *Principal, r *http.Request) (*Org, string, error) {
	o, role, err := a.orgFor(p, r.PathValue("org"))
	if err == nil && rank[role] < rank["admin"] {
		err = errForbidden
	}
	if err != nil {
		return nil, "", err
	}
	return o, role, nil
}

type Project struct {
	ID, OrgID, Name, Slug, RepoURL string
	Wrapped                        []byte
	Restricted                     bool
}

type Access struct {
	Org     *Org
	Proj    *Project
	Role    string // effective role in this project: viewer|member|admin|owner, or "service"
	OrgRole string // role in the organization
	Tok     *Token
	Grants  map[string]string // environment id -> read|write, while a temporary grant lasts
	Urgent  map[string]bool   // environment id -> opened in an emergency: changes don't wait for approval
}

// effectiveRole combines the organization role with roles given on the project itself. Rights only add up:
// organization admins always keep theirs, a restricted project gives nothing to anyone who wasn't added.
func effectiveRole(orgRole string, restricted bool, given string) string {
	if rank[orgRole] >= rank["admin"] {
		return orgRole
	}
	base := orgRole
	if restricted || orgRole == "guest" {
		base = ""
	}
	if rank[given] > rank[base] {
		return given
	}
	return base
}

// givenRoles returns the best role given to a user on each project, directly or through a group.
func (a *App) givenRoles(orgID, userID string) (map[string]string, error) {
	rows, err := a.db.Query(`SELECT x.project_id,x.role FROM project_access x JOIN projects p ON p.id=x.project_id WHERE p.org_id=? AND
	  ((x.subject_kind='user' AND x.subject_id=?) OR (x.subject_kind='group' AND x.subject_id IN (SELECT group_id FROM group_members WHERE user_id=?)))`, orgID, userID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var pid, role string
		if err := rows.Scan(&pid, &role); err != nil {
			return nil, err
		}
		if rank[role] > rank[out[pid]] {
			out[pid] = role
		}
	}
	return out, rows.Err()
}

func (a *App) projectFor(p *Principal, orgSlug, projSlug string) (*Access, error) {
	o, err := scanOrg(a.db.QueryRow(`SELECT id,name,slug,personal,policy FROM orgs WHERE slug=?`, orgSlug))
	if err == sql.ErrNoRows {
		return nil, errNotFound
	} else if err != nil {
		return nil, unavailable(err)
	}
	var pr Project
	err = a.db.QueryRow(`SELECT id,org_id,name,slug,repo_url,wrapped_dek,restricted FROM projects WHERE org_id=? AND slug=? AND deleted_at=0`, o.ID, projSlug).
		Scan(&pr.ID, &pr.OrgID, &pr.Name, &pr.Slug, &pr.RepoURL, &pr.Wrapped, &pr.Restricted)
	if err == sql.ErrNoRows {
		return nil, errNotFound
	} else if err != nil {
		return nil, unavailable(err)
	}
	acc := &Access{Org: o, Proj: &pr}
	if p.User != nil {
		if err := a.db.QueryRow(`SELECT role FROM members WHERE org_id=? AND user_id=?`, o.ID, p.User.ID).Scan(&acc.OrgRole); err == sql.ErrNoRows {
			return nil, errNotFound
		} else if err != nil {
			return nil, unavailable(err)
		}
		if err := a.resolveAccess(acc, p.User.ID); err != nil {
			return nil, err
		}
		if acc.Role == "" {
			return nil, errNotFound // don't reveal that the project exists
		}
	} else if p.Tok != nil && p.Tok.Kind == "service" && p.Tok.ProjectID == pr.ID {
		acc.Role, acc.Tok = "service", p.Tok
	} else {
		return nil, errNotFound
	}
	if err := enforce(p, o, acc.OrgRole); err != nil {
		return nil, err
	}
	a.keys.hold(p, &pr)
	return acc, nil
}

// resolveAccess fills in the effective role and temporary grants of a user. acc.OrgRole must be set.
func (a *App) resolveAccess(acc *Access, userID string) error {
	given := ""
	rows, err := a.db.Query(`SELECT role FROM project_access WHERE project_id=? AND
	  ((subject_kind='user' AND subject_id=?) OR (subject_kind='group' AND subject_id IN (SELECT group_id FROM group_members WHERE user_id=?)))`, acc.Proj.ID, userID, userID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var role string
		rows.Scan(&role)
		if rank[role] > rank[given] {
			given = role
		}
	}
	rows.Close()
	acc.Role = effectiveRole(acc.OrgRole, acc.Proj.Restricted, given)
	if acc.Role == "" {
		return nil
	}
	rows, err = a.db.Query(`SELECT env_id,level,emergency FROM grants WHERE user_id=? AND project_id=? AND status='active' AND expires_at>?`, userID, acc.Proj.ID, now())
	if err != nil {
		return err
	}
	defer rows.Close()
	acc.Grants, acc.Urgent = map[string]string{}, map[string]bool{}
	for rows.Next() {
		var env, level string
		var urgent bool
		rows.Scan(&env, &level, &urgent)
		if urgent && level == "write" {
			acc.Urgent[env] = true
		}
		if acc.Grants[env] != "write" {
			acc.Grants[env] = level
		}
	}
	return rows.Err()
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
	err := a.db.QueryRow(`SELECT id,slug,name,read_role,write_role,position,approval FROM environments WHERE project_id=? AND slug=? AND deleted_at=0`, projID, slug).
		Scan(&e.ID, &e.Slug, &e.Name, &e.ReadRole, &e.WriteRole, &e.Position, &e.Approval)
	if err == sql.ErrNoRows {
		return nil, errf(404, "environment %q not found", slug)
	} else if err != nil {
		return nil, unavailable(err)
	}
	return &e, nil
}

// serviceFor maps a service name to its id. The empty name is the shared scope.
func (a *App) serviceFor(projID, name string) (string, error) {
	if name == "" || name == "shared" {
		return "", nil
	}
	var id string
	err := a.db.QueryRow(`SELECT id FROM services WHERE project_id=? AND name=? AND deleted_at=0`, projID, name).Scan(&id)
	if err == sql.ErrNoRows {
		return "", errf(404, "service %q not found", name)
	} else if err != nil {
		return "", unavailable(err)
	}
	return id, nil
}

// sharedOnly is the service id of a token that may read shared variables and nothing else.
const sharedOnly = "*shared"

func (acc *Access) canRead(e *Env, serviceID string) bool {
	if acc.Role == "service" {
		t := acc.Tok
		if t.EnvID != "" && t.EnvID != e.ID {
			return false
		}
		return t.ServiceID == "" || t.ServiceID == serviceID || (t.ServiceID == sharedOnly && serviceID == "")
	}
	return rank[acc.Role] >= rank[e.ReadRole] || acc.Grants[e.ID] != ""
}

// canPropose: where a second person approves every change anyway, any member may ask for one,
// even in an environment they can't open. They only ever see the values they typed themselves.
func (acc *Access) canPropose(e *Env) bool {
	return acc.needsApproval(e) && acc.Role != "service" && rank[acc.Role] >= rank["member"]
}

func (acc *Access) needsApproval(e *Env) bool { return acc.Org.needsApproval(e) && !acc.Urgent[e.ID] }

// canManage: nobody changes the rules of an environment that is closed to them, or closes it above their own role.
func (acc *Access) canManage(e *Env, roles ...string) bool {
	for _, r := range append(roles, e.ReadRole, e.WriteRole) {
		if rank[acc.Role] < rank[r] {
			return false
		}
	}
	return acc.atLeast("admin")
}

// canWeaken: where changes need a second person, one admin can't switch that off or delete the environment
// alone. It takes an owner.
func (acc *Access) canWeaken() bool { return acc.OrgRole == "owner" }

func (acc *Access) canWrite(e *Env) bool {
	return acc.Role != "service" && (rank[acc.Role] >= rank[e.WriteRole] || acc.Grants[e.ID] == "write")
}

// ---------- routes ----------

func (a *App) routes(ui fs.FS) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })

	// auth & session
	mux.HandleFunc("GET /api/config", a.api(false, a.handleConfig))
	mux.HandleFunc("POST /api/auth/signup", a.api(false, a.handleSignup))
	mux.HandleFunc("POST /api/auth/login", a.api(false, a.handleLogin))
	mux.HandleFunc("POST /api/auth/otp", a.api(false, a.handleOTP))
	mux.HandleFunc("POST /api/auth/logout", a.api(false, a.handleLogout))
	mux.HandleFunc("GET /api/me", a.api(true, a.handleMe))
	mux.HandleFunc("POST /api/me/password", a.api(true, a.handlePassword))
	mux.HandleFunc("GET /api/auth/github/start", a.api(false, a.handleGitHubStart))
	mux.HandleFunc("GET /api/auth/github/callback", a.api(false, a.handleGitHubCallback))
	mux.HandleFunc("POST /api/auth/cli/start", a.api(false, a.handleCLIStart))
	mux.HandleFunc("POST /api/auth/cli/poll", a.api(false, a.handleCLIPoll))
	mux.HandleFunc("GET /api/auth/cli/info", a.api(true, a.handleCLIInfo))
	mux.HandleFunc("GET /api/me/identities", a.api(true, a.handleIdentities))
	mux.HandleFunc("GET /api/auth/connect", a.api(false, a.handleConnectInfo))
	mux.HandleFunc("POST /api/me/identities/github", a.api(true, a.handleIdentityLink))
	mux.HandleFunc("DELETE /api/me/identities/{provider}", a.api(true, a.handleIdentityDelete))
	mux.HandleFunc("POST /api/auth/cli/approve", a.api(true, a.handleCLIApprove))
	mux.HandleFunc("POST /api/auth/forgot", a.api(false, a.handleForgot))
	mux.HandleFunc("POST /api/auth/reset", a.api(false, a.handleReset))
	mux.HandleFunc("GET /api/me/sessions", a.api(true, a.handleSessions))
	mux.HandleFunc("DELETE /api/me/sessions/{id}", a.api(true, a.handleSessionDelete))
	mux.HandleFunc("POST /api/me/2fa/setup", a.api(true, a.handle2FASetup))
	mux.HandleFunc("POST /api/me/2fa/enable", a.api(true, a.handle2FAEnable))
	mux.HandleFunc("POST /api/me/2fa/disable", a.api(true, a.handle2FADisable))
	mux.HandleFunc("POST /api/me/2fa/codes", a.api(true, a.handle2FACodes))
	mux.HandleFunc("GET /api/invites/{token}", a.api(false, a.handleInviteInfo))
	mux.HandleFunc("POST /api/invites/{token}/accept", a.api(true, a.handleInviteAccept))

	// organizations
	oo := "/api/orgs/{org}"
	mux.HandleFunc("POST /api/orgs", a.api(true, a.handleOrgCreate))
	mux.HandleFunc("GET "+oo, a.api(true, a.handleOrgGet))
	mux.HandleFunc("PATCH "+oo, a.api(true, a.handleOrgUpdate))
	mux.HandleFunc("DELETE "+oo, a.api(true, a.handleOrgDelete))
	mux.HandleFunc("POST "+oo+"/invites", a.api(true, a.handleInviteCreate))
	mux.HandleFunc("POST "+oo+"/remind-2fa", a.api(true, a.handleRemind2FA))
	mux.HandleFunc("DELETE "+oo+"/invites/{id}", a.api(true, a.handleInviteDelete))
	mux.HandleFunc("PATCH "+oo+"/members/{uid}", a.api(true, a.handleMemberUpdate))
	mux.HandleFunc("DELETE "+oo+"/members/{uid}", a.api(true, a.handleMemberDelete))
	mux.HandleFunc("GET "+oo+"/members/{uid}", a.api(true, a.handleMemberGet))
	mux.HandleFunc("GET "+oo+"/groups", a.api(true, a.handleGroupList))
	mux.HandleFunc("POST "+oo+"/groups", a.api(true, a.handleGroupCreate))
	mux.HandleFunc("PATCH "+oo+"/groups/{gid}", a.api(true, a.handleGroupUpdate))
	mux.HandleFunc("DELETE "+oo+"/groups/{gid}", a.api(true, a.handleGroupDelete))
	mux.HandleFunc("GET "+oo+"/access", a.api(true, a.handleAccessReport))
	mux.HandleFunc("GET "+oo+"/tokens", a.api(true, a.handleOrgTokens))
	mux.HandleFunc("DELETE "+oo+"/tokens/{id}", a.api(true, a.handleOrgTokenDelete))
	mux.HandleFunc("GET "+oo+"/inbox", a.api(true, a.handleInbox))
	mux.HandleFunc("GET "+oo+"/grants", a.api(true, a.handleGrantList))
	mux.HandleFunc("POST "+oo+"/grants/{id}/{verb}", a.api(true, a.handleGrantDecide))
	mux.HandleFunc("GET "+oo+"/audit", a.api(true, a.handleAudit))
	mux.HandleFunc("GET "+oo+"/audit/verify", a.api(true, a.handleAuditVerify))
	mux.HandleFunc("GET "+oo+"/policy", a.api(true, a.handlePolicyGet))
	mux.HandleFunc("PUT "+oo+"/policy", a.api(true, a.handlePolicyPut))
	mux.HandleFunc("GET "+oo+"/hooks", a.api(true, a.handleOrgHookList))
	mux.HandleFunc("POST "+oo+"/hooks", a.api(true, a.handleOrgHookCreate))
	mux.HandleFunc("POST "+oo+"/hooks/{id}/test", a.api(true, a.handleOrgHookTest))
	mux.HandleFunc("DELETE "+oo+"/hooks/{id}", a.api(true, a.handleOrgHookDelete))

	// projects
	pp := "/api/orgs/{org}/projects"
	mux.HandleFunc("GET "+pp, a.api(true, a.handleProjectList))
	mux.HandleFunc("POST "+pp, a.api(true, a.handleProjectCreate))
	mux.HandleFunc("GET "+pp+"/{proj}", a.api(true, a.handleProjectGet))
	mux.HandleFunc("PATCH "+pp+"/{proj}", a.api(true, a.handleProjectUpdate))
	mux.HandleFunc("DELETE "+pp+"/{proj}", a.api(true, a.handleProjectDelete))
	mux.HandleFunc("GET "+pp+"/{proj}/access", a.api(true, a.handleProjectAccess))
	mux.HandleFunc("PUT "+pp+"/{proj}/access", a.api(true, a.handleProjectAccessPut))
	mux.HandleFunc("POST "+pp+"/{proj}/grants", a.api(true, a.handleGrantRequest))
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
	a.routesIntegrations(mux)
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
	mux.HandleFunc("PATCH "+pp+"/{proj}/secrets/meta", a.api(true, a.handleSecretsMeta))

	a.routesSSO(mux)
	a.routesTrust(mux)
	a.routesOps(mux)
	a.routesTrash(mux)
	a.routesRestore(mux)
	a.routesPersonal(mux)
	a.routesInsights(mux)
	a.routesReviews(mux)
	a.routesSetup(mux)
	a.routesApps(mux)
	a.routesHosting(mux)
	a.routesIncidents(mux)
	a.routesSpecs(mux)
	a.routesVault(mux)
	a.mux = mux

	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { writeErr(w, errNotFound) })

	static := http.FileServerFS(ui)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		// Somebody who mistypes an address gets a page with a way back. Programs get the plain answer.
		if name := strings.Trim(path.Clean(r.URL.Path), "/"); name != "" && strings.Contains(r.Header.Get("Accept"), "text/html") {
			if _, err := fs.Stat(ui, name); err != nil {
				if page, err := fs.ReadFile(ui, "lost.html"); err == nil {
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					w.WriteHeader(http.StatusNotFound)
					w.Write(page)
					return
				}
			}
		}
		static.ServeHTTP(w, r)
	})
	return a.observe(secureHeaders(sameSite(mux)))
}

// sameSite refuses writes that another website makes a visitor's browser send, cookie or not.
// Command line tools send neither Origin nor Sec-Fetch-Site and are unaffected.
func sameSite(next http.Handler) http.Handler {
	guard := http.NewCrossOriginProtection()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if guard.Check(r) != nil {
			writeErr(w, errf(403, "this request came from another website"))
			return
		}
		next.ServeHTTP(w, r)
	})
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
