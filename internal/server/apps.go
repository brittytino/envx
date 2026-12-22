package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// Connecting apps like Claude (OAuth 2.1 for MCP). An app sends the person's browser to /oauth/authorize, the person
// decides in the web app what it may do, and the app gets a token that works at /mcp and nowhere else.
//
// Whoever can make somebody click a link could try to get a token for their own website. So envx only ever answers
// to claude.ai, to programs on the person's own computer, and to websites that the server's operator has allowed.

const (
	accessTTL  = 3600
	refreshTTL = 60 * 86400
	refreshLag = 120 // an answer can get lost on the way: the token before works this many seconds longer
)

var defaultAppHosts = []string{"claude.ai", "claude.com"}

type appStore struct {
	mu      sync.Mutex
	pending map[string]*appRequest // waiting for the person's decision
	codes   map[string]*appCode    // hash of a code -> what it is good for
}

type appRequest struct {
	client, name, redirect, challenge, state string
	expires                                  time.Time
}

type appCode struct {
	req     *appRequest
	user    string
	scopes  string
	method  string
	mfa     bool
	grant   string // set once it was used
	expires time.Time
}

func (s *appStore) init() { s.pending, s.codes = map[string]*appRequest{}, map[string]*appCode{} }

// sweep forgets what ran out. The caller holds the lock.
func (s *appStore) sweep() {
	t := time.Now()
	for k, v := range s.pending {
		if t.After(v.expires) {
			delete(s.pending, k)
		}
	}
	for k, v := range s.codes {
		if t.After(v.expires) {
			delete(s.codes, k)
		}
	}
}

func (a *App) routesApps(mux *http.ServeMux) {
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", a.handleResourceMeta)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", a.handleResourceMeta)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", a.handleAuthServerMeta)
	mux.HandleFunc("POST /oauth/register", a.handleAppRegister)
	mux.HandleFunc("GET /oauth/authorize", a.handleAppAuthorize)
	mux.HandleFunc("POST /oauth/token", a.handleAppToken)
	mux.HandleFunc("POST /oauth/revoke", a.handleAppRevoke)
	mux.HandleFunc("GET /api/apps/requests/{id}", a.api(true, a.handleAppRequest))
	mux.HandleFunc("POST /api/apps/requests/{id}", a.api(true, a.handleAppDecide))
	mux.HandleFunc("GET /api/me/apps", a.api(true, a.handleAppList))
	mux.HandleFunc("DELETE /api/me/apps/{id}", a.api(true, a.handleAppDisconnect))
	mux.HandleFunc("GET /api/orgs/{org}/apps", a.api(true, a.handleOrgApps))
	mux.HandleFunc("POST /mcp", a.handleMCP)
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) { // no streams and no sessions
		w.Header().Set("Allow", "POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
	})
}

// ---------- where to find what ----------

func (a *App) handleResourceMeta(w http.ResponseWriter, r *http.Request) {
	base := a.baseURL(r)
	writeJSON(w, 200, map[string]any{"resource": base + "/mcp", "authorization_servers": []string{base}, "bearer_methods_supported": []string{"header"},
		"scopes_supported": []string{"envx"}, "resource_name": "envx"})
}

func (a *App) handleAuthServerMeta(w http.ResponseWriter, r *http.Request) {
	base := a.baseURL(r)
	writeJSON(w, 200, map[string]any{"issuer": base, "authorization_endpoint": base + "/oauth/authorize", "token_endpoint": base + "/oauth/token",
		"registration_endpoint": base + "/oauth/register", "revocation_endpoint": base + "/oauth/revoke",
		"response_types_supported": []string{"code"}, "grant_types_supported": []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported": []string{"S256"}, "token_endpoint_auth_methods_supported": []string{"none"},
		"revocation_endpoint_auth_methods_supported": []string{"none"}, "scopes_supported": []string{"envx"}, "authorization_response_iss_parameter_supported": true})
}

func oauthErr(w http.ResponseWriter, code int, kind, text string) {
	writeJSON(w, code, map[string]string{"error": kind, "error_description": text})
}

// ---------- registering an app ----------

// redirectHost says who is behind a redirect address: a website, or "" for a program on the person's computer.
func (a *App) redirectHost(s string) (host string, ok bool) {
	u, err := url.Parse(s)
	if err != nil || u.User != nil || u.Fragment != "" || strings.Contains(s, "#") || len(s) > 500 {
		return "", false
	}
	h := strings.ToLower(u.Hostname())
	if u.Scheme == "http" && (h == "localhost" || h == "127.0.0.1" || h == "::1") {
		return "", true
	}
	if u.Scheme != "https" || (u.Port() != "" && u.Port() != "443") {
		return "", false
	}
	return h, slices.Contains(defaultAppHosts, h) || slices.Contains(a.cfg.AppHosts, h)
}

// sameRedirect compares with a registered address. Programs on the person's computer listen on a different port each time.
func sameRedirect(registered, given string) bool {
	if registered == given {
		return true
	}
	x, err1 := url.Parse(registered)
	y, err2 := url.Parse(given)
	if err1 != nil || err2 != nil || x.Scheme != "http" || y.Scheme != "http" {
		return false
	}
	local := func(h string) bool { return h == "localhost" || h == "127.0.0.1" || h == "::1" }
	return local(x.Hostname()) && x.Hostname() == y.Hostname() && x.EscapedPath() == y.EscapedPath() && x.RawQuery == y.RawQuery
}

func (a *App) handleAppRegister(w http.ResponseWriter, r *http.Request) {
	if !a.rl.allow("app-register:"+ipKey(a.clientIP(r)), 60, time.Hour) {
		oauthErr(w, 429, "temporarily_unavailable", "too many registrations, try again later")
		return
	}
	var in struct {
		ClientName   string   `json:"client_name"`
		RedirectURIs []string `json:"redirect_uris"`
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	if err != nil || json.Unmarshal(b, &in) != nil {
		oauthErr(w, 400, "invalid_client_metadata", "the request is not valid JSON")
		return
	}
	if len(in.RedirectURIs) == 0 || len(in.RedirectURIs) > 10 {
		oauthErr(w, 400, "invalid_redirect_uri", "give between 1 and 10 redirect_uris")
		return
	}
	for _, u := range in.RedirectURIs {
		if _, ok := a.redirectHost(u); !ok {
			oauthErr(w, 400, "invalid_redirect_uri", "this envx server only accepts claude.ai and programs on the person's own computer. Its operator can allow other websites with ENVX_APP_HOSTS")
			return
		}
	}
	id, name := "app_"+newID(), orDefault(clip(in.ClientName, 60), "An app")
	if _, err := a.db.Exec(`INSERT INTO app_clients(id,name,redirects,created_at) VALUES(?,?,?,?)`, id, name, toJSON(in.RedirectURIs), now()); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 201, map[string]any{"client_id": id, "client_id_issued_at": now(), "client_name": name, "redirect_uris": in.RedirectURIs,
		"token_endpoint_auth_method": "none", "grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"}})
}

// sweepApps forgets connections that ran out, and registrations that nobody has used.
func (a *App) sweepApps() {
	a.db.Exec(`DELETE FROM app_grants WHERE refresh_exp<?`, now())
	a.db.Exec(`DELETE FROM app_clients WHERE created_at<? AND NOT EXISTS(SELECT 1 FROM app_grants g WHERE g.client_id=app_clients.id)`, now()-30*86400)
}

// ---------- the person decides ----------

func (a *App) handleAppAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	// Until client and address are known to be right, the browser must not be sent anywhere.
	refuse := func(msg string) {
		http.Redirect(w, r, "/#/connect?error="+url.QueryEscape(msg), http.StatusFound)
	}
	if !a.rl.allow("app-authorize:"+ipKey(a.clientIP(r)), 60, 10*time.Minute) {
		refuse("too many attempts, try again in a few minutes")
		return
	}
	var name, js string
	var uris []string
	if a.db.QueryRow(`SELECT name,redirects FROM app_clients WHERE id=?`, q.Get("client_id")).Scan(&name, &js) != nil || json.Unmarshal([]byte(js), &uris) != nil {
		refuse("this server doesn't know the app any more. Remove envx in the app and add it again")
		return
	}
	to := q.Get("redirect_uri")
	if to == "" && len(uris) == 1 {
		to = uris[0]
	}
	if _, ok := a.redirectHost(to); !ok || !slices.ContainsFunc(uris, func(u string) bool { return sameRedirect(u, to) }) {
		refuse("the app gave an address that doesn't belong to it")
		return
	}
	fail := func(kind, text string) {
		http.Redirect(w, r, a.appAnswer(r, to, q.Get("state"), "error", kind, "error_description", text), http.StatusFound)
	}
	switch res := q.Get("resource"); {
	case q.Get("response_type") != "code":
		fail("unsupported_response_type", "only response_type=code works here")
		return
	case q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43:
		fail("invalid_request", "PKCE with S256 is required")
		return
	case res != "" && !strings.EqualFold(strings.TrimRight(res, "/"), a.baseURL(r)+"/mcp"):
		fail("invalid_target", "this server only gives access to "+a.baseURL(r)+"/mcp")
		return
	}
	id := randToken(24)
	a.apps.mu.Lock()
	a.apps.sweep()
	full := len(a.apps.pending) > 5000
	if !full {
		a.apps.pending[id] = &appRequest{q.Get("client_id"), name, to, q.Get("code_challenge"), q.Get("state"), time.Now().Add(15 * time.Minute)}
	}
	a.apps.mu.Unlock()
	if full {
		fail("temporarily_unavailable", "try again in a few minutes")
		return
	}
	http.Redirect(w, r, "/#/connect?app="+id, http.StatusFound)
}

// appAnswer adds an answer to the app's address.
func (a *App) appAnswer(r *http.Request, to, state string, kv ...string) string {
	u, err := url.Parse(to)
	if err != nil {
		return "/"
	}
	q := u.Query()
	for i := 0; i+1 < len(kv); i += 2 {
		q.Set(kv[i], kv[i+1])
	}
	if state != "" {
		q.Set("state", state)
	}
	q.Set("iss", a.baseURL(r))
	u.RawQuery = q.Encode()
	return u.String()
}

func (a *App) pendingApp(id string, take bool) (*appRequest, error) {
	a.apps.mu.Lock()
	defer a.apps.mu.Unlock()
	a.apps.sweep()
	q := a.apps.pending[id]
	if q == nil {
		return nil, errf(404, "this request has run out. Connect again from the app")
	}
	if take {
		delete(a.apps.pending, id)
	}
	return q, nil
}

func (a *App) handleAppRequest(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if err := browserOnly(p); err != nil {
		return err
	}
	q, err := a.pendingApp(r.PathValue("id"), false)
	if err != nil {
		return err
	}
	host, _ := a.redirectHost(q.redirect)
	writeJSON(w, 200, map[string]any{"name": q.name, "host": host, "official": slices.Contains(defaultAppHosts, host)})
	return nil
}

func (a *App) handleAppDecide(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct{ Allow, Write, Values bool }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	if err := browserOnly(p); err != nil {
		return err
	}
	if in.Allow { // the connection lasts for weeks, so be sure who sits there
		if err := recentSignIn(p); err != nil {
			return err
		}
	}
	q, err := a.pendingApp(r.PathValue("id"), true)
	if err != nil {
		return err
	}
	if !in.Allow {
		writeJSON(w, 200, map[string]string{"redirect": a.appAnswer(r, q.redirect, q.state, "error", "access_denied", "error_description", "the person said no")})
		return nil
	}
	scopes := []string{"read"}
	if in.Write {
		scopes = append(scopes, "write")
	}
	if in.Values {
		scopes = append(scopes, "values")
	}
	code := randToken(32)
	a.apps.mu.Lock()
	a.apps.codes[hashToken(code)] = &appCode{req: q, user: p.User.ID, scopes: strings.Join(scopes, " "), method: p.Tok.Method, mfa: p.Tok.MFA, expires: time.Now().Add(2 * time.Minute)}
	a.apps.mu.Unlock()
	writeJSON(w, 200, map[string]string{"redirect": a.appAnswer(r, q.redirect, q.state, "code", code)})
	return nil
}

// ---------- tokens ----------

func (a *App) handleAppToken(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	ip := a.clientIP(r)
	if !a.rl.allow("app-token:"+ipKey(ip), 300, 10*time.Minute) {
		oauthErr(w, 429, "temporarily_unavailable", "too many requests")
		return
	}
	if err := r.ParseForm(); err != nil {
		oauthErr(w, 400, "invalid_request", "the form can't be read")
		return
	}
	f := r.PostForm
	if res := f.Get("resource"); res != "" && !strings.EqualFold(strings.TrimRight(res, "/"), a.baseURL(r)+"/mcp") {
		oauthErr(w, 400, "invalid_target", "this server only gives access to "+a.baseURL(r)+"/mcp")
		return
	}
	switch f.Get("grant_type") {
	case "authorization_code":
		a.redeemCode(w, r, f, ip)
	case "refresh_token":
		a.refreshApp(w, f, ip)
	default:
		oauthErr(w, 400, "unsupported_grant_type", "use authorization_code or refresh_token")
	}
}

func appTokens(w http.ResponseWriter, access, refresh string) {
	writeJSON(w, 200, map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": accessTTL, "refresh_token": refresh, "scope": "envx"})
}

func newAppTokens(tx *sql.Tx, grant string) (access, refresh string, err error) {
	access, refresh = newToken("envx_app"), newToken("envx_appr")
	_, err = tx.Exec(`INSERT INTO app_tokens(refresh_hash,access_hash,grant_id,access_exp,refresh_exp) VALUES(?,?,?,?,?)`, hashToken(refresh), hashToken(access), grant, now()+accessTTL, now()+refreshTTL)
	return access, refresh, err
}

func (a *App) redeemCode(w http.ResponseWriter, r *http.Request, f url.Values, ip string) {
	bad := func() { oauthErr(w, 400, "invalid_grant", "this code is wrong, used or has run out") }
	a.apps.mu.Lock()
	defer a.apps.mu.Unlock() // one at a time, so that a code can't be used twice
	a.apps.sweep()
	c := a.apps.codes[hashToken(f.Get("code"))]
	if c == nil {
		bad()
		return
	}
	if c.grant != "" { // used before: somebody has a copy of it, so nobody keeps what it gave
		a.db.Exec(`DELETE FROM app_grants WHERE id=?`, c.grant)
		bad()
		return
	}
	sum := sha256.Sum256([]byte(f.Get("code_verifier")))
	proof := base64.RawURLEncoding.EncodeToString(sum[:])
	to := orDefault(f.Get("redirect_uri"), c.req.redirect)
	if f.Get("client_id") != c.req.client || to != c.req.redirect || subtle.ConstantTimeCompare([]byte(proof), []byte(c.req.challenge)) != 1 {
		delete(a.apps.codes, hashToken(f.Get("code")))
		bad()
		return
	}
	var u User
	if a.db.QueryRow(`SELECT id,email,name FROM users WHERE id=? AND disabled=0`, c.user).Scan(&u.ID, &u.Email, &u.Name) != nil {
		bad()
		return
	}
	id := newID()
	host, _ := a.redirectHost(c.req.redirect)
	tx, err := a.db.Begin()
	if err != nil {
		writeErr(w, unavailable(err))
		return
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO app_grants(id,user_id,client_id,name,host,scopes,method,mfa,refresh_exp,created_at,last_ip) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		id, u.ID, c.req.client, c.req.name, host, c.scopes, c.method, c.mfa, now()+refreshTTL, now(), ip); err != nil {
		writeErr(w, err)
		return
	}
	access, refresh, err := newAppTokens(tx, id)
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	c.grant = id
	a.auditUser(&Principal{IP: ip}, &u, "app.connect", c.req.name, "may: "+scopeWords(c.scopes)+"; from "+orDefault(host, "a program on their computer"))
	appTokens(w, access, refresh)
}

func scopeWords(s string) string {
	return strings.NewReplacer("read", "see names", "write", "change variables", "values", "read values", " ", ", ").Replace(s)
}

func (a *App) refreshApp(w http.ResponseWriter, f url.Values, ip string) {
	bad := func() {
		oauthErr(w, 400, "invalid_grant", "this connection has ended. Connect envx again")
	}
	given := f.Get("refresh_token")
	if given == "" {
		bad()
		return
	}
	h := hashToken(given)
	tx, err := a.db.Begin()
	if err != nil {
		writeErr(w, unavailable(err))
		return
	}
	defer tx.Rollback()
	var id, uid, client, name string
	var exp, replaced int64
	err = tx.QueryRow(`SELECT g.id,g.user_id,g.client_id,g.name,k.refresh_exp,k.replaced_at FROM app_tokens k JOIN app_grants g ON g.id=k.grant_id JOIN users u ON u.id=g.user_id AND u.disabled=0 WHERE k.refresh_hash=?`, h).
		Scan(&id, &uid, &client, &name, &exp, &replaced)
	if err == sql.ErrNoRows || (err == nil && (exp < now() || (f.Get("client_id") != "" && f.Get("client_id") != client))) {
		bad()
		return
	} else if err != nil {
		writeErr(w, unavailable(err))
		return
	}
	if replaced > 0 && now()-replaced > refreshLag { // an old one turns up again: perhaps it was stolen
		if _, err := tx.Exec(`DELETE FROM app_grants WHERE id=?`, id); err == nil && tx.Commit() == nil {
			var u User
			if a.db.QueryRow(`SELECT id,email,name FROM users WHERE id=?`, uid).Scan(&u.ID, &u.Email, &u.Name) == nil {
				a.auditUser(&Principal{IP: ip}, &u, "app.revoked", name, "an old token was used again")
			}
		}
		bad()
		return
	}
	// Within the lag a replaced token gives one more pair, and its own time doesn't start again. As soon as one of
	// several pairs is refreshed, the others count as replaced: if two parties hold one each, the second is noticed.
	if replaced == 0 {
		_, err = tx.Exec(`UPDATE app_tokens SET replaced_at=? WHERE grant_id=? AND replaced_at=0`, now(), id)
	}
	if err == nil {
		_, err = tx.Exec(`DELETE FROM app_tokens WHERE grant_id=? AND refresh_exp<?`, id, now())
	}
	if err == nil {
		_, err = tx.Exec(`UPDATE app_grants SET refresh_exp=? WHERE id=?`, now()+refreshTTL, id)
	}
	var access, refresh string
	if err == nil {
		access, refresh, err = newAppTokens(tx, id)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	appTokens(w, access, refresh)
}

func (a *App) handleAppRevoke(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if r.ParseForm() == nil && r.PostForm.Get("token") != "" {
		h := hashToken(r.PostForm.Get("token"))
		a.db.Exec(`DELETE FROM app_grants WHERE id IN (SELECT grant_id FROM app_tokens WHERE access_hash=? OR refresh_hash=?)`, h, h)
	}
	w.WriteHeader(200) // the same answer for tokens that don't exist
}

// appPrincipal finds out who an app acts for. The token works for /mcp only: authenticate never looks here.
func (a *App) appPrincipal(r *http.Request) (*Principal, string, error) {
	raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || strings.TrimSpace(raw) == "" {
		return nil, "", nil
	}
	t, u := Token{Kind: "app"}, User{}
	var scopes, lastIP string
	var last int64
	err := a.db.QueryRow(`SELECT g.id,g.name,g.scopes,g.method,g.mfa,g.created_at,g.last_used,g.last_ip,u.id,u.email,u.name FROM app_tokens k JOIN app_grants g ON g.id=k.grant_id JOIN users u ON u.id=g.user_id AND u.disabled=0
	  WHERE k.access_hash=? AND k.access_exp>? AND (k.replaced_at=0 OR k.replaced_at>=?)`,
		hashToken(strings.TrimSpace(raw)), now(), now()-refreshLag).Scan(&t.ID, &t.Name, &scopes, &t.Method, &t.MFA, &t.CreatedAt, &last, &lastIP, &u.ID, &u.Email, &u.Name)
	if err == sql.ErrNoRows {
		return nil, "", nil
	} else if err != nil {
		return nil, "", unavailable(err)
	}
	t.Values = slices.Contains(strings.Fields(scopes), "values")
	ip := a.clientIP(r)
	if last < now()-300 || lastIP != ip {
		a.db.Exec(`UPDATE app_grants SET last_used=?,last_ip=? WHERE id=?`, now(), ip, t.ID)
	}
	t.UserID = u.ID
	return &Principal{User: &u, Tok: &t, IP: ip}, scopes, nil
}

// ---------- looking after connections ----------

type appRow struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Host      string   `json:"host"`
	Scopes    []string `json:"scopes"`
	CreatedAt int64    `json:"created_at"`
	LastUsed  int64    `json:"last_used"`
	User      string   `json:"user,omitempty"`
}

func (a *App) appRows(where string, args ...any) ([]appRow, error) {
	rows, err := a.db.Query(`SELECT g.id,g.name,g.host,g.scopes,g.created_at,g.last_used,u.email FROM app_grants g JOIN users u ON u.id=g.user_id WHERE g.refresh_exp>? AND `+where+` ORDER BY g.last_used DESC,g.created_at DESC`, append([]any{now()}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []appRow{}
	for rows.Next() {
		var x appRow
		var s string
		if err := rows.Scan(&x.ID, &x.Name, &x.Host, &s, &x.CreatedAt, &x.LastUsed, &x.User); err != nil {
			return nil, err
		}
		x.Scopes = strings.Fields(s)
		out = append(out, x)
	}
	return out, rows.Err()
}

func (a *App) handleAppList(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if p.User == nil {
		return errForbidden
	}
	apps, err := a.appRows(`g.user_id=?`, p.User.ID)
	if err != nil {
		return err
	}
	base := a.baseURL(r)
	writeJSON(w, 200, map[string]any{"apps": apps, "url": base + "/mcp", "public": strings.HasPrefix(base, "https://"), "other_hosts": a.cfg.AppHosts})
	return nil
}

func (a *App) handleAppDisconnect(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if p.User == nil {
		return errForbidden
	}
	var name string
	if a.db.QueryRow(`DELETE FROM app_grants WHERE id=? AND user_id=? RETURNING name`, r.PathValue("id"), p.User.ID).Scan(&name) != nil {
		return errNotFound
	}
	a.auditUser(p, p.User, "app.disconnect", name, "")
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

// GET /api/orgs/{org}/apps shows admins which members have connected an app. They can't disconnect it, because it is
// connected to the person's account, but the organization's rules can keep all of them out.
func (a *App) handleOrgApps(w http.ResponseWriter, r *http.Request, p *Principal) error {
	o, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	apps, err := a.appRows(`g.user_id IN (SELECT user_id FROM members WHERE org_id=?)`, o.ID)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"apps": apps, "rule": o.Policy.AIApps})
	return nil
}
