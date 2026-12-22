package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
)

// Policy holds the rules an organization's admins set for everyone in it. Zero values mean "no rule".
type Policy struct {
	Require2FA     bool     `json:"require_2fa"`      // people need a second factor (or single sign-on)
	SSOOnly        bool     `json:"sso_only"`         // people must use single sign-on; owners with 2FA stay able to get in
	SessionHours   int      `json:"session_hours"`    // sign in to the web app again after this long
	CLIDays        int      `json:"cli_days"`         // sign in to the terminal again after this long
	AllowedIPs     []string `json:"allowed_ips"`      // addresses or ranges that may connect, tokens included
	EmailDomains   []string `json:"email_domains"`    // only these can be invited
	TokenMaxDays   int      `json:"token_max_days"`   // new access tokens must expire within this
	ProjectCreate  string   `json:"project_create"`   // lowest role that may create projects (default member)
	MainApproval   bool     `json:"main_approval"`    // main always needs a second person, in every project
	StrictApproval bool     `json:"strict_approval"`  // the second person must have a proven e-mail address and not be invited by the first
	HideNames      bool     `json:"hide_names"`       // hide variable names of environments a person cannot open
	Emergency      bool     `json:"emergency"`        // members may open a locked environment themselves for one hour
	MaxAccessHours int      `json:"max_access_hours"` // longest temporary access (default 72)
	RotateDays     int      `json:"rotate_days"`      // values older than this are reported as due
	AIApps         string   `json:"ai_apps"`          // Claude and other apps: "" = each person decides, "names" = never values, "off" = not at all
	NoPersonal     bool     `json:"no_personal"`      // developers can't keep their own values for dev
	HistoryDays    int      `json:"history_days"`     // forget replaced values after this (0 keeps them forever)
	AuditDays      int      `json:"audit_days"`       // delete audit events after this (0 keeps them forever)
	ReadDays       int      `json:"read_days"`        // the same for pulls and views only (0 means 365)
}

func parsePolicy(s string) Policy {
	var p Policy
	json.Unmarshal([]byte(s), &p)
	return p
}

func parsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	return p.Masked(), err
}

func ipAllowed(ip string, list []string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap().WithZone("")
	for _, s := range list {
		if p, err := parsePrefix(s); err == nil && p.Contains(a) {
			return true
		}
	}
	return false
}

// normalizeIPs validates a list of addresses and ranges and returns them in canonical form.
func normalizeIPs(in []string) ([]string, error) {
	out := []string{}
	for _, s := range in {
		if strings.TrimSpace(s) == "" {
			continue
		}
		p, err := parsePrefix(s)
		if err != nil {
			return nil, errf(400, "%q is not an IP address or range like 203.0.113.0/24", strings.TrimSpace(s))
		}
		out = append(out, strings.TrimSuffix(strings.TrimSuffix(p.String(), "/32"), "/128"))
	}
	return out, nil
}

// enforce applies the organization's rules to a request. It runs on every organization and project endpoint.
func enforce(p *Principal, o *Org, role string) error {
	pol := &o.Policy
	deny := func(why, f string, a ...any) error { return &apiErr{code: 403, msg: fmt.Sprintf(f, a...), why: why} }
	if len(pol.AllowedIPs) > 0 && !ipAllowed(p.IP, pol.AllowedIPs) {
		return deny("ip", "%s only allows connections from its own network. Your address is %s.", o.Name, p.IP)
	}
	if p.User == nil || p.Tok == nil {
		return nil
	}
	if pol.SSOOnly && p.Tok.Method != "sso" && !(role == "owner" && p.Tok.MFA) {
		return deny("need_sso", "%s requires single sign-on. Sign in again with it.", o.Name)
	}
	if pol.Require2FA && !p.Tok.MFA && p.Tok.Method != "sso" {
		return deny("need_2fa", "%s requires two-factor authentication.", o.Name)
	}
	if h := pol.SessionHours; h > 0 && p.Tok.Kind == "session" && p.Tok.CreatedAt+int64(h)*3600 < now() {
		return deny("session_old", "%s asks people to sign in again every %d hours.", o.Name, h)
	}
	if p.Tok.Kind == "app" && pol.AIApps == "off" {
		return deny("ai_off", "%s doesn't allow connected apps like Claude. An admin can change that in the console, under Rules.", o.Name)
	}
	if d := pol.CLIDays; d > 0 && p.Tok.Kind == "app" && p.Tok.CreatedAt+int64(d)*86400 < now() {
		return deny("session_old", "%s asks for a new sign-in every %d days. Disconnect envx in %s and connect it again.", o.Name, d, p.Tok.Name)
	}
	if d := pol.CLIDays; d > 0 && p.Tok.Kind == "cli" && p.Tok.CreatedAt+int64(d)*86400 < now() {
		return deny("session_old", "%s asks for a new terminal sign-in every %d days. Run: envx login", o.Name, d)
	}
	return nil
}

func (pol *Policy) readDays() int {
	if pol.ReadDays > 0 {
		return pol.ReadDays
	}
	return 365
}

func (pol *Policy) emailAllowed(email string) bool {
	if len(pol.EmailDomains) == 0 {
		return true
	}
	_, dom, _ := strings.Cut(strings.ToLower(email), "@")
	for _, d := range pol.EmailDomains {
		if dom == d {
			return true
		}
	}
	return false
}

// needsApproval: a project's own setting, or the organization's rule for main.
func (o *Org) needsApproval(e *Env) bool {
	return e.Approval || (o.Policy.MainApproval && (e.Slug == "main" || e.Slug == "production"))
}

func (a *App) handlePolicyGet(w http.ResponseWriter, r *http.Request, p *Principal) error {
	o, _, err := a.orgFor(p, r.PathValue("org"))
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"policy": o.Policy, "your_ip": p.IP})
	return nil
}

func (a *App) handlePolicyPut(w http.ResponseWriter, r *http.Request, p *Principal) error {
	o, role, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	if o.Personal {
		return errf(400, "personal workspaces have no team rules")
	}
	before, err := json.Marshal(o.Policy)
	if err != nil {
		return err
	}
	var next Policy // a copy of its own: reading into o.Policy's lists would change what we compare with
	if err := json.Unmarshal(before, &next); err != nil {
		return err
	}
	if err := readJSON(r, &next); err != nil {
		return err
	}
	if next.AllowedIPs, err = normalizeIPs(next.AllowedIPs); err != nil {
		return err
	}
	doms := []string{}
	for _, d := range next.EmailDomains {
		d = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(d)), "@")
		if d == "" {
			continue
		}
		if strings.ContainsAny(d, " @/") || !strings.Contains(d, ".") {
			return errf(400, "%q is not an email domain", d)
		}
		doms = append(doms, d)
	}
	next.EmailDomains = doms
	for name, v := range map[string]struct{ n, max int }{"session_hours": {next.SessionHours, 24 * 30}, "cli_days": {next.CLIDays, 180}, "token_max_days": {next.TokenMaxDays, 3650},
		"max_access_hours": {next.MaxAccessHours, 24 * 30}, "rotate_days": {next.RotateDays, 3650}, "audit_days": {next.AuditDays, 3650}, "read_days": {next.ReadDays, 3650}, "history_days": {next.HistoryDays, 3650}} {
		if v.n < 0 || v.n > v.max {
			return errf(400, "%s must be between 0 and %d", name, v.max)
		}
	}
	if (next.AuditDays > 0 && next.AuditDays < 90) || (next.ReadDays > 0 && next.ReadDays < 30) {
		return errf(400, "keep changes for at least 90 days, and pulls and views for at least 30")
	}
	if next.ProjectCreate != "" && next.ProjectCreate != "member" && next.ProjectCreate != "admin" {
		return errf(400, "project_create must be member or admin")
	}
	if next.AIApps != "" && next.AIApps != "names" && next.AIApps != "off" {
		return errf(400, "ai_apps must be empty, names or off")
	}
	// Only an owner can loosen the rules that exist to keep admins honest.
	if role != "owner" && ((o.Policy.MainApproval && !next.MainApproval) || (o.Policy.StrictApproval && !next.StrictApproval) || (next.AuditDays > 0 && (o.Policy.AuditDays == 0 || next.AuditDays < o.Policy.AuditDays)) || next.readDays() < o.Policy.readDays()) {
		return errf(403, "only an owner can turn off approval for main or shorten how long the audit log is kept")
	}
	if role != "owner" && ((next.Emergency && !o.Policy.Emergency) || (next.HistoryDays > 0 && (o.Policy.HistoryDays == 0 || next.HistoryDays < o.Policy.HistoryDays))) {
		return errf(403, "only an owner can turn on emergency access, or have replaced values forgotten sooner")
	}
	if next.MainApproval && !o.Policy.MainApproval {
		var n int
		if err := a.db.QueryRow(`SELECT COUNT(*) FROM members m JOIN users u ON u.id=m.user_id WHERE m.org_id=? AND m.role IN ('admin','owner') AND u.disabled=0`, o.ID).Scan(&n); err != nil {
			return err
		}
		if n < 2 {
			return errf(400, "a second person has to approve changes to main, but %s has only one admin. Invite another admin first", o.Name)
		}
	}
	if next.SSOOnly && !o.Policy.SSOOnly {
		if _, err := a.ssoReady(); err != nil {
			return errf(400, "set up single sign-on on this server first, or nobody could get in")
		}
	}
	// Never let someone lock themselves out by saving.
	if err := enforce(p, &Org{Name: o.Name, Policy: next}, role); err != nil {
		var ae *apiErr = err.(*apiErr)
		hint := map[string]string{"ip": "add your own address " + p.IP + " first", "need_2fa": "turn on two-factor for your own account and sign in with it first",
			"need_sso": "sign in with single sign-on yourself first, so you know it works", "session_old": "sign in again first"}[ae.why]
		return errf(400, "this would lock you out: %s", hint)
	}
	after, _ := json.Marshal(next)
	if _, err := a.db.Exec(`UPDATE orgs SET policy=? WHERE id=?`, string(after), o.ID); err != nil {
		return err
	}
	if d := policyDiff(before, after); d != "" {
		a.audit(p, o.ID, "", "policy.update", o.Slug, d)
	}
	writeJSON(w, 200, map[string]any{"policy": next})
	return nil
}

// policyDiff lists what changed, for the audit log: "require_2fa: false → true".
func policyDiff(a, b []byte) string {
	var x, y map[string]any
	json.Unmarshal(a, &x)
	json.Unmarshal(b, &y)
	var out []string
	for k, v := range y {
		o, _ := json.Marshal(x[k])
		n, _ := json.Marshal(v)
		if string(o) != string(n) {
			out = append(out, k+": "+string(o)+" → "+string(n))
		}
	}
	sort.Strings(out)
	return strings.Join(out, "; ")
}
