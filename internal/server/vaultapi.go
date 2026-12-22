package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
)

// Self-hosted panels (Coolify, Dokploy) and the External Secrets Operator can read from HashiCorp Vault. envx answers
// the few questions they ask, in the same format: version 2 of the key/value store, read only, with an ordinary
// access token of envx. The path is organization/project/environment[/service]. The name of the mount doesn't matter.

func (a *App) routesVault(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/sys/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"initialized": true, "sealed": false, "standby": false, "version": "1.15.0", "cluster_name": "envx"})
	})
	mux.HandleFunc("GET /v1/auth/token/lookup-self", a.vaultAPI(a.vaultLookup))
	mux.HandleFunc("GET /v1/sys/internal/ui/mounts/{path...}", a.vaultAPI(func(w http.ResponseWriter, r *http.Request, p *Principal) error {
		mount, _, _ := strings.Cut(r.PathValue("path"), "/")
		vaultData(w, map[string]any{"type": "kv", "path": mount + "/", "options": map[string]string{"version": "2"}})
		return nil
	}))
	mux.HandleFunc("GET /v1/{mount}/data/{path...}", a.vaultAPI(a.vaultRead))
	mux.HandleFunc("LIST /v1/{mount}/metadata/{path...}", a.vaultAPI(a.vaultList))
	mux.HandleFunc("GET /v1/{mount}/metadata/{path...}", a.vaultAPI(func(w http.ResponseWriter, r *http.Request, p *Principal) error {
		if r.URL.Query().Get("list") != "true" {
			return errf(404, "only lists can be read here: add ?list=true")
		}
		return a.vaultList(w, r, p)
	}))
	mux.HandleFunc("/v1/", func(w http.ResponseWriter, r *http.Request) {
		vaultErr(w, errf(404, "envx only answers questions about reading secrets here"))
	})
}

func vaultErr(w http.ResponseWriter, err error) {
	var ae *apiErr
	if !errors.As(err, &ae) {
		ae = errf(500, "internal error")
	}
	code := ae.code
	if code == 401 { // what Vault says to a token it doesn't know
		code = 403
	}
	writeJSON(w, code, map[string]any{"errors": []string{ae.msg}})
}

func vaultData(w http.ResponseWriter, data any) {
	writeJSON(w, 200, map[string]any{"request_id": newID(), "lease_id": "", "renewable": false, "lease_duration": 0, "data": data, "wrap_info": nil, "warnings": nil, "auth": nil})
}

// vaultAPI lets in access tokens and nothing else: no browser session, no person's sign-in.
func (a *App) vaultAPI(fn hfn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := r.Header.Get("X-Vault-Token")
		if tok == "" {
			tok = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		}
		r = r.Clone(r.Context())
		r.Header.Del("Cookie")
		r.Header.Set("Authorization", "Bearer "+tok)
		p, err := a.authenticate(r)
		if err != nil {
			vaultErr(w, err)
			return
		}
		if p == nil || p.Tok == nil || p.Tok.Kind != "service" {
			vaultErr(w, errf(403, "permission denied. Use an access token from the settings of a project in envx"))
			return
		}
		p.IP = a.clientIP(r)
		defer p.release()
		if err := fn(w, r, p); err != nil {
			vaultErr(w, err)
		}
	}
}

func (a *App) vaultLookup(w http.ResponseWriter, r *http.Request, p *Principal) error {
	vaultData(w, map[string]any{"accessor": p.Tok.ID, "display_name": p.Tok.Name, "policies": []string{"read-only"}, "renewable": false, "ttl": 0, "type": "service", "num_uses": 0, "path": "auth/token/create"})
	return nil
}

func vaultPath(r *http.Request) []string {
	return slices.DeleteFunc(strings.Split(r.PathValue("path"), "/"), func(s string) bool { return s == "" })
}

func (a *App) vaultRead(w http.ResponseWriter, r *http.Request, p *Principal) error {
	at := vaultPath(r)
	if len(at) < 3 || len(at) > 4 {
		return errf(404, "the path is organization/project/environment, or organization/project/environment/service")
	}
	r.SetPathValue("org", at[0])
	r.SetPathValue("proj", at[1])
	svc := ""
	if len(at) == 4 {
		svc = at[3]
	}
	sc, err := a.scope(p, r, at[2], svc)
	if err != nil {
		return err
	}
	if !sc.acc.canRead(sc.env, sc.svcID) {
		return errf(403, "permission denied: this token doesn't open %s", scopeLabel(sc))
	}
	items, err := a.load(sc, true)
	if err != nil {
		return err
	}
	m := expandRefs(itemMap(items))
	version, last := 1, int64(0)
	for _, it := range items {
		version = max(version, it.Version)
		last = max(last, it.UpdatedAt)
	}
	if err := a.auditUse(p, sc, "secrets.pull", "pull", plural(len(m), "key", "keys")+", in the format of Vault"); err != nil {
		return err
	}
	vaultData(w, map[string]any{"data": m, "metadata": map[string]any{"version": version, "created_time": time.Unix(last, 0).UTC().Format(time.RFC3339), "deletion_time": "", "destroyed": false, "custom_metadata": nil}})
	return nil
}

// vaultList shows the one organization, project and environment that the token belongs to.
func (a *App) vaultList(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var org, proj string
	if err := a.db.QueryRow(`SELECT o.slug,p.slug FROM projects p JOIN orgs o ON o.id=p.org_id WHERE p.id=? AND p.deleted_at=0`, p.Tok.ProjectID).Scan(&org, &proj); err != nil {
		return errNotFound
	}
	acc, err := a.projectFor(p, org, proj)
	if err != nil {
		return err
	}
	at, keys := vaultPath(r), []string{}
	switch {
	case len(at) == 0:
		keys = []string{org + "/"}
	case at[0] != org || (len(at) > 1 && at[1] != proj) || len(at) > 3:
		return errNotFound
	case len(at) == 1:
		keys = []string{proj + "/"}
	default:
		envs, err := a.projectEnvs(acc.Proj.ID)
		if err != nil {
			return err
		}
		names := a.serviceNames(acc.Proj.ID)
		for _, e := range envs {
			services := []string{}
			for _, sid := range sorted(names) {
				if sid != "" && acc.canRead(e, sid) {
					services = append(services, names[sid])
				}
			}
			if len(at) == 3 {
				if at[2] == e.Slug {
					keys = services
				}
				continue
			}
			if acc.canRead(e, "") {
				keys = append(keys, e.Slug)
			}
			if len(services) > 0 {
				keys = append(keys, e.Slug+"/")
			}
		}
	}
	if len(keys) == 0 {
		return errNotFound
	}
	slices.Sort(keys)
	vaultData(w, map[string]json.RawMessage{"keys": json.RawMessage(toJSON(keys))})
	return nil
}
