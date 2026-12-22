package server

import (
	"net/http"
	"strings"
)

func (a *App) routesIntegrations(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/orgs/{org}/integrations", a.api(true, a.handleIntegrations))
	mux.HandleFunc("PATCH /api/orgs/{org}/projects/{proj}/github/targets/{id}", a.api(true, a.handleTargetUpdate))
}

// GET /api/orgs/{org}/integrations: everything in the organization's projects that sends something elsewhere, so that
// a connection that stopped working isn't only visible to those who happen to open the project.
func (a *App) handleIntegrations(w http.ResponseWriter, r *http.Request, p *Principal) error {
	o, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	rows, err := a.db.Query(`SELECT p.slug,i.repo,i.created_by,i.token_at,i.removing,
	    EXISTS(SELECT 1 FROM users u JOIN members m ON m.user_id=u.id WHERE m.org_id=p.org_id AND u.email=i.created_by AND u.disabled=0),
	    COUNT(t.id),COALESCE(SUM(t.fails>0 OR t.last_status LIKE 'error%'),0),COALESCE(MAX(t.last_sync_at),0),COALESCE(MAX(CASE WHEN t.fails>0 OR t.last_status LIKE 'error%' THEN t.last_status END),'')
	  FROM integrations i JOIN projects p ON p.id=i.project_id LEFT JOIN sync_targets t ON t.project_id=p.id AND `+liveTarget+`
	  WHERE p.org_id=? AND p.deleted_at=0 GROUP BY i.id ORDER BY p.slug`, o.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	type connRow struct {
		Project     string `json:"project"`
		Repo        string `json:"repo"`
		TokenBy     string `json:"token_by"`
		TokenAt     int64  `json:"token_at"`
		TokenByLeft bool   `json:"token_by_left"` // the person isn't in the organization any more, their token still is
		Removing    bool   `json:"removing"`
		Targets     int    `json:"targets"`
		Failing     int    `json:"failing"`
		LastSyncAt  int64  `json:"last_sync_at"`
		LastError   string `json:"last_error"`
	}
	conns := []*connRow{}
	for rows.Next() {
		c := &connRow{}
		var here bool
		if err := rows.Scan(&c.Project, &c.Repo, &c.TokenBy, &c.TokenAt, &c.Removing, &here, &c.Targets, &c.Failing, &c.LastSyncAt, &c.LastError); err != nil {
			return err
		}
		c.TokenByLeft, c.LastError = !here, strings.TrimPrefix(c.LastError, "error: ")
		conns = append(conns, c)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	hooks, err := a.webhookRows(`p.org_id=? AND p.deleted_at=0 ORDER BY p.slug,w.created_at`, o.ID)
	if err != nil {
		return err
	}
	hosts, err := a.hostingRows(`p.org_id=? AND p.deleted_at=0`, o.ID)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"github": conns, "webhooks": hooks, "hosting": hosts})
	return nil
}
