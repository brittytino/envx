package server

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/brittytino/envx/internal/brand"
)

// Access reviews: a snapshot of everyone and everything with access, a decision about each line, and proof that the
// decisions were carried out. Evidence: the files an auditor asks for, in one download.

func (a *App) routesReviews(mux *http.ServeMux) {
	const o = "/api/orgs/{org}"
	mux.HandleFunc("GET "+o+"/reviews", a.api(true, a.handleReviewList))
	mux.HandleFunc("POST "+o+"/reviews", a.api(true, a.handleReviewCreate))
	mux.HandleFunc("GET "+o+"/reviews/{id}", a.api(true, a.handleReviewGet))
	mux.HandleFunc("PATCH "+o+"/reviews/{id}", a.api(true, a.handleReviewDecide))
	mux.HandleFunc("POST "+o+"/reviews/{id}/finish", a.api(true, a.handleReviewFinish))
	mux.HandleFunc("DELETE "+o+"/reviews/{id}", a.api(true, a.handleReviewCancel))
	mux.HandleFunc("GET "+o+"/evidence", a.api(true, a.handleEvidence))
}

type review struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Status    string `json:"status"` // open | done
	CreatedBy string `json:"created_by"`
	CreatedAt int64  `json:"created_at"`
	DoneBy    string `json:"done_by"`
	DoneAt    int64  `json:"done_at"`
	Total     int    `json:"total"`
	Decided   int    `json:"decided"`
	Remove    int    `json:"remove"`
}

type reviewItem struct {
	ID        string         `json:"id"`
	Kind      string         `json:"kind"` // member | invite | token | trust
	Label     string         `json:"label"`
	Access    map[string]any `json:"access"`
	Flags     []string       `json:"flags"`
	Decision  string         `json:"decision"` // "" | keep | remove
	Note      string         `json:"note"`
	DecidedBy string         `json:"decided_by"`
	DecidedAt int64          `json:"decided_at"`
	Outcome   string         `json:"outcome"`
	Self      bool           `json:"self"` // about the caller: somebody else should decide

	subject string
}

func (a *App) reviews(orgID, where string, args ...any) ([]*review, error) {
	rows, err := a.db.Query(`SELECT r.id,r.name,r.status,r.created_by,r.created_at,r.done_by,r.done_at,COUNT(i.id),COALESCE(SUM(i.decision<>''),0),COALESCE(SUM(i.decision='remove'),0)
	  FROM reviews r LEFT JOIN review_items i ON i.review_id=r.id WHERE r.org_id=? AND `+where+` GROUP BY r.id ORDER BY r.created_at DESC,r.id`, append([]any{orgID}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*review{}
	for rows.Next() {
		v := &review{}
		if err := rows.Scan(&v.ID, &v.Name, &v.Status, &v.CreatedBy, &v.CreatedAt, &v.DoneBy, &v.DoneAt, &v.Total, &v.Decided, &v.Remove); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (a *App) reviewItems(reviewID, me string) ([]*reviewItem, error) {
	rows, err := a.db.Query(`SELECT id,kind,subject_id,label,access,flags,decision,note,decided_by,decided_at,outcome FROM review_items WHERE review_id=?
	  ORDER BY CASE kind WHEN 'member' THEN 0 WHEN 'invite' THEN 1 WHEN 'token' THEN 2 ELSE 3 END, flags='[]', label`, reviewID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*reviewItem{}
	for rows.Next() {
		it := &reviewItem{Access: map[string]any{}, Flags: []string{}}
		var access, flags string
		if err := rows.Scan(&it.ID, &it.Kind, &it.subject, &it.Label, &access, &flags, &it.Decision, &it.Note, &it.DecidedBy, &it.DecidedAt, &it.Outcome); err != nil {
			return nil, err
		}
		json.Unmarshal([]byte(access), &it.Access)
		json.Unmarshal([]byte(flags), &it.Flags)
		it.Self = it.Kind == "member" && it.subject == me
		out = append(out, it)
	}
	return out, rows.Err()
}

func (a *App) handleReviewList(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	out, err := a.reviews(org.ID, `1`)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"reviews": out})
	return nil
}

func (a *App) handleReviewCreate(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	if org.Personal {
		return errf(400, "a personal workspace has nobody to review")
	}
	var in struct{ Name string }
	if err := readJSON(r, &in); err != nil {
		return err
	}
	if in.Name = clip(in.Name, 80); in.Name == "" {
		in.Name = "Access review, " + time.Now().UTC().Format("January 2006")
	}
	items, err := a.snapshot(org)
	if err != nil {
		return err
	}
	id := newID()
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var open int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM reviews WHERE org_id=? AND status='open'`, org.ID).Scan(&open); err != nil {
		return err
	}
	if open > 0 {
		return errf(409, "finish or cancel the open review first")
	}
	if _, err := tx.Exec(`INSERT INTO reviews(id,org_id,name,created_by,created_at) VALUES(?,?,?,?,?)`, id, org.ID, in.Name, p.User.Email, now()); err != nil {
		return err
	}
	for _, it := range items {
		if _, err := tx.Exec(`INSERT INTO review_items(id,review_id,kind,subject_id,label,access,flags) VALUES(?,?,?,?,?,?,?)`, newID(), id, it.Kind, it.subject, it.Label, jsonText(it.Access), jsonText(it.Flags)); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	a.audit(p, org.ID, "", "review.start", in.Name, plural(len(items), "line", "lines"))
	writeJSON(w, 201, map[string]string{"id": id})
	return nil
}

// snapshot lists everyone and everything that can reach variables right now.
func (a *App) snapshot(org *Org) ([]*reviewItem, error) {
	people, err := a.people(org)
	if err != nil {
		return nil, err
	}
	om, err := a.loadOrgMap(org)
	if err != nil {
		return nil, err
	}
	out, n := []*reviewItem{}, now()
	for _, m := range people {
		it := &reviewItem{Kind: "member", subject: m.ID, Label: m.Email, Flags: []string{}}
		projects := []map[string]any{}
		for _, pr := range om.projects {
			if ac := om.access(pr, m.ID, m.Role); ac != nil {
				projects = append(projects, map[string]any{"project": pr.Slug, "role": ac.Role, "via": om.via(pr, m.ID, m.Role), "envs": om.levels(pr, ac)})
			}
		}
		it.Access = map[string]any{"role": m.Role, "name": m.Name, "groups": m.Groups, "last_active": m.LastActive, "joined_at": m.Joined, "two_factor": m.TwoFactor, "projects": projects}
		if rank[m.Role] >= rank["admin"] {
			it.Flags = append(it.Flags, "admin")
		}
		if !m.TwoFactor && !(len(m.SignIn) == 1 && m.SignIn[0] == "sso") {
			it.Flags = append(it.Flags, "no_2fa")
		}
		if m.LastActive < n-idleAfter && m.Joined < n-idleAfter {
			it.Flags = append(it.Flags, "idle")
		}
		if m.Disabled {
			it.Flags = append(it.Flags, "disabled")
		}
		out = append(out, it)
	}
	if err := a.each(`SELECT id,email||' '||role,created_at FROM invites WHERE org_id=? AND expires_at>? ORDER BY email`, []any{org.ID, n}, func(id, who string, at int) {
		email, role, _ := strings.Cut(who, " ")
		it := &reviewItem{Kind: "invite", subject: id, Label: email, Access: map[string]any{"role": role, "sent_at": at}, Flags: []string{}}
		if rank[role] >= rank["admin"] {
			it.Flags = append(it.Flags, "admin")
		}
		out = append(out, it)
	}); err != nil {
		return nil, err
	}
	toks, err := a.serviceTokens(org, `1`)
	if err != nil {
		return nil, err
	}
	for _, t := range toks {
		out = append(out, &reviewItem{Kind: "token", subject: t.ID, Label: t.Name, Flags: t.Issues, Access: map[string]any{"project": t.Project, "env": orDefault(t.Env, "any"),
			"service": orDefault(t.Service, "any"), "owner": t.Owner, "created_at": t.CreatedAt, "last_used": t.LastUsed, "expires_at": t.ExpiresAt}})
	}
	rows, err := a.db.Query(`SELECT t.id,t.name,t.subject,t.ref,p.slug,e.slug,COALESCE(s.name,'any'),t.created_by,t.created_at,t.last_used FROM trusts t JOIN projects p ON p.id=t.project_id JOIN environments e ON e.id=t.env_id
	  LEFT JOIN services s ON s.id=t.service_id WHERE p.org_id=? AND `+live("t")+` ORDER BY t.name`, org.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		it := &reviewItem{Kind: "trust", Flags: []string{}}
		var subject, ref, proj, env, svc, by string
		var created, used int64
		if err := rows.Scan(&it.subject, &it.Label, &subject, &ref, &proj, &env, &svc, &by, &created, &used); err != nil {
			return nil, err
		}
		it.Access = map[string]any{"repo": subject, "ref": orDefault(ref, "any branch"), "project": proj, "env": env, "service": svc, "owner": by, "created_at": created, "last_used": used}
		if used < n-idleAfter && created < n-14*day {
			it.Flags = append(it.Flags, "unused")
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// loadReview returns one review of the caller's organization.
func (a *App) loadReview(p *Principal, r *http.Request) (*Org, string, *review, error) {
	org, role, err := a.orgAdmin(p, r)
	if err != nil {
		return nil, "", nil, err
	}
	list, err := a.reviews(org.ID, `r.id=?`, r.PathValue("id"))
	if err != nil {
		return nil, "", nil, err
	}
	if len(list) == 0 {
		return nil, "", nil, errNotFound
	}
	return org, role, list[0], nil
}

func (a *App) handleReviewGet(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, _, v, err := a.loadReview(p, r)
	if err != nil {
		return err
	}
	items, err := a.reviewItems(v.ID, p.User.ID)
	if err != nil {
		return err
	}
	if r.URL.Query().Get("format") == "csv" {
		a.audit(p, org.ID, "", "review.export", v.Name, "")
		c := csvDownload(w, "envx-review-"+slugify(v.Name))
		writeRows(c, reviewTable(v, items))
		return c.Error()
	}
	admins, err := a.adminCount(org.ID)
	if err != nil {
		return err
	}
	for _, it := range items {
		it.Self = it.Self && admins > 1 // with nobody else there, the only admin may keep their own access
	}
	writeJSON(w, 200, map[string]any{"review": v, "items": items})
	return nil
}

func reviewTable(v *review, items []*reviewItem) [][]string {
	out := [][]string{{"kind", "who_or_what", "access", "flags", "decision", "note", "decided_by", "decided_at", "outcome"}}
	for _, it := range items {
		out = append(out, []string{it.Kind, it.Label, jsonText(it.Access), strings.Join(it.Flags, " "), orDefault(it.Decision, "none"), it.Note, it.DecidedBy, stamp(it.DecidedAt), it.Outcome})
	}
	return out
}

// PATCH {items: [ids], decision: keep|remove|"", note}
func (a *App) adminCount(orgID string) (n int, err error) {
	err = a.db.QueryRow(`SELECT COUNT(*) FROM members m JOIN users u ON u.id=m.user_id WHERE m.org_id=? AND m.role IN ('admin','owner') AND u.disabled=0`, orgID).Scan(&n)
	return
}

func (a *App) handleReviewDecide(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, role, v, err := a.loadReview(p, r)
	if err != nil {
		return err
	}
	if v.Status != "open" {
		return errf(409, "this review is finished")
	}
	var in struct {
		Items          []string
		Decision, Note string
	}
	if err := readJSON(r, &in); err != nil {
		return err
	}
	if in.Decision != "" && in.Decision != "keep" && in.Decision != "remove" {
		return errf(400, "a decision is keep or remove")
	}
	items, err := a.reviewItems(v.ID, p.User.ID)
	if err != nil {
		return err
	}
	by := map[string]*reviewItem{}
	for _, it := range items {
		by[it.ID] = it
	}
	admins, err := a.adminCount(org.ID)
	if err != nil {
		return err
	}
	who, at := p.User.Email, now()
	if in.Decision == "" {
		who, at = "", 0
	}
	for _, id := range in.Items {
		it := by[id]
		if it == nil {
			return errNotFound
		}
		if it.Self && admins > 1 {
			return errf(403, "somebody else has to decide about your own access")
		}
		if it.Self && in.Decision == "remove" {
			return errf(400, "you can't remove yourself in a review")
		}
		if it.Kind == "member" && it.Access["role"] == "owner" && in.Decision == "remove" && role != "owner" {
			return errf(403, "only an owner can remove %s", it.Label)
		}
	}
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, id := range in.Items {
		// the status is checked again here, so a decision can't slip in after somebody finished the review
		if _, err := tx.Exec(`UPDATE review_items SET decision=?,note=?,decided_by=?,decided_at=? WHERE id=? AND review_id=(SELECT id FROM reviews WHERE id=? AND status='open')`, in.Decision, clip(in.Note, 300), who, at, id, v.ID); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

// handleReviewFinish closes the review and carries out what was decided. Each line gets an outcome.
func (a *App) handleReviewFinish(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, role, v, err := a.loadReview(p, r)
	if err != nil {
		return err
	}
	res, err := a.db.Exec(`UPDATE reviews SET status='done',done_by=?,done_at=? WHERE id=? AND status='open' AND NOT EXISTS(SELECT 1 FROM review_items WHERE review_id=reviews.id AND decision='')`, p.User.Email, now(), v.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if v.Status != "open" {
			return errf(409, "this review is finished")
		}
		return errf(400, "%s still open", plural(v.Total-v.Decided, "line is", "lines are"))
	}
	items, err := a.reviewItems(v.ID, p.User.ID)
	if err != nil {
		return err
	}
	removed, failed := 0, 0
	for _, it := range items {
		outcome := "kept"
		if it.Decision == "remove" {
			switch err := a.carryOut(p, org, role, it); {
			case err == errNotFound:
				outcome = "was already gone"
			case err != nil:
				outcome = "not removed: " + err.Error()
				failed++
			default:
				outcome = "removed"
				removed++
			}
		}
		if _, err := a.db.Exec(`UPDATE review_items SET outcome=? WHERE id=?`, outcome, it.ID); err != nil {
			return err
		}
	}
	detail := fmt.Sprintf("%d kept, %d removed", len(items)-v.Remove, removed)
	if failed > 0 {
		detail += fmt.Sprintf(", %d could not be removed", failed)
	}
	a.audit(p, org.ID, "", "review.finish", v.Name, detail)
	writeJSON(w, 200, map[string]any{"removed": removed, "failed": failed})
	return nil
}

func (a *App) carryOut(p *Principal, org *Org, role string, it *reviewItem) error {
	switch it.Kind {
	case "member":
		cur, u, err := a.memberOf(org.ID, it.subject)
		if err != nil {
			return err
		}
		if cur == "owner" && role != "owner" {
			return errf(403, "only an owner can remove an owner")
		}
		_, err = a.removeMember(p, org, &u, true, true)
		return err
	case "invite":
		var email string
		if err := a.db.QueryRow(`DELETE FROM invites WHERE id=? AND org_id=? RETURNING email`, it.subject, org.ID).Scan(&email); err == sql.ErrNoRows {
			return errNotFound
		} else if err != nil {
			return err
		}
		a.audit(p, org.ID, "", "member.invite.cancel", email, "access review")
		return nil
	case "token":
		var pid string
		if a.db.QueryRow(`SELECT t.project_id FROM tokens t JOIN projects p ON p.id=t.project_id WHERE t.id=? AND p.org_id=?`, it.subject, org.ID).Scan(&pid) != nil {
			return errNotFound
		}
		return a.revokeToken(p, org.ID, pid, it.subject)
	case "trust":
		var pid string
		if err := a.db.QueryRow(`DELETE FROM trusts WHERE id=? AND project_id IN (SELECT id FROM projects WHERE org_id=?) RETURNING project_id`, it.subject, org.ID).Scan(&pid); err == sql.ErrNoRows {
			return errNotFound
		} else if err != nil {
			return err
		}
		a.audit(p, org.ID, pid, "trust.delete", it.Label, "access review")
		return nil
	}
	return errNotFound
}

func (a *App) handleReviewCancel(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, _, v, err := a.loadReview(p, r)
	if err != nil {
		return err
	}
	res, err := a.db.Exec(`DELETE FROM reviews WHERE id=? AND status='open'`, v.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errf(409, "a finished review is kept as evidence")
	}
	a.audit(p, org.ID, "", "review.cancel", v.Name, "")
	writeJSON(w, 200, map[string]bool{"ok": true})
	return nil
}

// ---------- evidence ----------

func stamp(t int64) string {
	if t == 0 {
		return ""
	}
	return time.Unix(t, 0).UTC().Format(time.RFC3339)
}

func writeRows(c *csv.Writer, rows [][]string) {
	for _, row := range rows {
		for i := range row {
			row[i] = csvSafe(row[i])
		}
		c.Write(row)
	}
	c.Flush()
}

func csvBytes(rows [][]string) []byte {
	var b bytes.Buffer
	writeRows(csv.NewWriter(&b), rows)
	return b.Bytes()
}

// GET /api/orgs/{org}/evidence?days=90 packs what an auditor usually asks for. No values are in it.
func (a *App) handleEvidence(w http.ResponseWriter, r *http.Request, p *Principal) error {
	org, _, err := a.orgAdmin(p, r)
	if err != nil {
		return err
	}
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if days <= 0 || days > 3650 {
		days = 90
	}
	since := now() - int64(days)*day
	files, err := a.evidence(org, since)
	if err != nil {
		return err
	}
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(10 * time.Minute))
	at := time.Now().UTC()
	manifest := map[string]any{"organization": org.Name, "slug": org.Slug, "created_at": at.Format(time.RFC3339), "created_by": p.User.Email,
		"period_from": stamp(since), "period_to": at.Format(time.RFC3339), "envx_version": brand.Version}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	sums := map[string]string{}
	for _, n := range names {
		h := sha256.Sum256(files[n])
		sums[n] = hex.EncodeToString(h[:])
	}
	manifest["sha256"] = sums
	mf, _ := json.MarshalIndent(manifest, "", "  ")
	sum := sha256.Sum256(mf)
	// The log keeps the manifest's checksum, so anyone can later show that these files are the ones envx wrote.
	if err := a.audit(p, org.ID, "", "evidence.export", org.Slug, fmt.Sprintf("%d days, manifest sha256 %s", days, hex.EncodeToString(sum[:]))); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="envx-evidence-%s-%s.zip"`, org.Slug, at.Format("2006-01-02")))
	z := zip.NewWriter(w)
	files["manifest.json"] = mf
	files["README.txt"] = []byte(evidenceReadme)
	for _, n := range append([]string{"README.txt", "manifest.json"}, names...) {
		f, err := z.CreateHeader(&zip.FileHeader{Name: n, Method: zip.Deflate, Modified: at})
		if err != nil {
			return nil // the client went away
		}
		if _, err := io.Copy(f, bytes.NewReader(files[n])); err != nil {
			return nil
		}
	}
	z.Close()
	return nil
}

const evidenceReadme = `Evidence exported by envx. It contains no values of variables.

people.csv        everyone in the organization: role, two-factor, sign-in methods, last activity
access.csv        what each person can do in each environment, and where that comes from
temporary.csv     requested and emergency access, who decided, and when it ended
tokens.csv        service tokens: scope, owner, last use, end date
changes.csv       changes that needed a second person: who asked, who decided
values.csv        names of variables with the date of their last change and when they are due (no values)
rules.json        the organization's rules at the time of the export
audit.csv         the audit log of the period, without pulls and views
audit-check.json  result of checking the seals of the whole audit log
reviews/          access reviews with every decision and its outcome
manifest.json     SHA-256 of every file; its own checksum is in the audit log (evidence.export)

Times are UTC.
`

func (a *App) evidence(org *Org, since int64) (map[string][]byte, error) {
	files := map[string][]byte{}
	people, err := a.people(org)
	if err != nil {
		return nil, err
	}
	t := [][]string{{"email", "name", "role", "groups", "two_factor", "sign_in", "joined", "last_active", "invited_by", "disabled"}}
	for _, m := range people {
		t = append(t, []string{m.Email, m.Name, m.Role, strings.Join(m.Groups, ", "), fmt.Sprint(m.TwoFactor), strings.Join(m.SignIn, ", "), stamp(m.Joined), stamp(m.LastActive), m.InvitedBy, fmt.Sprint(m.Disabled)})
	}
	files["people.csv"] = csvBytes(t)
	om, err := a.loadOrgMap(org)
	if err != nil {
		return nil, err
	}
	files["access.csv"] = csvBytes(append([][]string{{"person", "organization_role", "project", "project_role", "comes_from", "environment", "access", "temporary"}}, om.table(people, "")...))

	gs, err := a.grants(org, `g.created_at>=?`, since)
	if err != nil {
		return nil, err
	}
	t = [][]string{{"person", "project", "environment", "access", "reason", "emergency", "status", "asked", "decided_by", "decided", "ends"}}
	for _, g := range gs {
		t = append(t, []string{g.User, g.Project, g.Env, g.Level, g.Reason, fmt.Sprint(g.Emergency), g.Status, stamp(g.CreatedAt), g.DecidedBy, stamp(g.DecidedAt), stamp(g.ExpiresAt)})
	}
	files["temporary.csv"] = csvBytes(t)
	toks, err := a.serviceTokens(org, `1`)
	if err != nil {
		return nil, err
	}
	t = [][]string{{"name", "project", "environment", "service", "owner", "created_by", "created", "last_used", "expires", "allowed_ips", "issues"}}
	for _, k := range toks {
		t = append(t, []string{k.Name, k.Project, orDefault(k.Env, "any"), orDefault(k.Service, "any"), k.Owner, k.CreatedBy, stamp(k.CreatedAt), stamp(k.LastUsed), stamp(k.ExpiresAt), strings.Join(k.AllowedIPs, " "), strings.Join(k.Issues, " ")})
	}
	files["tokens.csv"] = csvBytes(t)

	table := func(name string, head []string, q string, args ...any) error {
		rows, err := a.db.Query(q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		out := [][]string{head}
		for rows.Next() {
			vals, ptrs := make([]sql.NullString, len(head)), make([]any, len(head))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				return err
			}
			row := make([]string, len(head))
			for i, v := range vals {
				row[i] = v.String
				if n, err := strconv.ParseInt(v.String, 10, 64); err == nil && strings.HasSuffix(head[i], "_at") {
					row[i] = stamp(n)
				}
			}
			out = append(out, row)
		}
		files[name] = csvBytes(out)
		return rows.Err()
	}
	// decisions stay on record when the project is deleted later, under the name it had
	if err := table("changes.csv", []string{"project", "environment", "service", "change", "note", "status", "asked_by", "asked_at", "decided_by", "decided_at", "review_note"},
		`SELECT CASE WHEN p.old_slug<>'' THEN p.old_slug ELSE p.slug END,CASE WHEN e.old_slug<>'' THEN e.old_slug ELSE e.slug END,COALESCE(CASE WHEN s.old_name<>'' THEN s.old_name ELSE s.name END,'shared'),c.summary,c.note,c.status,c.created_by,c.created_at,c.reviewed_by,c.reviewed_at,c.review_note FROM change_requests c JOIN projects p ON p.id=c.project_id
		 JOIN environments e ON e.id=c.env_id LEFT JOIN services s ON s.id=c.service_id WHERE p.org_id=? AND c.created_at>=? ORDER BY c.created_at`, org.ID, since); err != nil {
		return nil, err
	}
	if err := table("values.csv", []string{"project", "environment", "service", "variable", "version", "changed_by", "changed_at", "due_at", "marked"},
		`SELECT p.slug,e.slug,COALESCE(v.name,'shared'),s.key,s.version,s.updated_by,s.updated_at,CASE WHEN s.due_at>0 THEN s.due_at WHEN ?>0 THEN s.updated_at+?*86400 ELSE 0 END,s.flagged
		 FROM secrets s JOIN projects p ON p.id=s.project_id JOIN environments e ON e.id=s.env_id LEFT JOIN services v ON v.id=s.service_id
		 WHERE p.org_id=? AND p.deleted_at=0 AND e.deleted_at=0 AND COALESCE(v.deleted_at,0)=0 ORDER BY 1,e.position,3,4`, org.Policy.RotateDays, org.Policy.RotateDays, org.ID); err != nil {
		return nil, err
	}
	if err := table("audit.csv", []string{"id", "happened_at", "actor", "action", "project", "target", "detail", "ip"},
		`SELECT id,at,actor,action,project,target,detail,ip FROM audit WHERE org_id=? AND reads=0 AND at>=? ORDER BY id`, org.ID, since); err != nil {
		return nil, err
	}
	files["rules.json"], _ = json.MarshalIndent(org.Policy, "", "  ")
	res, err := a.verifyAudit(org.ID)
	if err != nil {
		return nil, err
	}
	files["audit-check.json"], _ = json.MarshalIndent(res, "", "  ")
	list, err := a.reviews(org.ID, `(r.created_at>=? OR r.done_at>=?)`, since, since)
	if err != nil {
		return nil, err
	}
	for _, v := range list {
		items, err := a.reviewItems(v.ID, "")
		if err != nil {
			return nil, err
		}
		files["reviews/"+time.Unix(v.CreatedAt, 0).UTC().Format("2006-01-02")+"-"+slugify(v.Name)+"-"+v.ID[:4]+".csv"] = csvBytes(reviewTable(v, items))
	}
	return files, nil
}
