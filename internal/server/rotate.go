package server

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/brittytino/envx/internal/vault"
)

// sealed describes one encrypted column: how to find its rows and what each value is bound to. The two lists
// below have to name every encrypted column there is; TestEverySealedColumnIsKnown compares them with the schema.
type sealed struct {
	what       string // for people, when one can't be opened
	table, col string
	keys       []string // columns that identify a row, also used for the binding
	bind       func(projID string, k []string) string
}

// Encrypted with the project's data key.
var projectSealed = []sealed{
	{"the value of", "secrets", "value", []string{"env_id", "service_id", "key"}, func(p string, k []string) string { return string(aad(p, k[0], k[1], k[2])) }},
	{"an earlier value of", "secret_versions", "value", []string{"id", "env_id", "service_id", "key"}, func(p string, k []string) string { return string(aad(p, k[1], k[2], k[3])) }},
	{"the change request", "change_requests", "payload", []string{"id"}, func(_ string, k []string) string { return string(payloadAAD(k[0])) }},
	{"the webhook", "webhooks", "config_enc", []string{"id"}, func(_ string, k []string) string { return string(hookAAD(k[0])) }},
	{"the GitHub token", "integrations", "token_enc", []string{"id"}, func(p string, _ []string) string { return string(tokenAAD(p)) }},
	{"the hosting token", "hosting", "token_enc", []string{"id"}, func(_ string, k []string) string { return string(hostingAAD(k[0])) }},
	{"the deploy hook", "hosting_targets", "hook_enc", []string{"id"}, func(_ string, k []string) string { return string(hostingHookAAD(k[0])) }},
	{"a personal value of", "personal_values", "value", []string{"user_id", "env_id", "service_id", "key"}, func(p string, k []string) string {
		return "personal|" + p + "|" + k[1] + "|" + k[2] + "|" + k[0] + "|" + k[3] // see personal.go
	}},
}

// Encrypted with the master key. The settings entry that identifies the key is replaced separately.
var masterSealed = []sealed{
	{"the key of project", "projects", "wrapped_dek", []string{"id", "slug"}, nil}, // wrapped, not sealed
	{"the two-factor secret of user", "users", "totp_secret", []string{"id"}, func(_ string, k []string) string { return "totp|" + k[0] }},
	{"the setting", "settings", "value", []string{"key"}, func(_ string, k []string) string { return "setting|" + k[0] }},
	{"the organization webhook", "org_hooks", "config_enc", []string{"id"}, func(_ string, k []string) string { return orgHookAAD(k[0]) }},
}

// recrypt passes every value of one column through fn and stores the result. fn gets the row's key columns.
func recrypt(tx *sql.Tx, s sealed, where string, args []any, fn func(k []string, old []byte) ([]byte, error)) (int, error) {
	rows, err := tx.Query(fmt.Sprintf(`SELECT %s FROM %s WHERE length(%s)>0 AND %s`, strings.Join(s.keys, ","), s.table, s.col, where), args...)
	if err != nil {
		return 0, err
	}
	var ids [][]string // names only: the values of a large project might not fit into memory
	for rows.Next() {
		k, dst := make([]string, len(s.keys)), make([]any, len(s.keys))
		for i := range k {
			dst[i] = &k[i]
		}
		if err := rows.Scan(dst...); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, k)
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(ids) == 0 {
		return 0, err
	}
	row := strings.Join(s.keys, "=? AND ") + "=?"
	get, err := tx.Prepare(fmt.Sprintf(`SELECT %s FROM %s WHERE %s`, s.col, s.table, row))
	if err != nil {
		return 0, err
	}
	defer get.Close()
	put, err := tx.Prepare(fmt.Sprintf(`UPDATE %s SET %s=? WHERE %s`, s.table, s.col, row))
	if err != nil {
		return 0, err
	}
	defer put.Close()
	for _, k := range ids {
		at := make([]any, len(k))
		for i := range k {
			at[i] = k[i]
		}
		var old []byte
		if err := get.QueryRow(at...).Scan(&old); err != nil {
			return 0, err
		}
		enc, err := fn(k, old)
		if err != nil {
			return 0, fmt.Errorf("%s %s %w", s.what, k[len(k)-1], err)
		}
		res, err := put.Exec(append([]any{enc}, at...)...)
		if err != nil {
			return 0, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return 0, fmt.Errorf("%s %s: expected to change one row, not %d", s.what, k[len(k)-1], n)
		}
	}
	return len(ids), nil
}

// ---------- one project ----------

// POST /projects/{proj}/rotate-key encrypts everything in a project again with a new key.
func (a *App) handleProjectRotateKey(w http.ResponseWriter, r *http.Request, p *Principal) error {
	acc, err := a.adminAccess(w, r, p, "admin")
	if err != nil {
		return err
	}
	if !a.rl.allow("rotate:"+acc.Proj.ID, 10, time.Hour) {
		return errf(429, "this project's key was changed several times in the last hour, try again later")
	}
	p.release() // or this request would wait for itself
	done, ok := a.keys.of(acc.Proj.ID).alone(r.Context(), 10*time.Second)
	if !ok {
		return errf(409, "this project is busy right now. Nothing was changed; try again in a moment")
	}
	defer done()
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(10 * time.Minute))
	n, err := a.rotateProject(p, acc)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]int{"values": n})
	return nil
}

// rotateProject needs the project's key to itself (projectKey.alone).
func (a *App) rotateProject(p *Principal, acc *Access) (int, error) {
	pid := acc.Proj.ID
	tx, err := a.db.BeginTx(a.ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var wrapped []byte
	if err := tx.QueryRow(`SELECT wrapped_dek FROM projects WHERE id=? AND deleted_at=0`, pid).Scan(&wrapped); err == sql.ErrNoRows {
		return 0, errNotFound
	} else if err != nil {
		return 0, err
	}
	old, err := a.v.UnwrapDEK(wrapped)
	if err != nil {
		return 0, fmt.Errorf("project %s: the data key doesn't open: %w", acc.Proj.Slug, err)
	}
	dek, next, err := a.v.NewDEK()
	if err != nil {
		return 0, err
	}
	total := 0
	for _, s := range projectSealed {
		n, err := recrypt(tx, s, `project_id=?`, []any{pid}, func(k []string, enc []byte) ([]byte, error) {
			bind := []byte(s.bind(pid, k))
			pt, err := vault.Open(old, enc, bind)
			if err != nil {
				return nil, errUnreadable
			}
			return vault.Seal(dek, pt, bind)
		})
		if err != nil {
			if errors.Is(err, errUnreadable) {
				return 0, errf(409, "the project's key was not changed: %v", err)
			}
			return 0, err
		}
		total += n
	}
	if _, err := tx.Exec(`UPDATE projects SET wrapped_dek=? WHERE id=?`, next, pid); err != nil {
		return 0, err
	}
	if err := a.writeEvent(tx, newEvent(p, acc.Org.ID, pid, "project.key.rotate", acc.Proj.Slug, fmt.Sprintf("%d values encrypted again", total)), nil); err != nil {
		return 0, err
	}
	key := a.keys.of(pid)
	if err := tx.Commit(); err != nil { // the database has the last word on which key counts now
		key.now.Store(nil)
		if a.db.QueryRow(`SELECT wrapped_dek FROM projects WHERE id=?`, pid).Scan(&wrapped) == nil {
			key.now.Store(&wrapped)
		}
		return 0, err
	}
	key.now.Store(&next)
	return total, nil
}

var errUnreadable = errors.New("can't be decrypted")

// ---------- the master key ----------

// resealMaster changes everything encrypted with the master key from one key to another.
func resealMaster(tx *sql.Tx, from, to *vault.Vault) (int, error) {
	total := 0
	for _, s := range masterSealed {
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name=?`, s.table, s.col).Scan(&n); err != nil {
			return 0, err
		} else if n == 0 {
			continue // a backup from an older version
		}
		var err error
		where, args := `1`, []any(nil)
		if s.table == "settings" {
			where, args = `key<>?`, []any{keyCheckRow}
		}
		n, err = recrypt(tx, s, where, args, func(k []string, enc []byte) ([]byte, error) {
			if s.bind == nil {
				dek, err := from.UnwrapDEK(enc)
				if err != nil {
					return nil, errUnreadable
				}
				return to.WrapDEK(dek)
			}
			pt, err := from.OpenMaster(enc, s.bind("", k))
			if err != nil {
				return nil, errUnreadable
			}
			return to.SealMaster(pt, s.bind("", k))
		})
		if err != nil {
			return 0, err
		}
		total += n
	}
	if ok, err := hasTable(tx, "settings"); err != nil || !ok {
		return total, err
	}
	c, err := newKeyCheck(to, now())
	if err != nil {
		return 0, err
	}
	return total, c.save(tx)
}
