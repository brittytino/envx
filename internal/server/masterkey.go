package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/brittytino/envx/internal/db"
	"github.com/brittytino/envx/internal/vault"
)

// The database remembers which master key it belongs to. envx compares before it touches anything, because running
// with the wrong key looks fine at first and then mixes values nobody can read back.

// keyCheck is kept in the settings table. It is the one entry there that isn't encrypted itself: it has to say
// which key is needed when that key is missing.
type keyCheck struct {
	ID        string `json:"id"`
	Seal      []byte `json:"seal"`   // a constant, encrypted with the key
	Source    string `json:"source"` // where the key came from last time
	RotatedAt int64  `json:"rotated_at"`
}

const (
	keyCheckRow  = "master_key"
	keyCheckText = "envx master key"
)

func newKeyCheck(v *vault.Vault, rotatedAt int64) (*keyCheck, error) {
	seal, err := v.SealMaster([]byte(keyCheckText), "key-check")
	return &keyCheck{ID: v.ID(), Seal: seal, Source: v.Origin.Source(), RotatedAt: rotatedAt}, err
}

func (c *keyCheck) fits(v *vault.Vault) bool {
	pt, err := v.OpenMaster(c.Seal, "key-check")
	return err == nil && string(pt) == keyCheckText
}

// querier is a database or a transaction.
type querier interface {
	QueryRow(string, ...any) *sql.Row
	Query(string, ...any) (*sql.Rows, error)
	Exec(string, ...any) (sql.Result, error)
}

func readKeyCheck(q querier) (*keyCheck, error) {
	var b []byte
	err := q.QueryRow(`SELECT value FROM settings WHERE key=?`, keyCheckRow).Scan(&b)
	if err == sql.ErrNoRows {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	return parseKeyCheck(b)
}

func parseKeyCheck(b []byte) (*keyCheck, error) {
	c := &keyCheck{}
	if err := json.Unmarshal(b, c); err != nil || len(c.Seal) == 0 {
		return nil, errors.New("the entry that says which master key belongs to this database is damaged")
	}
	return c, nil
}

func (c *keyCheck) save(q querier) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	_, err = q.Exec(`INSERT INTO settings(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`, keyCheckRow, b, now())
	return err
}

// ---------- does a key fit? ----------

// evidence is what a database tells about the key it was encrypted with.
type evidence struct {
	exists          bool
	schema          int
	users, projects int
	check           *keyCheck
	samples         []func(v *vault.Vault) bool // used when there is no check yet: installations from before v0.3
}

func (e *evidence) empty() bool { return e.users == 0 && e.projects == 0 }

// fits also returns false for a key that opens only the smaller part of the samples: earlier versions could start
// with a stray key, and that one must not win.
func (e *evidence) fits(v *vault.Vault) bool {
	if e.check != nil {
		return e.check.fits(v)
	}
	ok := 0
	for _, try := range e.samples {
		if try(v) {
			ok++
		}
	}
	return len(e.samples) == 0 || ok*2 > len(e.samples)
}

func hasTable(q querier, name string) (bool, error) {
	var n int
	err := q.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&n)
	return n > 0, err
}

func gatherEvidence(q querier, schema int) (*evidence, error) {
	e := &evidence{exists: true, schema: schema}
	if err := q.QueryRow(`SELECT (SELECT COUNT(*) FROM users),(SELECT COUNT(*) FROM projects)`).Scan(&e.users, &e.projects); err != nil {
		return nil, err
	}
	if ok, err := hasTable(q, "settings"); err != nil {
		return nil, err
	} else if ok {
		if e.check, err = readKeyCheck(q); err != nil || e.check != nil {
			return e, err
		}
	}
	add := func(query string, open func(v *vault.Vault, id string, enc []byte) error) error {
		rows, err := q.Query(query)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var enc []byte
			if err := rows.Scan(&id, &enc); err != nil {
				return err
			}
			e.samples = append(e.samples, func(v *vault.Vault) bool { return open(v, id, enc) == nil })
		}
		return rows.Err()
	}
	if err := add(`SELECT id,wrapped_dek FROM projects`, func(v *vault.Vault, _ string, enc []byte) error {
		_, err := v.UnwrapDEK(enc)
		return err
	}); err != nil {
		return nil, err
	}
	if schema < 3 { // two-factor came with schema 3
		return e, nil
	}
	if schema >= 5 {
		if err := add(`SELECT key,value FROM settings`, func(v *vault.Vault, key string, enc []byte) error {
			_, err := v.OpenMaster(enc, "setting|"+key)
			return err
		}); err != nil {
			return nil, err
		}
	}
	return e, add(`SELECT id,totp_secret FROM users WHERE totp_secret IS NOT NULL`, func(v *vault.Vault, id string, enc []byte) error {
		_, err := v.OpenMaster(enc, "totp|"+id)
		return err
	})
}

// evidenceIn looks at the database in dataDir without creating or upgrading it.
func evidenceIn(dataDir string) (*evidence, error) {
	d, schema, err := db.Existing(filepath.Join(dataDir, db.File))
	if errors.Is(err, fs.ErrNotExist) {
		return &evidence{}, nil
	} else if err != nil {
		return nil, err
	}
	defer d.Close()
	return gatherEvidence(d, schema)
}

// ---------- choosing the key ----------

func absDir(dir string) string {
	if p, err := filepath.Abs(dir); err == nil {
		return p
	}
	return dir
}

// chooseKey finds the master key for the database in dir. It makes a new one only for an installation that has
// nothing in it yet.
func chooseKey(dir string, e *evidence, mayCreate bool) (*vault.Vault, error) {
	keys, err := vault.Find(dir)
	if err != nil {
		return nil, fmt.Errorf("%w. Nothing was changed", err)
	}
	for _, v := range keys {
		if e.fits(v) {
			return v, nil
		}
	}
	if e.empty() && mayCreate { // nothing to lose, whatever was tried here before
		if len(keys) > 0 {
			return keys[0], nil
		}
		return vault.Create(dir)
	}
	return nil, keyTrouble(dir, e, keys)
}

// keyTrouble explains a missing or wrong key to the person who has to fix it.
func keyTrouble(dir string, e *evidence, keys []*vault.Vault) error {
	path, file := filepath.Join(absDir(dir), db.File), vault.File(absDir(dir))
	need := "the key it was encrypted with"
	if e.check != nil {
		need = "the master key with the id " + e.check.ID
	}
	var b strings.Builder
	if len(keys) == 0 {
		fmt.Fprintf(&b, "the master key is missing. %s has data in it and needs %s. A new key could not open it, so none was made and nothing was changed.\n", path, need)
	} else {
		fmt.Fprintf(&b, "the master key does not fit. %s needs %s. Nothing was changed.\n", path, need)
		for _, v := range keys {
			fmt.Fprintf(&b, "  %s holds the key with the id %s\n", v.Origin, v.ID())
		}
	}
	b.WriteString("What to do:\n")
	if f := vault.InFile(dir); f != nil && len(keys) > 0 && keys[0].Origin.Env != "" && e.fits(f) {
		fmt.Fprintf(&b, "  - The key in %s does fit. Start without %s to use it.\n", file, vault.EnvKey)
		return errors.New(strings.TrimSpace(b.String()))
	}
	for _, v := range vault.Older(dir) {
		if e.fits(v) {
			fmt.Fprintf(&b, "  - The older key in %s does fit. This looks like a database from before the key was changed; see `envx admin restore`.\n", v.Origin)
		}
	}
	if e.check == nil || e.check.Source != "environment" {
		fmt.Fprintf(&b, "  - Put your copy of the key file back at %s\n", file)
	}
	if e.check == nil || e.check.Source == "environment" {
		fmt.Fprintf(&b, "  - Set %s to the same value as before\n", vault.EnvKey)
	}
	fmt.Fprintf(&b, "  - Wrong folder? The data folder is %s (ENVX_DATA_DIR)\n", absDir(dir))
	b.WriteString("Without the right key nobody can read the stored variables, so look for a copy before you do anything else.")
	return errors.New(b.String())
}

// openStore opens the database for the server with a key that is known to fit.
func openStore(dataDir string) (*sql.DB, *vault.Vault, error) {
	e, err := evidenceIn(dataDir)
	if err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, nil, err
	}
	v, err := chooseKey(dataDir, e, true)
	if err != nil {
		return nil, nil, err
	}
	d, err := db.Open(dataDir)
	if err != nil {
		return nil, nil, err
	}
	if err := settleKey(d, dataDir, e, v); err != nil {
		d.Close()
		return nil, nil, err
	}
	return d, v, nil
}

// settleKey finishes an interrupted rotation and records which key belongs to this database.
func settleKey(d *sql.DB, dataDir string, e *evidence, v *vault.Vault) error {
	if v.Origin.Next && v.Origin.File != "" {
		if _, err := vault.Promote(dataDir, v); err != nil { // the database is fine either way, and the next start tries again
			log.Printf("the master key was changed, but the new key could not be moved to %s: %v", vault.File(dataDir), err)
		} else {
			log.Printf("finished changing the master key; the new key (%s) is in %s", v.ID(), v.Origin)
		}
	} else if v.Origin.Next && v.Origin.Env != "" {
		log.Printf("the database uses the key from %s. Make it %s and remove %s.", vault.EnvNext, vault.EnvKey, vault.EnvNext)
	}
	c, err := readKeyCheck(d)
	if err != nil {
		return err
	}
	if c != nil && c.fits(v) && c.Source == v.Origin.Source() {
		return nil
	}
	tx, err := d.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var rotated int64
	if c != nil && c.fits(v) {
		rotated = c.RotatedAt
	} else if e.empty() { // settings from an earlier try with another key can't be read any more
		if _, err := tx.Exec(`DELETE FROM settings`); err != nil {
			return err
		}
	}
	if c, err = newKeyCheck(v, rotated); err != nil {
		return err
	}
	if err := c.save(tx); err != nil {
		return err
	}
	return tx.Commit()
}
