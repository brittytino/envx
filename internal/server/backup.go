package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/brittytino/envx/internal/db"
	"github.com/brittytino/envx/internal/fsx"
	"github.com/brittytino/envx/internal/vault"
)

// ---------- making and checking a copy ----------

// copyDatabase writes a consistent copy of an open database to dst, while others keep using it. The copy gets its
// name only when it is complete, checked and on the disk, so a file with that name is always a good one. accept
// can look at the copy and refuse it.
func copyDatabase(ctx context.Context, d *sql.DB, dst string, accept func(c *sql.DB, schema int) error) (int64, error) {
	dir := filepath.Dir(dst)
	if _, err := os.Lstat(dst); err == nil {
		return 0, fmt.Errorf("%s already exists", dst)
	}
	// The copy must never be what fills the disk under a running server.
	var need int64
	if err := d.QueryRow(`SELECT (c.page_count-f.freelist_count)*s.page_size FROM pragma_page_count c, pragma_freelist_count f, pragma_page_size s`).Scan(&need); err != nil {
		return 0, err
	}
	if free, total, err := fsx.DiskSpace(dir); err == nil && !roomy(free-need, total) {
		return 0, fmt.Errorf("not enough free space in %s: the copy needs %s, only %s are free, and some of that has to stay free", dir, humanBytes(need), humanBytes(free))
	}
	f, err := os.CreateTemp(dir, tempPattern) // private from the first byte
	if err != nil {
		return 0, err
	}
	tmp := f.Name()
	f.Close()
	defer os.Remove(tmp)
	if _, err := d.ExecContext(ctx, `VACUUM INTO ?`, tmp); err != nil {
		return 0, fmt.Errorf("could not write the copy: %w", err)
	}
	if err := fsx.SyncFile(tmp); err != nil {
		return 0, err
	}
	c, schema, err := db.ReadOnly(tmp)
	if err != nil {
		return 0, err
	}
	if err = db.Check(c, false); err == nil {
		err = accept(c, schema)
	}
	c.Close()
	if err != nil {
		return 0, fmt.Errorf("the copy failed its check: %w", err)
	}
	fsx.MatchOwner(tmp)
	st, err := os.Stat(tmp)
	if err != nil {
		return 0, err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return 0, err
	}
	return st.Size(), fsx.SyncDir(dir)
}

const tempPattern = ".envx-copy-*.tmp"

var tempRe = regexp.MustCompile(`^\.envx-copy-\d+\.tmp$`)

// contents sums up what a database holds.
type contents struct {
	Schema                                         int
	Users, Orgs, Projects, Variables, Old, Pending int
	LastChange                                     int64
}

func readContents(q querier, schema int) (contents, error) {
	c := contents{Schema: schema}
	err := q.QueryRow(`SELECT (SELECT COUNT(*) FROM users),(SELECT COUNT(*) FROM orgs),(SELECT COUNT(*) FROM projects),(SELECT COUNT(*) FROM secrets),
	  (SELECT COUNT(*) FROM secret_versions),(SELECT COALESCE(MAX(at),0) FROM audit)`).Scan(&c.Users, &c.Orgs, &c.Projects, &c.Variables, &c.Old, &c.LastChange)
	return c, err
}

func (c contents) String() string {
	n := func(k int, one, many string) string {
		if k == 1 {
			return "1 " + one
		}
		return fmt.Sprintf("%d %s", k, many)
	}
	s := strings.Join([]string{n(c.Users, "person", "people"), n(c.Orgs, "organization", "organizations"), n(c.Projects, "project", "projects"),
		n(c.Variables, "variable", "variables"), n(c.Old, "entry in their history", "entries in their history")}, ", ")
	if c.LastChange > 0 {
		s += ". Last activity " + when(c.LastChange)
	}
	return s
}

func when(t int64) string {
	if t == 0 {
		return "never"
	}
	return time.Unix(t, 0).UTC().Format("2006-01-02 15:04 UTC")
}

// opensWith proves that a key decrypts a database. It tries the key of every project and one value in each. A
// project made with a stray key by an earlier version is reported, but doesn't make a backup of the others bad.
func opensWith(q querier, v *vault.Vault, e *evidence) (broken []string, err error) {
	if !e.fits(v) {
		return nil, fmt.Errorf("it doesn't open with the master key %s", v.ID())
	}
	type proj struct {
		id, slug string
		wrapped  []byte
	}
	rows, err := q.Query(`SELECT id,slug,wrapped_dek FROM projects`)
	if err != nil {
		return nil, err
	}
	var ps []proj
	for rows.Next() {
		var p proj
		if err := rows.Scan(&p.id, &p.slug, &p.wrapped); err != nil {
			rows.Close()
			return nil, err
		}
		ps = append(ps, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, p := range ps {
		dek, err := v.UnwrapDEK(p.wrapped)
		if err != nil {
			broken = append(broken, "the project "+p.slug)
			continue
		}
		var env, svc, key string
		var enc []byte
		err = q.QueryRow(`SELECT env_id,service_id,key,value FROM secrets WHERE project_id=? ORDER BY updated_at DESC LIMIT 1`, p.id).Scan(&env, &svc, &key, &enc)
		if err == sql.ErrNoRows {
			continue
		} else if err != nil {
			return nil, err
		}
		if _, err := vault.Open(dek, enc, aad(p.id, env, svc, key)); err != nil {
			broken = append(broken, "the variable "+key+" in the project "+p.slug)
		}
	}
	return broken, nil
}

// ---------- scheduled backups ----------

// backupState is what the server remembers about its backups. It survives a restart in the settings.
type backupState struct {
	LastAt int64  `json:"last_at"` // the last try
	OK     bool   `json:"ok"`
	Error  string `json:"error"`
	GoodAt int64  `json:"good_at"` // the last one that worked
	File   string `json:"file"`
	Bytes  int64  `json:"bytes"`
}

const backupSetting = "backup_status"

func (a *App) backupStatus() (s backupState) {
	a.settingJSON(backupSetting, &s)
	return s
}

// ownBackup matches the names this server gives its backups. The tag in the middle belongs to this installation,
// so several servers can share a folder and nobody else's file is ever deleted.
func (a *App) ownBackup() (tag string, re *regexp.Regexp, err error) {
	b, ok, err := a.setting("backup_tag")
	if err != nil {
		return "", nil, err
	}
	if tag = string(b); !ok || len(tag) != 6 {
		tag = newID()[:6]
		if err := a.setSetting("backup_tag", []byte(tag)); err != nil {
			return "", nil, err
		}
	}
	return tag, regexp.MustCompile(`^envx-` + tag + `-\d{8}-\d{6}\.db$`), nil
}

// ownBackups lists this server's finished backups, oldest first (the names sort by time).
func (a *App) ownBackups() ([]string, error) {
	if a.cfg.BackupDir == "" {
		return nil, nil
	}
	_, re, err := a.ownBackup()
	if err != nil {
		return nil, err
	}
	list, err := os.ReadDir(a.cfg.BackupDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var out []string
	for _, f := range list {
		if f.Type().IsRegular() && re.MatchString(f.Name()) {
			out = append(out, f.Name())
		}
	}
	return out, err
}

var errBackupRunning = errf(409, "a backup is already running")

// runBackup makes one backup in BackupDir, checks it and removes the oldest of its own beyond BackupKeep.
func (a *App) runBackup() (backupState, error) {
	if !a.ops.backup.TryLock() {
		return backupState{}, errBackupRunning
	}
	defer a.ops.backup.Unlock()
	old := a.backupStatus()
	s := backupState{LastAt: now(), GoodAt: old.GoodAt}
	path, size, err := a.backupOnce()
	if err != nil {
		if a.ctx.Err() != nil { // the server is stopping; the next start does it
			return s, err
		}
		s.Error = err.Error()
		log.Printf("backup failed: %v", err)
	} else {
		s.OK, s.GoodAt, s.File, s.Bytes = true, s.LastAt, filepath.Base(path), size
		log.Printf("backup: %s (%d bytes)", path, size)
		if err := a.pruneBackups(); err != nil {
			log.Printf("backup: could not remove an old one: %v", err)
		}
	}
	if serr := a.setSettingJSON(backupSetting, s); serr != nil {
		log.Printf("backup: could not store the result: %v", serr)
	}
	if err != nil && (old.OK || old.LastAt == 0) { // once, not every hour
		a.mailServerAdmins("The backup failed", "envx could not back up its database: "+s.Error+"\n\nIt keeps trying. Until this is fixed you only have the older copies in "+a.cfg.BackupDir+".\n")
	}
	return s, err
}

func (a *App) backupOnce() (string, int64, error) {
	dir := a.cfg.BackupDir
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", 0, err
	}
	dropStaleCopies(dir)
	tag, _, err := a.ownBackup()
	if err != nil {
		return "", 0, err
	}
	at, path := time.Now().UTC(), ""
	for ; ; at = at.Add(time.Second) { // "Back up now" can come right after a scheduled one
		path = filepath.Join(dir, "envx-"+tag+"-"+at.Format("20060102-150405")+".db")
		if _, err := os.Lstat(path); err != nil {
			break
		}
	}
	size, err := copyDatabase(a.ctx, a.db, path, func(c *sql.DB, schema int) error {
		e, err := gatherEvidence(c, schema)
		if err != nil {
			return err
		}
		_, err = opensWith(c, a.v, e) // a sound copy is only worth something if the key opens it as well
		return err
	})
	return path, size, err
}

// pruneBackups keeps the newest BackupKeep of this server's own backups.
func (a *App) pruneBackups() error {
	own, err := a.ownBackups()
	if err != nil || a.cfg.BackupKeep < 1 {
		return err
	}
	for ; len(own) > a.cfg.BackupKeep; own = own[1:] {
		if err := os.Remove(filepath.Join(a.cfg.BackupDir, own[0])); err != nil {
			return err
		}
	}
	return nil
}

// dropStaleCopies removes half-written copies that a crash left behind.
func dropStaleCopies(dir string) {
	list, _ := os.ReadDir(dir)
	for _, f := range list {
		if st, err := f.Info(); err == nil && f.Type().IsRegular() && tempRe.MatchString(f.Name()) && time.Since(st.ModTime()) > 24*time.Hour {
			os.Remove(filepath.Join(dir, f.Name()))
		}
	}
}

// backupLoop makes a backup whenever the last one is older than BackupHours. A failed one is tried again after
// an hour. The clock survives restarts.
func (a *App) backupLoop() {
	if a.cfg.BackupDir == "" {
		return
	}
	for wait := 30 * time.Second; ; wait = time.Minute { // not in the middle of starting up
		select {
		case <-a.ctx.Done():
			return
		case <-time.After(wait):
		}
		if a.backupDue(now()) {
			a.runBackup()
		}
	}
}

func (a *App) backupDue(t int64) bool {
	s := a.backupStatus()
	every := int64(max(a.cfg.BackupHours, 1)) * 3600
	if s.LastAt > t { // the clock was set back
		return true
	}
	if !s.OK {
		every = min(every, 3600)
	}
	return t-s.LastAt >= every
}

// opsState is what the server keeps in memory about running itself.
type opsState struct {
	started time.Time
	metrics metrics
	backup  sync.Mutex
	ready   readiness
}

// lockData makes sure that one server at a time uses a data folder, and that commands which replace the key or the
// database don't do it under a running one.
func lockData(dataDir string, patience time.Duration) (*os.File, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	for end := time.Now().Add(patience); ; time.Sleep(200 * time.Millisecond) {
		f, err := fsx.Lock(filepath.Join(dataDir, "envx.lock"))
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, fsx.ErrLocked) {
			return nil, fmt.Errorf("can't lock the data folder: %w", err)
		}
		if time.Now().After(end) {
			return nil, fmt.Errorf("another envx server is using %s", absDir(dataDir))
		}
	}
}
