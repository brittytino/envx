package server

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/brittytino/envx/internal/db"
	"github.com/brittytino/envx/internal/fsx"
)

// readiness keeps the last answer for a moment: anybody may ask, and each check takes the database's write lock.
type readiness struct {
	mu  sync.Mutex
	at  time.Time
	why string
}

const (
	readyFor   = 2 * time.Second
	readyLimit = 2 * time.Second
	minFree    = 100 << 20
)

// GET /readyz says whether the server can do its work, not only that it is there (/healthz). The answer is "ok" or
// 503 with one word: database, write, key or disk.
func (a *App) handleReady(w http.ResponseWriter, r *http.Request) {
	q := &a.ops.ready
	q.mu.Lock()
	if time.Since(q.at) > readyFor {
		q.why = a.notReady()
		q.at = time.Now()
	}
	why := q.why
	q.mu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
	if why != "" {
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprintln(w, why)
		return
	}
	fmt.Fprintln(w, "ok")
}

func (a *App) notReady() string {
	ctx, cancel := context.WithTimeout(a.ctx, readyLimit)
	defer cancel()
	c, err := a.db.Conn(ctx)
	if err != nil {
		return "database"
	}
	defer c.Close()
	// SQLite's own waiting time has to be the limit: it doesn't notice that ctx has ended.
	if _, err := c.ExecContext(ctx, fmt.Sprintf(`PRAGMA busy_timeout=%d`, readyLimit.Milliseconds())); err != nil {
		return "database"
	}
	defer c.ExecContext(context.Background(), `PRAGMA busy_timeout=5000`) // as in db.Open
	var raw []byte
	if err := c.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, keyCheckRow).Scan(&raw); err != nil {
		return "database"
	}
	if k, err := parseKeyCheck(raw); err != nil || !k.fits(a.v) {
		return "key"
	}
	tx, err := c.BeginTx(ctx, nil) // takes the write lock
	if err != nil {
		return "write"
	}
	_, err = tx.Exec(`UPDATE settings SET updated_at=updated_at+1 WHERE key=?`, keyCheckRow)
	if rerr := tx.Rollback(); err != nil || rerr != nil {
		return "write"
	}
	if free, total, err := a.dataSpace(); err == nil && !roomy(free, total) {
		return "disk"
	}
	return ""
}

// roomy: at least 100 MB or, on a small disk, 5 % are free.
func roomy(free, total int64) bool { return free >= minFree || (free > 0 && free*20 >= total) }

func (a *App) dataSpace() (free, total int64, err error) { return fsx.DiskSpace(a.cfg.DataDir) }

// dbBytes is the size of the database including changes that wait in its log.
func (a *App) dbBytes() (int64, error) {
	st, err := os.Stat(filepath.Join(a.cfg.DataDir, db.File))
	if err != nil {
		return 0, err
	}
	n := st.Size()
	if st, err := os.Stat(filepath.Join(a.cfg.DataDir, db.File+"-wal")); err == nil {
		n += st.Size()
	}
	return n, nil
}

func humanBytes(n int64) string {
	switch {
	case n < 0:
		return "0 kB"
	case n < 1<<20:
		return fmt.Sprintf("%d kB", (n+1023)>>10)
	case n < 1<<30:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
}
