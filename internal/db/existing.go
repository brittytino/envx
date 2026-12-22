package db

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
)

// File is the name of the database inside the data folder.
const File = "envx.db"

// Latest is the schema this version of envx works with.
func Latest() int { return len(migrations) }

// Existing opens a database that has to be there already. It never creates one and leaves the schema alone.
func Existing(path string) (*sql.DB, int, error) {
	return existing(path, "?mode=rw&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=synchronous(FULL)&_txlock=immediate")
}

// ReadOnly opens a copy that nobody is writing to, such as a backup, without leaving any files next to it.
func ReadOnly(path string) (*sql.DB, int, error) {
	q := "?mode=ro&immutable=1&_pragma=busy_timeout(5000)"
	if st, err := os.Stat(path + "-wal"); err == nil && st.Size() > 0 {
		q = "?mode=ro&_pragma=busy_timeout(5000)" // the newest changes are in there and have to be read too
	}
	return existing(path, q)
}

func existing(path, query string) (*sql.DB, int, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, 0, err
	}
	if st.IsDir() {
		return nil, 0, fmt.Errorf("%s is a folder, not a database", path)
	}
	if path, err = filepath.Abs(path); err != nil {
		return nil, 0, err
	}
	d, err := sql.Open("sqlite", fileURI(path)+query)
	if err != nil {
		return nil, 0, err
	}
	d.SetMaxOpenConns(4)
	var v, tables int
	err = d.QueryRow(`PRAGMA user_version`).Scan(&v)
	if err == nil {
		err = d.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('users','projects','secrets')`).Scan(&tables)
	}
	switch {
	case err != nil:
		err = fmt.Errorf("can't read %s: %w", path, err)
	case tables != 3:
		err = fmt.Errorf("%s is not an envx database", path)
	case v > len(migrations):
		err = fmt.Errorf("%s was written by a newer version of envx (schema %d, this version knows %d); use that version", path, v, len(migrations))
	}
	if err != nil {
		d.Close()
		return nil, 0, err
	}
	return d, v, nil
}

// fileURI escapes what would otherwise end the path in a file: address.
func fileURI(path string) string {
	return "file:" + (&url.URL{Path: filepath.ToSlash(path)}).EscapedPath()
}

// Check asks SQLite whether every page of the database is sound. The full check also compares each index with its
// table and takes longer.
func Check(d *sql.DB, full bool) error {
	q := `PRAGMA quick_check(3)`
	if full {
		q = `PRAGMA integrity_check(3)`
	}
	var first string
	if err := d.QueryRow(q).Scan(&first); err != nil {
		return err
	}
	if first != "ok" {
		return errors.New("the file is damaged: " + first)
	}
	return nil
}
