// Package fsx holds the few things envx needs from the operating system beyond the os package.
package fsx

import (
	"errors"
	"os"
	"path/filepath"
)

// ErrLocked means another process holds the lock.
var ErrLocked = errors.New("locked by another process")

// SyncDir makes a new or renamed file in dir survive a power failure. Not every system can do that for a
// directory, so an error only counts where it means something.
func SyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return syncDir(d)
}

// SyncFile writes a finished file through to the disk.
func SyncFile(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// WriteNew creates a private file that must not exist yet and makes sure it is on the disk before returning.
func WriteNew(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path) // half a file is worse than none
		return err
	}
	MatchOwner(path)
	return SyncDir(filepath.Dir(path))
}
