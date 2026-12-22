//go:build !windows

package fsx

import (
	"os"
	"path/filepath"
	"syscall"
)

// Lock takes an exclusive lock on a file, creating it if needed. The system releases it when the process ends,
// however it ends, so there is never a stale lock to clean up. Keep the returned file open.
func Lock(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if err == syscall.EWOULDBLOCK {
			return nil, ErrLocked
		}
		return nil, err
	}
	MatchOwner(path)
	return f, nil
}

// DiskSpace returns the bytes an ordinary user can still write below path, and the size of that disk.
func DiskSpace(path string) (free, total int64, err error) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(path, &s); err != nil {
		return 0, 0, err
	}
	return int64(s.Bavail) * int64(s.Bsize), int64(s.Blocks) * int64(s.Bsize), nil
}

// MatchOwner gives a file to the owner of its folder when root made it. Otherwise a command run as root would
// leave files behind that the server, which runs as somebody else, can't open.
func MatchOwner(path string) {
	if os.Geteuid() != 0 {
		return
	}
	if st, err := os.Stat(filepath.Dir(path)); err == nil {
		if s, ok := st.Sys().(*syscall.Stat_t); ok {
			os.Chown(path, int(s.Uid), int(s.Gid))
		}
	}
}

func syncDir(d *os.File) error {
	err := d.Sync()
	if pe, ok := err.(*os.PathError); ok && (pe.Err == syscall.EINVAL || pe.Err == syscall.ENOTSUP) {
		return nil // some network and desktop file systems don't have this
	}
	return err
}
