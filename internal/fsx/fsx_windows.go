package fsx

import (
	"os"
	"syscall"
	"unsafe"
)

// Lock takes an exclusive lock on a file, creating it if needed: nobody else can open it until this process ends
// or closes it.
func Lock(path string) (*os.File, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		if err == syscall.Errno(32) { // ERROR_SHARING_VIOLATION
			return nil, ErrLocked
		}
		return nil, &os.PathError{Op: "lock", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

var freeSpace = syscall.NewLazyDLL("kernel32.dll").NewProc("GetDiskFreeSpaceExW")

// DiskSpace returns the bytes this user can still write below path, and the size of that disk.
func DiskSpace(path string) (free, total int64, err error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, 0, err
	}
	if r, _, err := freeSpace.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&free)), uintptr(unsafe.Pointer(&total)), 0); r == 0 {
		return 0, 0, err
	}
	return free, total, nil
}

// MatchOwner does nothing: new files get the rights of their folder.
func MatchOwner(string) {}

func syncDir(*os.File) error { return nil } // not possible, and not needed on NTFS
