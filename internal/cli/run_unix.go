//go:build unix

package cli

import (
	"errors"
	"io/fs"
	"os/exec"
	"syscall"
)

// runCommand becomes the command. Nothing stands between it and its terminal, its signals or its exit code, and
// in a container it is process 1 just as it would be without envx.
func runCommand(args, env []string) {
	path, err := exec.LookPath(args[0])
	if err == nil {
		err = syscall.Exec(path, args, env)
	}
	runFailed(args[0], err, errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist))
}
