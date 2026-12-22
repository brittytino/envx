//go:build unix

package cli

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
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

// passSignals hands on what is sent to envx alone. Ctrl+C in a terminal reaches the command by itself.
func passSignals(to *os.Process) (stop func()) {
	sig := make(chan os.Signal, 8)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGUSR1, syscall.SIGUSR2)
	go func() {
		for s := range sig {
			if (s == syscall.SIGINT || s == syscall.SIGQUIT) && isTerm(os.Stdin) {
				continue
			}
			to.Signal(s)
		}
	}()
	return func() { signal.Stop(sig) }
}

func exitStatus(st *os.ProcessState) int {
	if ws, ok := st.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return st.ExitCode()
}
