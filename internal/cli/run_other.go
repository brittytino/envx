//go:build !unix

package cli

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
)

// runCommand waits for the command and passes its exit code on. Windows gives Ctrl+C and closing the window to every
// program of the console, so envx only has to stay alive until the command has finished with it.
func runCommand(args, env []string) {
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Env = env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		for range sig {
		}
	}()
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		exit(ee.ExitCode())
	}
	if err != nil {
		runFailed(args[0], err, errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist))
	}
}

func passSignals(*os.Process) (stop func()) {
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		for range sig {
		}
	}()
	return func() { signal.Stop(sig) }
}

func exitStatus(st *os.ProcessState) int { return st.ExitCode() }
