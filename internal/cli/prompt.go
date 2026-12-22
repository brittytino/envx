package cli

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

// Without a terminal nothing ever waits for an answer: questions become errors that name the flag to use.

var stdin = bufio.NewReader(os.Stdin)

func isTerm(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }

var isTTY = func() bool { return isTerm(os.Stdin) }

func prompt(label, instead string) string {
	if !isTTY() {
		fail("%s", instead)
	}
	fmt.Fprint(os.Stderr, label)
	s, _ := stdin.ReadString('\n')
	return strings.TrimSpace(s)
}

// promptSecret reads a value without showing it. Piped in, it is everything up to the end, so key files work too.
func promptSecret(label, what string) string {
	if !isTTY() {
		b, err := io.ReadAll(stdin)
		check(err)
		s := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
		if s == "" {
			fail("no %s: nothing arrived on standard input", what)
		}
		return s
	}
	fmt.Fprint(os.Stderr, label)
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	check(err)
	return string(b)
}

func confirm(label string) bool {
	if !isTTY() {
		return false
	}
	a := strings.ToLower(prompt(label+" [y/N] ", ""))
	return a == "y" || a == "yes"
}

// mustConfirm asks before something that is hard to undo. Without a terminal it takes --yes.
func mustConfirm(yes bool, label string) {
	if yes {
		return
	}
	if !isTTY() {
		fail("nothing was changed. Add --yes to do this without being asked")
	}
	if !confirm(label) {
		fail("stopped, nothing was changed")
	}
}
