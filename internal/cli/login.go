package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

func cmdLogin(args []string) {
	c := newCommon()
	var email, password, token, otp string
	var web bool
	c.opt(&web, "web", "", "sign in through the browser; this is the default")
	c.opt(&email, "email", "address", "your email address")
	c.opt(&password, "password", "text", "your password; better leave this out and type it when asked")
	c.opt(&otp, "otp", "code", "two-factor code")
	c.opt(&token, "token", "token", "save this token instead of signing in")
	if pos := c.parse(args); len(pos) > 0 {
		misuse("login takes only flags") // what was typed may be the password, so it isn't repeated
	}
	uc := loadUserConfig()
	pf, _, _ := here()
	t := chooseServer(c.server, pf, uc)
	if t.url == "" {
		t = target{cleanURL(prompt("Server address (for example https://env.example.com): ", "name the server: --server https://env.example.com")), fromFlag}
		if t.url == "" {
			fail("a server address is needed")
		}
	}
	check(checkServer(t.url))
	uc.mayReceive(t, "your sign-in")
	fmt.Fprintf(os.Stderr, "Signing in to %s\n", t.url)
	if token == "" && !web && email == "" && password == "" {
		if !isTTY() { // a script would wait for a browser that nobody looks at
			fail("add --web to sign in through the browser, or --email <address> and send the password on standard input. In CI, set ENVX_TOKEN instead")
		}
		web = true
	}
	if token == "" && web {
		token = webLogin(t.url)
	}
	cl := newClient(t.url, "")
	if token == "" {
		if email == "" {
			email = prompt("Email: ", "add --email <address>")
		}
		if password == "" {
			password = promptSecret("Password: ", "password")
		}
		host, _ := os.Hostname()
		var out struct{ Token string }
		body := map[string]string{"email": email, "password": password, "client": "cli", "device": host, "otp": otp}
		err := cl.do("POST", "/api/auth/login", body, &out)
		var ae *apiError
		if errors.As(err, &ae) && ae.OTP && otp == "" {
			body["otp"] = prompt("Two-factor code: ", "this account has two-factor sign-in: add --otp <code>")
			err = cl.do("POST", "/api/auth/login", body, &out)
		}
		check(err)
		token = out.Token
	}
	if token = strings.TrimSpace(token); token == "" {
		fail("%s didn't hand out a token", t.url)
	}
	uc.Server = t.url
	uc.Tokens[t.url] = token
	uc.remember(t.url)
	check(uc.save())
	fmt.Printf("Signed in to %s\n", t.url)
	if os.Getenv("ENVX_TOKEN") != "" {
		note("ENVX_TOKEN is set and is used instead of this sign-in as long as it stays")
	}
}

func cmdLogout(args []string) {
	c := newCommon()
	c.none(args)
	uc := loadUserConfig()
	pf, _, _ := here()
	t := chooseServer(c.server, pf, uc)
	if uc.Tokens[t.url] == "" && c.server == "" { // this folder's server isn't the one that was signed in to
		t.url = uc.Server
	}
	tok := uc.Tokens[t.url]
	if tok == "" {
		fmt.Println("You are not signed in.")
		return
	}
	delete(uc.Tokens, t.url) // first here: the server may be gone
	check(uc.save())
	if checkServer(t.url) == nil {
		if _, err := newClient(t.url, tok).req("POST", "/api/auth/logout", nil); err != nil && status(err) != 401 {
			note("%v\nThe token was deleted here, but %s may still accept it. Remove this device under Account in the web app", err, t.url)
		}
	}
	fmt.Printf("Signed out of %s\n", t.url)
}

// webLogin lets somebody approve this terminal in a browser. On their own computer one click is enough: the browser
// brings the answer to a port that only this computer can reach. Anywhere else they type a short code.
func webLogin(srv string) string {
	cl := newClient(srv, "")
	host, _ := os.Hostname()
	var st struct {
		Code     string
		Login    string
		UserCode string `json:"user_code"`
		URL      string
		Interval int
		Expires  int `json:"expires_in"`
	}
	body := map[string]any{"device": host}
	var ln net.Listener
	if hasBrowser() {
		var err error
		if ln, err = net.Listen("tcp", "127.0.0.1:0"); err == nil {
			defer ln.Close()
			body["port"] = ln.Addr().(*net.TCPAddr).Port
		}
	}
	check(cl.do("POST", "/api/auth/cli/start", body, &st))
	page := srv + "/#/cli"
	if sameServer(srv, st.URL) {
		page = clean(st.URL)
	} else if st.URL != "" {
		note("the server calls itself %s, which is not the address you gave. If the page below doesn't work, sign in with that one: --server <address>", clean(st.URL))
	}

	var mu sync.Mutex // the browser's answer and the loop below ask with the same code, which works once
	got := make(chan string, 1)
	ask := func(grant string) (string, error) {
		var out struct{ Token string }
		err := cl.do("POST", "/api/auth/cli/poll", map[string]string{"code": st.Code, "grant": grant}, &out)
		return out.Token, err
	}
	if ln != nil && st.Login != "" && url.QueryEscape(st.Login) == st.Login {
		hs := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			grant := r.URL.Query().Get("grant")
			if r.Method != "GET" || r.URL.Path != "/done" || grant == "" {
				http.NotFound(w, r)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			tok, err := ask(grant)
			if err != nil || tok == "" {
				http.Error(w, "This didn't come from the page that envx opened. Go back to your terminal.", 403)
				return
			}
			got <- tok
			http.Redirect(w, r, page+"?done=1", http.StatusFound)
		})}
		go hs.Serve(ln)
		defer func() { // let the browser have its answer first
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			hs.Shutdown(ctx)
		}()
		link := page + "?login=" + st.Login
		fmt.Fprintf(os.Stderr, "\nYour browser opens. Say yes there, and you are signed in.\n\nIt didn't open? Use this link on this computer:\n  %s\n\nOn another computer, open %s and type  %s\n\nWaiting ...\n", link, page, clean(st.UserCode))
		openBrowser(srv, link)
	} else {
		fmt.Fprintf(os.Stderr, "\nOpen this page, on any computer or phone:\n\n  %s\n\nThen type this code there:  %s\n\nWaiting ...\n", page, clean(st.UserCode))
		openBrowser(srv, page)
	}

	every := time.Duration(min(max(st.Interval, 1), 30)) * time.Second
	if st.Expires <= 0 {
		st.Expires = 600
	}
	nap := pause
	for left := time.Duration(st.Expires) * time.Second; left > 0; left -= every {
		tick := make(chan struct{})
		go func() { nap(every); close(tick) }()
		select {
		case tok := <-got:
			return tok
		case <-tick:
		}
		mu.Lock()
		select {
		case tok := <-got:
			mu.Unlock()
			return tok
		default:
		}
		tok, err := ask("")
		mu.Unlock()
		if err != nil && status(err) != 0 && status(err) < 500 { // a short interruption is no reason to give up
			fail("%v", err)
		}
		if tok != "" {
			return tok
		}
	}
	fail("nobody approved this in time. Start again: envx login")
	return ""
}

// hasBrowser guesses whether a browser on this very computer can show a page to the person typing.
var hasBrowser = func() bool {
	if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_TTY") != "" || os.Getenv("CODESPACES") != "" {
		return false
	}
	return runtime.GOOS != "linux" || os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "" || os.Getenv("WSL_DISTRO_NAME") != ""
}

// openBrowser opens a page of the server, and nothing else: the address may come from outside.
var openBrowser = func(srv, page string) bool {
	if !sameServer(srv, page) || clean(page) != page {
		return false
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", page)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", page)
	default:
		cmd = exec.Command("xdg-open", page)
	}
	return cmd.Start() == nil // the address is printed anyway
}
