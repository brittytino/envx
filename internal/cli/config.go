package cli

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/brittytino/envx/internal/brand"
)

// ---------- user config (~/.config/envx/config.json) ----------

type userConfig struct {
	Server string            `json:"server"`
	Tokens map[string]string `json:"tokens"`
	// Known servers may receive credentials although only a repository's .envx.json names them.
	Known []string `json:"known,omitempty"`
}

func configPath() string {
	d, err := os.UserConfigDir()
	if err != nil {
		return "" // never fall back to a folder that other people can write to
	}
	return filepath.Join(d, "envx", "config.json")
}

func loadUserConfig() *userConfig {
	raw, c := userConfig{}, &userConfig{Tokens: map[string]string{}}
	if p := configPath(); p != "" {
		if b, err := os.ReadFile(p); err == nil {
			if err := json.Unmarshal(b, &raw); err != nil {
				fail("%s can't be read (%v). Delete it and sign in again: envx login", p, err)
			}
		}
	}
	// files written by older versions may spell the same address differently
	c.Server = cleanURL(raw.Server)
	for s, t := range raw.Tokens {
		c.Tokens[cleanURL(s)] = t
	}
	for _, s := range raw.Known {
		c.remember(cleanURL(s))
	}
	for s := range c.Tokens {
		c.remember(s)
	}
	c.remember(c.Server)
	return c
}

func (c *userConfig) remember(server string) {
	if server != "" && !slices.Contains(c.Known, server) {
		c.Known = append(c.Known, server)
		slices.Sort(c.Known)
	}
}

func (c *userConfig) save() error {
	p := configPath()
	if p == "" {
		return fmt.Errorf("can't tell where your home folder is (set HOME), so the sign-in can't be saved")
	}
	if to, err := filepath.EvalSymlinks(p); err == nil {
		p = to // somebody keeps their settings elsewhere; replace the file, not the link
	}
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if filepath.Base(dir) == brand.Name {
		os.Chmod(dir, 0o700)
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	f, err := os.CreateTemp(dir, ".config-*") // created with mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(append(b, '\n'))
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), p)
}

// ---------- which server, and may it have a credential ----------

const (
	fromFlag  = "--server"
	fromEnv   = "ENVX_SERVER"
	fromLogin = "your last login"
)

// target is a server together with who named it. A repository's .envx.json can be changed by anybody who can open a
// pull request, so an address that only comes from there gets no token or password until its owner agrees.
type target struct{ url, from string }

func chooseServer(flagVal string, pf *projectFile, uc *userConfig) target {
	switch {
	case flagVal != "":
		return target{cleanURL(flagVal), fromFlag}
	case os.Getenv("ENVX_SERVER") != "":
		return target{cleanURL(os.Getenv("ENVX_SERVER")), fromEnv}
	case pf != nil && pf.Server != "":
		return target{cleanURL(pf.Server), projectFileName}
	case uc.Server != "":
		return target{uc.Server, fromLogin}
	}
	return target{}
}

func (uc *userConfig) knows(t target) bool {
	return t.from != projectFileName || slices.Contains(uc.Known, t.url)
}

// mayReceive stops before a credential goes to a server that only the repository names.
func (uc *userConfig) mayReceive(t target, what string) {
	if uc.knows(t) {
		return
	}
	if isTTY() {
		fmt.Fprintf(os.Stderr, "This folder's %s names the server %s, which you haven't used before.\n", projectFileName, t.url)
		if confirm("Send " + what + " there?") {
			uc.remember(t.url)
			if err := uc.save(); err != nil {
				note("%v", err)
			}
			return
		}
		fail("stopped, nothing was sent")
	}
	fail("%s names the server %s, but a pull request could have changed that file, so %s isn't sent there.\n"+
		"If the address is right, say so once: set ENVX_SERVER=%s, or run `envx login --server %s`", projectFileName, t.url, what, t.url, t.url)
}

// cleanURL gives an address one spelling, so that logins are found again. It doesn't judge it; checkServer does.
func cleanURL(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		scheme := "https://"
		if u, err := url.Parse("http://" + s); err == nil && isLoopback(u.Hostname()) {
			scheme = "http://"
		}
		s = scheme + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return s
	}
	u.Scheme, u.Host = strings.ToLower(u.Scheme), strings.ToLower(u.Host)
	if (u.Scheme == "https" && u.Port() == "443") || (u.Scheme == "http" && u.Port() == "80") {
		u.Host = strings.TrimSuffix(u.Host, ":"+u.Port())
	}
	return strings.TrimRight(u.String(), "/")
}

func isLoopback(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.Unmap().IsLoopback()
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10") // used by VPNs such as Tailscale

// isPrivate reports whether every address of a host is on a private network.
func isPrivate(host string) bool {
	addrs := []string{host}
	if _, err := netip.ParseAddr(host); err != nil {
		if addrs, err = net.LookupHost(host); err != nil || len(addrs) == 0 {
			return false
		}
	}
	for _, s := range addrs {
		a, err := netip.ParseAddr(s)
		if a = a.Unmap(); err != nil || !(a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || cgnat.Contains(a)) {
			return false
		}
	}
	return true
}

// checkServer refuses addresses over which secrets would travel readable.
func checkServer(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return fmt.Errorf("%q is not a server address like https://env.example.com", clean(s))
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("the server address must be just that, without a name, a password or anything after a ? or #")
	}
	switch {
	case u.Scheme == "https" || isLoopback(u.Hostname()):
		return nil
	case !isPrivate(u.Hostname()):
		return fmt.Errorf("%s isn't encrypted: everybody on the way could read your variables. Use https://%s", s, u.Host)
	case os.Getenv("ENVX_INSECURE") != "1":
		return fmt.Errorf("%s isn't encrypted. If you trust every device in that network, set ENVX_INSECURE=1; better, give the server HTTPS", s)
	}
	return nil
}

// ---------- project file (.envx.json, safe to commit — contains no secrets) ----------

const projectFileName = ".envx.json"

type projectFile struct {
	Server      string            `json:"server,omitempty"`
	Org         string            `json:"org"`
	Project     string            `json:"project"`
	Environment string            `json:"environment,omitempty"`
	Services    map[string]string `json:"services,omitempty"` // name -> path relative to this file
}

var slugOK = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

func findProjectFile(start string) (*projectFile, string, error) {
	dir := start
	for {
		p := filepath.Join(dir, projectFileName)
		if b, err := os.ReadFile(p); err == nil {
			var pf projectFile
			if err := json.Unmarshal(b, &pf); err != nil {
				return nil, "", fmt.Errorf("%s: %v", p, err)
			}
			for _, s := range []string{pf.Org, pf.Project} { // both become part of a request's address
				if s != "" && !slugOK.MatchString(s) {
					return nil, "", fmt.Errorf("%s: %q is not the short name of an organization or project", p, s)
				}
			}
			return &pf, dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil, "", nil
		}
		dir = parent
	}
}

func (pf *projectFile) save(dir string) error {
	b, _ := json.MarshalIndent(pf, "", "  ")
	return writeInside(dir, projectFileName, append(b, '\n'), 0o644)
}

// names of the services, sorted
func (pf *projectFile) names() []string {
	out := make([]string, 0, len(pf.Services))
	for n := range pf.Services {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// dir returns a service's folder relative to the repository. Both the file and the server could name one outside it.
func (pf *projectFile) dir(service string) (string, error) {
	p := pf.Services[service]
	if d, ok := localDir(p); ok {
		return d, nil
	}
	return "", fmt.Errorf("the folder of service %s (%s) is outside this repository. Fix it in %s", clean(service), clean(p), projectFileName)
}

func localDir(p string) (string, bool) {
	p = filepath.FromSlash(strings.TrimSpace(p))
	if p == "" {
		return "", true
	}
	return filepath.Clean(p), filepath.IsLocal(p)
}

// serviceForDir picks the service whose path contains rel (longest match wins).
func (pf *projectFile) serviceForDir(rel string) string {
	rel = filepath.ToSlash(filepath.Clean(rel))
	best, bestLen := "", -1
	for _, name := range pf.names() {
		p := strings.Trim(filepath.ToSlash(filepath.Clean(pf.Services[name])), "/")
		if p == "" || p == "." {
			continue
		}
		if (rel == p || strings.HasPrefix(rel, p+"/")) && len(p) > bestLen {
			best, bestLen = name, len(p)
		}
	}
	return best
}
