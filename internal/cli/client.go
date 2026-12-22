package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ---------- user config (~/.config/envx/config.json) ----------

type userConfig struct {
	Server string            `json:"server"`
	Tokens map[string]string `json:"tokens"`
}

func configPath() string {
	d, err := os.UserConfigDir()
	if err != nil {
		d = os.TempDir()
	}
	return filepath.Join(d, "envx", "config.json")
}

func loadUserConfig() *userConfig {
	c := &userConfig{Tokens: map[string]string{}}
	if b, err := os.ReadFile(configPath()); err == nil {
		json.Unmarshal(b, c)
	}
	if c.Tokens == nil {
		c.Tokens = map[string]string{}
	}
	return c
}

func (c *userConfig) save() error {
	p := configPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	return os.WriteFile(p, b, 0o600)
}

// ---------- HTTP client ----------

type client struct {
	base  string
	token string
	hc    *http.Client
}

func newClient(server, token string) *client {
	return &client{base: strings.TrimRight(server, "/"), token: token, hc: &http.Client{Timeout: 60 * time.Second}}
}

type apiError struct {
	Status int
	Msg    string
	OTP    bool // the server wants a two-factor code
}

func (e *apiError) Error() string { return e.Msg }

func (c *client) req(method, path string, body any) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	r, err := http.NewRequest(method, c.base+path, rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		r.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.hc.Do(r)
	if err != nil {
		return nil, fmt.Errorf("cannot reach %s: %v", c.base, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		var e struct {
			Error string
			OTP   bool `json:"otp_required"`
		}
		json.Unmarshal(b, &e)
		if e.Error == "" {
			e.Error = fmt.Sprintf("server returned %s", resp.Status)
		}
		return nil, &apiError{resp.StatusCode, e.Error, e.OTP}
	}
	return b, nil
}

func (c *client) do(method, path string, in, out any) error {
	b, err := c.req(method, path, in)
	if err != nil {
		return err
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

func q(kv ...string) string {
	v := url.Values{}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			v.Set(kv[i], kv[i+1])
		}
	}
	if len(v) == 0 {
		return ""
	}
	return "?" + v.Encode()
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

func findProjectFile(start string) (*projectFile, string, error) {
	dir := start
	for {
		p := filepath.Join(dir, projectFileName)
		if b, err := os.ReadFile(p); err == nil {
			var pf projectFile
			if err := json.Unmarshal(b, &pf); err != nil {
				return nil, "", fmt.Errorf("%s: %v", p, err)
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
	return os.WriteFile(filepath.Join(dir, projectFileName), append(b, '\n'), 0o644)
}

// serviceForDir picks the service whose path contains rel (longest match wins).
func (pf *projectFile) serviceForDir(rel string) string {
	rel = filepath.ToSlash(filepath.Clean(rel))
	best, bestLen := "", -1
	for name, p := range pf.Services {
		p = strings.Trim(filepath.ToSlash(filepath.Clean(p)), "/")
		if p == "" || p == "." {
			continue
		}
		if (rel == p || strings.HasPrefix(rel, p+"/")) && len(p) > bestLen {
			best, bestLen = name, len(p)
		}
	}
	return best
}
