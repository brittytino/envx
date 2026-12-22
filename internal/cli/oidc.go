package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// keylessToken exchanges the identity token of the CI job we run in for an envx token that lasts 15 minutes.
// It returns "" when this isn't a job that can prove who it is.
func keylessToken(server, project, env, svc string) (string, error) {
	id, err := identityToken(server)
	if id == "" || err != nil {
		return "", err
	}
	var out row
	if err := newClient(server, "").do("POST", "/api/auth/oidc", row{"token": id, "project": project, "env": env, "service": svc}, &out); err != nil {
		return "", err
	}
	if out.str("token") == "" {
		return "", fmt.Errorf("%s didn't answer with a token", server)
	}
	return out.str("token"), nil
}

// identityToken gets the signed statement about this job. It is made out to one server, so nobody else can use it.
func identityToken(audience string) (string, error) {
	if t := strings.TrimSpace(os.Getenv("ENVX_OIDC_TOKEN")); t != "" { // GitLab and others put it in a variable
		return t, nil
	}
	ask, key := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if ask == "" || key == "" {
		if os.Getenv("GITHUB_ACTIONS") == "true" {
			return "", errors.New("this job has no envx token and may not prove who it is. Add this to the job:\n  permissions:\n    id-token: write\n    contents: read\n(Pull requests from forks never get it.)")
		}
		return "", nil
	}
	u, err := url.Parse(ask)
	if err != nil {
		return "", errors.New("ACTIONS_ID_TOKEN_REQUEST_URL isn't an address")
	}
	q := u.Query()
	q.Set("audience", audience)
	u.RawQuery = q.Encode()
	hc := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for try := 1; ; try++ {
		var out struct{ Value string }
		r, err := http.NewRequest("GET", u.String(), nil)
		if err != nil {
			return "", errors.New("ACTIONS_ID_TOKEN_REQUEST_URL isn't an address")
		}
		r.Header.Set("Authorization", "Bearer "+key)
		resp, err := hc.Do(r)
		if err == nil {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			if json.Unmarshal(b, &out); resp.StatusCode == 200 && out.Value != "" {
				return out.Value, nil
			}
			if err = fmt.Errorf("GitHub answered %s", resp.Status); resp.StatusCode < 500 {
				try = 3
			}
		}
		if try >= 3 {
			return "", fmt.Errorf("could not get this job's identity token: %w", err)
		}
		time.Sleep(time.Duration(try) * time.Second)
	}
}

// cmdCIToken is for jobs that call envx several times: an identity token from a variable works only once.
func cmdCIToken(args []string) {
	c := newScoped()
	c.none(args)
	if os.Getenv("ENVX_TOKEN") != "" {
		fail("ENVX_TOKEN is already set")
	}
	c.keyless = true
	fmt.Println(c.project().cl.token)
}
