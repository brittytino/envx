package server

import (
	"net/http"
	"strings"
	"sync"
	"time"
)

// Somebody presses "Continue with GitHub", but no envx account is connected to that GitHub account yet. They may well
// have one: people are invited with their work address and use another one on GitHub. envx remembers for ten minutes
// which GitHub account they came with, asks them to sign in to envx once, and connects the two.
//
// The password decides, never the e-mail address. The ticket lives in a cookie and not in the address, so nobody can
// send a link that connects their own GitHub account to somebody else's envx account.

const connectCookie = "envx_connect"

type connectStore struct {
	mu sync.Mutex
	m  map[string]waitingIdentity
}

type waitingIdentity struct {
	x       extProfile
	invite  string
	expires time.Time
}

func (s *connectStore) add(x extProfile, invite string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]waitingIdentity{}
	}
	for k, t := range s.m {
		if time.Now().After(t.expires) {
			delete(s.m, k)
		}
	}
	id := randToken(24)
	s.m[id] = waitingIdentity{x, invite, time.Now().Add(10 * time.Minute)}
	return id
}

func (s *connectStore) get(r *http.Request, take bool) (waitingIdentity, bool) {
	c, err := r.Cookie(connectCookie)
	if err != nil {
		return waitingIdentity{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.m[c.Value]
	if take {
		delete(s.m, c.Value)
	}
	return t, ok && time.Now().Before(t.expires)
}

func (a *App) connectCookie(r *http.Request, value string, age int) *http.Cookie {
	return &http.Cookie{Name: connectCookie, Value: value, Path: "/api/auth/", MaxAge: age, HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Secure: strings.HasPrefix(a.baseURL(r), "https://")}
}

// askToConnect sends somebody with an unknown GitHub account to the page where they sign in once.
func (a *App) askToConnect(w http.ResponseWriter, r *http.Request, x extProfile, invite string) error {
	http.SetCookie(w, a.connectCookie(r, a.waiting.add(x, invite), 600))
	http.Redirect(w, r, "/#/login?connect=1", http.StatusFound)
	return nil
}

// GET /api/auth/connect says which GitHub account waits in this browser.
func (a *App) handleConnectInfo(w http.ResponseWriter, r *http.Request, p *Principal) error {
	t, ok := a.waiting.get(r, false)
	if !ok {
		return errf(410, "that took too long; start again")
	}
	out := map[string]any{"login": t.x.login, "invite": t.invite, "email": "", "invited": ""}
	// GitHub confirmed these addresses, so it is fine to tell their owner that envx knows one of them.
	for _, e := range t.x.emails {
		var email, org string
		if out["email"] == "" && a.db.QueryRow(`SELECT email FROM users WHERE email=?`, strings.ToLower(e)).Scan(&email) == nil {
			out["email"] = email
		}
		if out["invited"] == "" && a.db.QueryRow(`SELECT o.name FROM invites i JOIN orgs o ON o.id=i.org_id WHERE i.email=? AND i.expires_at>? LIMIT 1`, e, now()).Scan(&org) == nil {
			out["invited"] = org
		}
	}
	writeJSON(w, 200, out)
	return nil
}

// connectWaiting connects the GitHub account that waits in this browser to somebody who just proved who they are.
func (a *App) connectWaiting(w http.ResponseWriter, r *http.Request, p *Principal, u *User) (string, error) {
	t, ok := a.waiting.get(r, true)
	http.SetCookie(w, a.connectCookie(r, "", -1))
	if !ok {
		return "", errf(410, "connecting GitHub took too long. You can still do it under Account")
	}
	if err := a.linkIdentity(p, u, t.x); err != nil {
		if _, ok := err.(*apiErr); !ok {
			err = errf(500, "GitHub could not be connected. Try again under Account")
		}
		return "", err
	}
	a.mailUsers([]string{u.ID}, "GitHub was connected to your account", "The GitHub account "+t.x.login+" can now sign in to your envx account. If that wasn't you, disconnect it under Account and change your password.\n")
	return t.x.login, nil
}
