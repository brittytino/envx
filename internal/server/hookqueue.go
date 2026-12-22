package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/brittytino/envx/internal/vault"
)

// Delivery of webhooks: how a message is built, signed and sent, and what happens when that fails.

type hookConfig struct {
	URL    string `json:"url"`
	Secret string `json:"secret"`
	Header string `json:"header,omitempty"` // an extra header, e.g. Authorization for a log collector
	Value  string `json:"value,omitempty"`
}

// ---------- only public addresses ----------

func prefixes(l ...string) (out []netip.Prefix) {
	for _, s := range l {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

var (
	// Special ranges that the netip checks don't know: shared and carrier networks (where some clouds keep their
	// metadata service), test and documentation networks, relays, and the address of Azure's host agent.
	blockedV4 = prefixes("0.0.0.0/8", "100.64.0.0/10", "168.63.129.16/32", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4")
	// Only 2000::/3 is the public IPv6 internet, minus the ranges that carry an IPv4 address inside (Teredo, 6to4).
	publicV6  = netip.MustParsePrefix("2000::/3")
	blockedV6 = prefixes("2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20")
)

func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap() // ::ffff:10.0.0.1 is 10.0.0.1
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	blocked := blockedV4
	if ip.Is6() {
		if blocked = blockedV6; !publicV6.Contains(ip) {
			return false
		}
	}
	for _, n := range blocked {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

// hookClient refuses private addresses when it connects, after the name was looked up, so webhooks can't be used to
// reach internal services or cloud metadata, not even with a name that changes its address between two lookups.
// Redirects are not followed, and no proxy from the environment is used, because that would skip the check.
func (a *App) hookClient() *http.Client {
	d := &net.Dialer{Timeout: 5 * time.Second, Resolver: a.hooks.resolver, ControlContext: func(_ context.Context, _, addr string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(addr)
		if err != nil {
			return err
		}
		if !a.cfg.AllowPrivateWebhooks && !publicIP(ap.Addr()) {
			return fmt.Errorf("address is not public")
		}
		return nil
	}}
	return &http.Client{
		Timeout:       10 * time.Second,
		Transport:     &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// ---------- the message ----------

var (
	slackHosts   = map[string]bool{"hooks.slack.com": true, "hooks.slack-gov.com": true}
	discordHosts = map[string]bool{"discord.com": true, "discordapp.com": true, "canary.discord.com": true, "ptb.discord.com": true}

	slackEscape   = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	discordEscape = strings.NewReplacer(`\`, `\\`, "*", `\*`, "_", `\_`, "~", `\~`, "|", `\|`, "`", "\\`", "[", `\[`, "]", `\]`, "(", `\(`, ")", `\)`, "<", `\<`, ">", `\>`)

	linkRe = regexp.MustCompile(`(?i)[a-z0-9._%+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,}|(?:[a-z0-9-]+\.)+[a-z]{2,}|:/+|@(?:everyone|here|channel)`)
)

// noLinks keeps chat programs from turning names that somebody made up into links or mentions: an invisible space
// breaks them up. E-mail addresses stay as they are.
func noLinks(s string) string {
	const gap = "\u200b"
	return linkRe.ReplaceAllStringFunc(s, func(m string) string {
		switch i := strings.LastIndexByte(m, '.'); {
		case m[0] == ':' || m[0] == '@':
			return m[:1] + gap + m[1:]
		case strings.Contains(m, "@"):
			return m
		default:
			return m[:i] + gap + m[i:]
		}
	})
}

// hookBody gives an event the shape Slack and Discord expect when the address is theirs. Names in it come from
// people, so everything that has a meaning there is escaped, and nothing in it can ping anybody.
func hookBody(host string, event map[string]any) any {
	text, _ := event["text"].(string)
	switch host = strings.ToLower(host); {
	case slackHosts[host]:
		return map[string]any{"text": slackEscape.Replace(noLinks(clip(text, 3000))), "mrkdwn": false, "unfurl_links": false, "unfurl_media": false}
	case discordHosts[host]:
		if text = clip(text, 4000); len([]rune(text)) > 950 { // the limit is 2000, and escaping can double the length
			text = string([]rune(text)[:950]) + "…"
		}
		return map[string]any{"content": discordEscape.Replace(noLinks(text)), "allowed_mentions": map[string]any{"parse": []string{}}, "flags": 4}
	}
	return event
}

func (a *App) deliver(c hookConfig, event map[string]any, id string) string {
	u, err := url.Parse(c.URL)
	if err != nil {
		return "error: invalid URL"
	}
	b, _ := json.Marshal(hookBody(u.Hostname(), event))
	return a.post(c, b, "application/json", id)
}

func sign(secret string, parts ...[]byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	for _, p := range parts {
		m.Write(p)
	}
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

// post sends one signed request. X-Envx-Signature-V2 covers the time as well, so a receiver can refuse a recorded
// request that somebody sends again; the time is that of this attempt. X-Envx-Delivery stays the same when a message
// is repeated. X-Envx-Signature covers only the body, for receivers written for envx 0.2.
func (a *App) post(c hookConfig, b []byte, contentType, id string) string {
	req, err := http.NewRequestWithContext(a.ctx, "POST", c.URL, bytes.NewReader(b))
	if err != nil {
		return "error: invalid URL"
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "envx")
	if c.Header != "" {
		req.Header.Set(c.Header, c.Value)
	}
	ts := strconv.FormatInt(now(), 10)
	req.Header.Set("X-Envx-Delivery", id)
	req.Header.Set("X-Envx-Timestamp", ts)
	req.Header.Set("X-Envx-Signature-V2", sign(c.Secret, []byte(ts+"."), b))
	req.Header.Set("X-Envx-Signature", sign(c.Secret, b))
	resp, err := a.hookClient().Do(req)
	if err != nil { // the error text can contain the URL, which is itself a secret
		return "error: could not deliver (unreachable or not a public address)"
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Sprintf("error: HTTP %d", resp.StatusCode)
	}
	return "ok"
}

// ---------- the queue ----------

// hookRef names a webhook: one of a project (table webhooks), or an organization's (table org_hooks).
type hookRef struct{ table, id string }

type delivery struct {
	id    string
	event map[string]any
	tries int
}

type hookQueue struct {
	waiting []*delivery
	open    int // waiting now or for another try
	running bool
}

// hookQueues holds the messages on their way. Every webhook has its own queue, so one that hangs only delays
// itself. They are in memory: a restart loses what is waiting for another try, the status then shows the failure.
type hookQueues struct {
	mu       sync.Mutex
	m        map[hookRef]*hookQueue
	streams  map[string]bool // audit streams that are being delivered right now
	pauses   []time.Duration // nil: hookPauses
	resolver *net.Resolver   // nil: the system's
}

var hookPauses = []time.Duration{10 * time.Second, time.Minute, 10 * time.Minute}

const (
	maxHookOpen = 200
	hookBroken  = int64(7 * 86400) // failing for this long: marked, and no longer tried more than once per message
)

// send queues an event for a webhook.
func (a *App) send(h hookRef, event map[string]any) {
	a.hooks.mu.Lock()
	q := a.hooks.m[h]
	if q == nil {
		if a.hooks.m == nil {
			a.hooks.m = map[hookRef]*hookQueue{}
		}
		q = &hookQueue{}
		a.hooks.m[h] = q
	}
	full := q.open >= maxHookOpen
	if !full {
		q.open++
	}
	a.hooks.mu.Unlock()
	if full {
		a.hookResult(h, "error: too many messages are waiting, the newest was dropped")
		return
	}
	a.push(h, q, &delivery{id: newID(), event: event})
}

func (a *App) push(h hookRef, q *hookQueue, d *delivery) {
	a.hooks.mu.Lock()
	defer a.hooks.mu.Unlock()
	q.waiting = append(q.waiting, d)
	if !q.running {
		q.running = true
		go a.drain(h, q)
	}
}

func (a *App) drain(h hookRef, q *hookQueue) {
	for {
		a.hooks.mu.Lock()
		if len(q.waiting) == 0 || a.ctx.Err() != nil {
			if q.running = false; q.open == 0 {
				delete(a.hooks.m, h)
			}
			a.hooks.mu.Unlock()
			return
		}
		d := q.waiting[0]
		q.waiting = q.waiting[1:]
		a.hooks.mu.Unlock()

		pauses := a.hooks.pauses
		if pauses == nil {
			pauses = hookPauses
		}
		status, again := a.sendNow(h, d)
		if status != "ok" && again && d.tries < len(pauses) {
			pause := pauses[d.tries]
			d.tries++
			time.AfterFunc(pause, func() { a.push(h, q, d) })
			continue
		}
		a.hooks.mu.Lock()
		q.open--
		a.hooks.mu.Unlock()
	}
}

// sendNow delivers once and records how that went. again is false when trying again makes no sense.
func (a *App) sendNow(h hookRef, d *delivery) (status string, again bool) {
	c, err := a.hookConfig(h)
	if err == errNotFound {
		return "error: webhook not found", false
	}
	if status = "error: internal"; err == nil {
		status = a.deliver(c, d.event, d.id)
	}
	return status, !a.hookResult(h, status)
}

func (a *App) hookConfig(h hookRef) (hookConfig, error) {
	if h.table == "org_hooks" {
		return a.orgHook(h.id)
	}
	var c hookConfig
	var enc, wrapped []byte
	err := a.db.QueryRow(`SELECT w.config_enc,p.wrapped_dek FROM webhooks w JOIN projects p ON p.id=w.project_id WHERE w.id=?`, h.id).Scan(&enc, &wrapped)
	if err == sql.ErrNoRows {
		return c, errNotFound
	} else if err != nil {
		return c, err
	}
	dek, err := a.v.UnwrapDEK(wrapped)
	if err != nil {
		return c, err
	}
	pt, err := vault.Open(dek, enc, hookAAD(h.id))
	if err != nil {
		return c, err
	}
	return c, json.Unmarshal(pt, &c)
}

// hookResult records the result of a delivery. A webhook that has failed for a week is marked, and the organization
// hears about it once. It is never deleted: the first success clears the mark.
func (a *App) hookResult(h hookRef, status string) (broken bool) {
	if a.ctx.Err() != nil {
		return false // shutting down says nothing about the receiver
	}
	var org, proj, host, was string
	var since int64
	q := `SELECT p.org_id,w.project_id,w.host,w.last_status,w.failing_since FROM webhooks w JOIN projects p ON p.id=w.project_id WHERE w.id=?`
	if h.table == "org_hooks" {
		q = `SELECT org_id,'',host,last_status,failing_since FROM org_hooks WHERE id=?`
	}
	if err := a.db.QueryRow(q, h.id).Scan(&org, &proj, &host, &was, &since); err != nil {
		return false
	}
	if status == "ok" {
		_, err := a.db.Exec(`UPDATE `+h.table+` SET last_status='ok',last_at=?,failing_since=0 WHERE id=?`, now(), h.id)
		logHook(err)
		return false
	}
	if since == 0 {
		since = now()
	}
	const mark = " (failing since "
	problem := strings.TrimPrefix(status, "error: ")
	if broken = since <= now()-hookBroken; broken {
		status += mark + time.Unix(since, 0).UTC().Format("2 January 2006") + ")"
	}
	_, err := a.db.Exec(`UPDATE `+h.table+` SET last_status=?,last_at=?,failing_since=?,last_error=?,last_error_at=? WHERE id=?`, status, now(), since, problem, now(), h.id)
	logHook(err)
	if broken && !strings.Contains(was, mark) {
		ev := newEvent(&Principal{}, org, proj, "hook.broken", host, problem)
		ev.Actor = "envx"
		a.save(ev, func(*sql.Tx) error { return nil })
		a.alert(ev)
	}
	return broken
}

func logHook(err error) {
	if err != nil {
		log.Printf("webhook: %v", err)
	}
}
