package server

import (
	"bufio"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/brittytino/envx/internal/brand"
	"github.com/brittytino/envx/internal/db"
)

// ---------- counting requests ----------

// Upper limits of the duration histogram, in seconds.
var buckets = [...]float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10}

// routeStats counts one route. A route is the pattern from routes(), never the address somebody typed: addresses
// contain names and invite links, and there would be no end to them.
type routeStats struct {
	class  [6]atomic.Int64 // by first digit of the status
	bucket [len(buckets) + 1]atomic.Int64
	nanos  atomic.Int64
}

type metrics struct {
	routes       sync.Map // pattern -> *routeStats
	loginsFailed atomic.Int64
	auditErrors  atomic.Int64
	reads        [4]atomic.Int64 // same order as readKinds
}

// readKinds are the events that mean somebody received values.
var readKinds = [...]string{"secrets.pull", "secrets.view", "secrets.history", "change.view"}

func (m *metrics) request(route string, status int, took time.Duration) {
	s, ok := m.routes.Load(route)
	if !ok {
		s, _ = m.routes.LoadOrStore(route, &routeStats{})
	}
	r := s.(*routeStats)
	if c := status / 100; c >= 1 && c <= 5 {
		r.class[c].Add(1)
	}
	i, sec := 0, took.Seconds()
	for i < len(buckets) && sec > buckets[i] {
		i++
	}
	r.bucket[i].Add(1)
	r.nanos.Add(int64(took))
}

// event counts what the audit log records. Events about an account are written once for the server and again for
// each of the person's organizations; only the first one counts.
func (m *metrics) event(e *event) {
	if e.OrgID == "" && e.Action == "user.login.failed" {
		m.loginsFailed.Add(1)
	}
	if e.Reads {
		if i := slices.Index(readKinds[:], e.Action); i >= 0 {
			m.reads[i].Add(1)
		}
	}
}

// recorder notes the status and size of an answer on its way out.
type recorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (r *recorder) WriteHeader(code int) {
	if r.status == 0 && code >= 200 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = 200
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += int64(n)
	return n, err
}

// Unwrap lets http.ResponseController reach the connection (longer deadlines for exports).
func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// observe counts every request and, if asked to, logs it.
func (a *App) observe(next http.Handler) http.Handler {
	a.ops.started = time.Now()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start, rec := time.Now(), &recorder{ResponseWriter: w}
		defer func() {
			if rec.status == 0 {
				rec.status = 200
				if e := recover(); e != nil {
					rec.status = 500
					defer panic(e) // net/http logs it and closes the connection
				}
			}
			route := r.Pattern // filled in by the router
			if route == "" {
				route = "none"
			}
			took := time.Since(start)
			a.ops.metrics.request(route, rec.status, took)
			if a.cfg.LogRequests && route != "GET /healthz" && route != "GET /readyz" {
				a.logRequest(r, route, rec, took)
			}
		}()
		next.ServeHTTP(rec, r)
	})
}

var requestLog io.Writer = os.Stderr

// logRequest writes one line of JSON. The address is left out on purpose: some contain an invite link, and the
// query can hold anything. The route and the names of organization and project say what is needed.
func (a *App) logRequest(r *http.Request, route string, rec *recorder, took time.Duration) {
	b, _ := json.Marshal(struct {
		Time    string  `json:"time"`
		Route   string  `json:"route"`
		Method  string  `json:"method"`
		Org     string  `json:"org,omitempty"`
		Project string  `json:"project,omitempty"`
		Status  int     `json:"status"`
		Ms      float64 `json:"ms"`
		Bytes   int64   `json:"bytes"`
		IP      string  `json:"ip"`
	}{time.Now().Add(-took).UTC().Format(time.RFC3339Nano), route, clip(r.Method, 20), clip(r.PathValue("org"), 60), clip(r.PathValue("proj"), 60), rec.status, float64(took.Microseconds()) / 1000, rec.bytes, a.clientIP(r)})
	requestLog.Write(append(b, '\n'))
}

// ---------- GET /metrics ----------

// handleMetrics answers in the Prometheus text format.
func (a *App) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if a.cfg.MetricsToken == "" {
		http.NotFound(w, r)
		return
	}
	got, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	x, y := sha256.Sum256([]byte(strings.TrimSpace(got))), sha256.Sum256([]byte(a.cfg.MetricsToken))
	if subtle.ConstantTimeCompare(x[:], y[:]) != 1 {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "send ENVX_METRICS_TOKEN as a bearer token", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	b := bufio.NewWriter(w)
	defer b.Flush()
	a.writeMetrics(b)
}

func (a *App) writeMetrics(w io.Writer) {
	head := func(name, kind, help string) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind)
	}
	one := func(name, kind, help string, v any) {
		head(name, kind, help)
		fmt.Fprintf(w, "%s %v\n", name, v)
	}
	m := &a.ops.metrics

	head("envx_build_info", "gauge", "The running version.")
	fmt.Fprintf(w, "envx_build_info{version=%s,schema=\"%d\",go=%s} 1\n", quote(brand.Version), db.Latest(), quote(runtime.Version()))
	one("envx_start_time_seconds", "gauge", "When the server started, in unix time.", a.ops.started.Unix())

	var names []string
	m.routes.Range(func(k, _ any) bool { names = append(names, k.(string)); return true })
	slices.Sort(names)
	stats := func(n string) *routeStats { s, _ := m.routes.Load(n); return s.(*routeStats) }
	head("envx_http_requests_total", "counter", "Requests by route and class of answer.")
	for _, n := range names {
		for c := 1; c <= 5; c++ {
			if v := stats(n).class[c].Load(); v > 0 {
				fmt.Fprintf(w, "envx_http_requests_total{route=%s,status=\"%dxx\"} %d\n", quote(n), c, v)
			}
		}
	}
	head("envx_http_request_duration_seconds", "histogram", "How long requests took, by route.")
	for _, n := range names {
		s, sum, q := stats(n), int64(0), quote(n)
		for i := range s.bucket {
			sum += s.bucket[i].Load()
			le := "+Inf"
			if i < len(buckets) {
				le = strconv.FormatFloat(buckets[i], 'g', -1, 64)
			}
			fmt.Fprintf(w, "envx_http_request_duration_seconds_bucket{route=%s,le=\"%s\"} %d\n", q, le, sum)
		}
		fmt.Fprintf(w, "envx_http_request_duration_seconds_sum{route=%s} %g\n", q, float64(s.nanos.Load())/1e9)
		fmt.Fprintf(w, "envx_http_request_duration_seconds_count{route=%s} %d\n", q, sum)
	}

	one("envx_logins_failed_total", "counter", "Sign-ins with a wrong e-mail, password or two-factor code.", m.loginsFailed.Load())
	head("envx_secret_reads_total", "counter", "How often variables were handed out, by kind of access.")
	for i, k := range readKinds {
		fmt.Fprintf(w, "envx_secret_reads_total{kind=%s} %d\n", quote(k), m.reads[i].Load())
	}
	one("envx_audit_write_errors_total", "counter", "Events that could not be written to the audit log. Should stay at 0.", m.auditErrors.Load())

	size, _ := a.dbBytes()
	one("envx_db_bytes", "gauge", "Size of the database on disk.", size)
	if free, _, err := a.dataSpace(); err == nil {
		one("envx_disk_free_bytes", "gauge", "Space left on the disk with the database.", free)
	}
	pool := a.db.Stats()
	one("envx_db_waits_total", "counter", "Requests that had to wait for a database connection.", pool.WaitCount)
	one("envx_db_wait_seconds_total", "counter", "Time spent waiting for a database connection.", pool.WaitDuration.Seconds())
	if a.cfg.BackupDir != "" {
		s := a.backupStatus()
		one("envx_backup_last_success_timestamp_seconds", "gauge", "When the last good backup was made, in unix time (0 = never).", s.GoodAt)
		if s.GoodAt > 0 {
			one("envx_backup_age_seconds", "gauge", "Age of the last good backup.", now()-s.GoodAt)
		}
		one("envx_backup_ok", "gauge", "1 if the last try worked.", map[bool]int{true: 1}[s.OK])
	}
	for _, g := range []struct{ name, help, q string }{
		{"envx_sync_targets_failing", "GitHub sync targets whose last sync failed.", `SELECT COUNT(*) FROM sync_targets t JOIN projects p ON p.id=t.project_id WHERE p.deleted_at=0 AND t.fails>0`},
		{"envx_hosting_targets_failing", "Copies at hosting providers whose last sync failed.", `SELECT COUNT(*) FROM hosting_targets t JOIN projects p ON p.id=t.project_id WHERE p.deleted_at=0 AND t.fails>0`},
		{"envx_webhooks_failing", "Webhooks whose last delivery failed.", `SELECT (SELECT COUNT(*) FROM webhooks WHERE last_status LIKE 'error%')+(SELECT COUNT(*) FROM org_hooks WHERE last_status LIKE 'error%')`},
	} {
		var n int
		if a.db.QueryRow(g.q).Scan(&n) == nil {
			one(g.name, "gauge", g.help, n)
		}
	}
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	one("envx_memory_bytes", "gauge", "Memory the Go runtime holds.", mem.Sys-mem.HeapReleased)
	one("envx_goroutines", "gauge", "Work going on at the moment.", runtime.NumGoroutine())
}

// quote writes a label value.
func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s) + `"`
}
