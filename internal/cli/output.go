package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// note tells the person something without disturbing what other programs read from standard output.
func note(f string, a ...any) { fmt.Fprintf(os.Stderr, "envx: "+f+"\n", a...) }

// clean removes control characters from text that comes from a server or a repository, so that it can't move the
// cursor or rewrite what the terminal shows.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)
}

// row is one object from the server. Fields are looked up by name, so a server that doesn't send one yet only
// leaves a gap.
type row map[string]any

func (r row) str(k string) string {
	switch v := r[k].(type) {
	case string:
		return clean(v)
	case json.Number:
		return v.String()
	case bool:
		return map[bool]string{true: "yes", false: "no"}[v]
	case []any:
		var out []string
		for _, x := range v {
			out = append(out, row{"": x}.str(""))
		}
		return strings.Join(out, ", ")
	}
	return ""
}

func (r row) num(k string) int64 {
	n, _ := r[k].(json.Number)
	i, err := n.Int64()
	if err != nil {
		f, _ := n.Float64()
		return int64(f)
	}
	return i
}

func (r row) is(k string) bool { b, _ := r[k].(bool); return b }

func (r row) rows(k string) []row {
	list, _ := r[k].([]any)
	out := make([]row, 0, len(list))
	for _, x := range list {
		if m, ok := x.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func decode(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	return d.Decode(v)
}

// printJSON writes v for other programs. Lists are never null.
func printJSON(v any) {
	e := json.NewEncoder(os.Stdout)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	check(e.Encode(v))
}

// printTable lines up columns. The first line is a header, unless it is nil.
func printTable(header []string, lines [][]string) {
	if header != nil {
		lines = append([][]string{header}, lines...)
	}
	width := []int{}
	for _, l := range lines {
		for i, c := range l {
			if i == len(width) {
				width = append(width, 0)
			}
			width[i] = max(width[i], utf8.RuneCountInString(c))
		}
	}
	for _, l := range lines {
		var b strings.Builder
		for i, c := range l {
			b.WriteString(c)
			if i < len(l)-1 {
				b.WriteString(strings.Repeat(" ", width[i]-utf8.RuneCountInString(c)+2))
			}
		}
		fmt.Println(strings.TrimRight(b.String(), " "))
	}
}

// ---------- time ----------

var now = time.Now

// when shows a moment: how long ago if it is recent, otherwise the date.
func when(unix int64) string {
	if unix == 0 {
		return "never"
	}
	t := time.Unix(unix, 0)
	d := now().Sub(t)
	switch {
	case d < 0 || d > 7*24*time.Hour:
		return t.Format("2006-01-02 15:04")
	case d < time.Minute:
		return "just now"
	}
	for _, u := range []struct {
		d    time.Duration
		name string
	}{{24 * time.Hour, "day"}, {time.Hour, "hour"}, {time.Minute, "minute"}} {
		if n := int(d / u.d); n > 0 {
			return plural(n, u.name) + " ago"
		}
	}
	return ""
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	if strings.HasSuffix(word, "y") && !strings.HasSuffix(word, "ey") && !strings.HasSuffix(word, "ay") {
		return strconv.Itoa(n) + " " + strings.TrimSuffix(word, "y") + "ies"
	}
	return strconv.Itoa(n) + " " + word + "s"
}

var units = map[string]time.Duration{
	"s": time.Second, "sec": time.Second, "second": time.Second, "m": time.Minute, "min": time.Minute, "minute": time.Minute,
	"h": time.Hour, "hour": time.Hour, "d": 24 * time.Hour, "day": 24 * time.Hour, "w": 7 * 24 * time.Hour, "week": 7 * 24 * time.Hour,
}

// parseSpan reads "90", "7d", "2 hours" or "3 weeks". A bare number counts in unit.
func parseSpan(s, unit string) (time.Duration, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	i := strings.IndexFunc(s, func(r rune) bool { return r < '0' || r > '9' })
	if i < 0 {
		i = len(s)
	}
	n, err := strconv.Atoi(s[:i])
	word := strings.TrimSpace(s[i:])
	if word == "" {
		word = unit
	}
	u, ok := units[word]
	if !ok {
		u, ok = units[strings.TrimSuffix(word, "s")]
	}
	if err != nil || !ok || n < 0 || time.Duration(n) > (1<<62)/u {
		return 0, false
	}
	return time.Duration(n) * u, true
}

// parseTime reads a moment in the past: "2 hours ago", "7d", "yesterday", RFC 3339, or a local date and time.
func parseTime(s string) time.Time {
	s = strings.TrimSpace(s)
	low := strings.ToLower(s)
	if low == "yesterday" {
		return now().Add(-24 * time.Hour)
	}
	if d, ok := parseSpan(strings.TrimSuffix(low, "ago"), ""); ok {
		return now().Add(-d)
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02T15:04", "2006-01-02 15:04:05", "2006-01-02 15:04", "2006-01-02"} {
		if t, err := time.ParseInLocation(layout, s, time.Local); err == nil {
			if t.After(now()) {
				fail("%s is in the future", s)
			}
			return t
		}
	}
	fail("%q is not a time. Write for example \"2 hours ago\", 7d, or 2026-05-31T14:00:00Z", clean(s))
	return time.Time{}
}

// parseDays reads a number of days: 90, 90d or 12w. "never" and 0 mean no limit.
func parseDays(flag, s string) int {
	if s == "never" {
		return 0
	}
	d, ok := parseSpan(s, "d")
	if !ok || d%(24*time.Hour) != 0 {
		fail("%s takes a number of days, for example 90", flag)
	}
	return int(d / (24 * time.Hour))
}
