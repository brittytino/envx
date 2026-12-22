// Package dotenv parses and formats .env files.
package dotenv

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

type Pair struct{ Key, Value string }

var KeyRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
var bareRe = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]*$`)

// Parse reads dotenv text into ordered pairs. Later duplicates win.
func Parse(s string) ([]Pair, error) {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(s, "\n")
	var out []Pair
	idx := map[string]int{}
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return nil, fmt.Errorf("line %d: expected KEY=VALUE", i+1)
		}
		key := strings.TrimSpace(line[:eq])
		if !KeyRe.MatchString(key) {
			return nil, fmt.Errorf("line %d: invalid key %q", i+1, key)
		}
		rest := strings.TrimLeft(line[eq+1:], " \t")
		var val string
		switch {
		case strings.HasPrefix(rest, `"`):
			// double-quoted, may span lines
			buf := rest[1:]
			for {
				end := closingQuote(buf)
				if end >= 0 {
					val = unescape(buf[:end])
					break
				}
				i++
				if i >= len(lines) {
					return nil, fmt.Errorf("unterminated quote for %s", key)
				}
				buf += "\n" + lines[i]
			}
		case strings.HasPrefix(rest, `'`):
			buf := rest[1:]
			for {
				end := strings.IndexByte(buf, '\'')
				if end >= 0 {
					val = buf[:end]
					break
				}
				i++
				if i >= len(lines) {
					return nil, fmt.Errorf("unterminated quote for %s", key)
				}
				buf += "\n" + lines[i]
			}
		default:
			if c := strings.Index(rest, " #"); c >= 0 {
				rest = rest[:c]
			}
			if strings.HasPrefix(rest, "#") {
				rest = ""
			}
			val = strings.TrimSpace(rest)
		}
		if j, ok := idx[key]; ok {
			out[j].Value = val
		} else {
			idx[key] = len(out)
			out = append(out, Pair{key, val})
		}
	}
	return out, nil
}

func closingQuote(s string) int {
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == '"' {
			return i
		}
	}
	return -1
}

func unescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			switch s[i] {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case '"', '\\', '$':
				b.WriteByte(s[i])
			default:
				b.WriteByte('\\')
				b.WriteByte(s[i])
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func quote(v string) string {
	if bareRe.MatchString(v) {
		return v
	}
	if !strings.ContainsAny(v, "'\n\r") {
		return "'" + v + "'"
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`, "$", `\$`)
	return `"` + r.Replace(v) + `"`
}

// Format renders pairs sorted by key as dotenv text.
func Format(m map[string]string) string {
	keys := sortedKeys(m)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + "=" + quote(m[k]) + "\n")
	}
	return b.String()
}

// FormatShell renders `export KEY='value'` lines.
func FormatShell(m map[string]string) string {
	var b strings.Builder
	for _, k := range sortedKeys(m) {
		b.WriteString("export " + k + "='" + strings.ReplaceAll(m[k], "'", `'\''`) + "'\n")
	}
	return b.String()
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
