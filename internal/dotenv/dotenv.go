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

// Parse reads dotenv text into ordered pairs. Later duplicates win. Errors name the line but never repeat what is on
// it: with a badly quoted value, that could be part of a secret.
func Parse(s string) ([]Pair, error) {
	s = strings.ReplaceAll(strings.TrimPrefix(s, "\ufeff"), "\r\n", "\n")
	var out []Pair
	idx := map[string]int{}
	for n := 1; s != ""; n++ {
		raw, rest, _ := strings.Cut(s, "\n")
		line := strings.TrimLeft(raw, " \t\r")
		if line == "" || line[0] == '#' {
			s = rest
			continue
		}
		name, val, ok := strings.Cut(strings.TrimPrefix(line, "export "), "=")
		key := strings.TrimSpace(name)
		if !ok {
			return nil, fmt.Errorf("line %d: expected KEY=VALUE", n)
		}
		if !KeyRe.MatchString(key) {
			return nil, fmt.Errorf("line %d: what comes before the = is not a variable name (letters, digits and underscores)", n)
		}
		val = strings.TrimLeft(val, " \t")
		if val != "" && (val[0] == '"' || val[0] == '\'') { // quoted, may span lines
			body := s[len(raw)-len(val)+1:]
			end := -1
			if val[0] == '"' {
				end = closingQuote(body)
			} else {
				end = strings.IndexByte(body, '\'')
			}
			if end < 0 {
				return nil, fmt.Errorf("line %d: the quote of %s is never closed", n, key)
			}
			after := body[end+1:]
			n += strings.Count(body[:end], "\n")
			_, rest, _ = strings.Cut(after, "\n")
			if val[0] == '"' {
				val = unescape(body[:end])
			} else {
				val = body[:end]
			}
		} else {
			if c := strings.Index(val, " #"); c >= 0 {
				val = val[:c]
			}
			if strings.HasPrefix(val, "#") {
				val = ""
			}
			val = strings.TrimSpace(val)
		}
		s = rest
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

// quote writes a value so that this package and the common dotenv libraries read it back unchanged. Many of them
// don't undo \" or \$ inside double quotes, so those characters go into single quotes whenever possible.
func quote(v string) string {
	if bareRe.MatchString(v) {
		return v
	}
	if !strings.ContainsAny(v, "'\r") && (!strings.Contains(v, "\n") || strings.ContainsAny(v, "\"\\$")) {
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
