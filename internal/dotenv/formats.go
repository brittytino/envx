package dotenv

import (
	"fmt"
	"strings"
	"unicode"
)

// FormatYAML renders a flat YAML mapping. Every value is a double-quoted string, so nothing turns into a number,
// a boolean or a second key.
func FormatYAML(m map[string]string, indent string) string {
	var b strings.Builder
	for _, k := range sortedKeys(m) {
		name := k
		switch strings.ToLower(k) { // names that YAML would read as something else
		case "y", "n", "yes", "no", "on", "off", "true", "false", "null":
			name = `"` + k + `"`
		}
		b.WriteString(indent + name + ": " + YAMLString(m[k]) + "\n")
	}
	return b.String()
}

// YAMLString quotes any text as one YAML string on one line.
func YAMLString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == ' ' || unicode.IsPrint(r):
			b.WriteRune(r)
		case r > 0xffff:
			fmt.Fprintf(&b, `\U%08X`, r)
		default:
			fmt.Fprintf(&b, `\u%04X`, r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// FormatDocker renders a file for `docker run --env-file`, which takes everything after the = literally and has no
// way to write a line break. Variables that need one are left out and returned.
func FormatDocker(m map[string]string) (text string, skipped []string) {
	var b strings.Builder
	for _, k := range sortedKeys(m) {
		if strings.ContainsAny(m[k], "\r\n") {
			skipped = append(skipped, k)
			continue
		}
		b.WriteString(k + "=" + m[k] + "\n")
	}
	return b.String(), skipped
}
