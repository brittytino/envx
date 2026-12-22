package dotenv

import (
	"math"
	"regexp"
	"strings"
)

// LooksSecret skips values that are short or ordinary words/URLs, which would only produce noise.
func LooksSecret(v string) bool {
	if len(v) < 12 || strings.Contains(v, "\n") {
		return false
	}
	if i := strings.Index(v, "://"); i > 0 && !strings.ContainsAny(v[i+3:], "@?") {
		rest := v[i+3:]
		if j := strings.IndexByte(rest, '/'); j < 0 || len(rest)-j < 20 {
			return false // plain URL without credentials
		}
	}
	n := map[rune]float64{}
	total := 0.0
	for _, r := range v {
		n[r]++
		total++
	}
	h := 0.0
	for _, c := range n {
		h -= c / total * math.Log2(c/total)
	}
	return h >= 3
}

var secretName = regexp.MustCompile(`(?i)(SECRET|TOKEN|PASS|PWD|PRIVATE|CREDENTIAL|SALT|API_?KEY|ACCESS_?KEY|_KEY$|^KEY$|DSN|WEBHOOK)`)
var publicName = regexp.MustCompile(`(?i)(PUBLIC|PUBLISHABLE)`)

// SecretName says whether a variable is called like something that must not be shown.
func SecretName(k string) bool { return secretName.MatchString(k) && !publicName.MatchString(k) }

// LongestLine is what to look for when text is searched line by line.
func LongestLine(v string) string {
	best := ""
	for _, l := range strings.Split(v, "\n") {
		if l = strings.TrimSpace(l); len(l) > len(best) {
			best = l
		}
	}
	return best
}
