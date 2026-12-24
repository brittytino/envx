package web

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// A script that is missing from the binary, or from the list for offline use, only shows up as a broken page.
func TestEverythingThePageLoadsIsEmbedded(t *testing.T) {
	read := func(name string) string {
		b, err := fs.ReadFile(FS(), name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	sw := read("sw.js")
	shell := sw[strings.Index(sw, "SHELL = ["):strings.Index(sw, "];")]
	for _, page := range []string{"index.html", "lost.html"} {
		for _, m := range regexp.MustCompile(`(?:src|href)="/?([\w.-]+\.(?:js|css|svg|webp))"`).FindAllStringSubmatch(read(page), -1) {
			read(m[1])
			if !strings.Contains(shell, "'"+m[1]+"'") {
				t.Errorf("%s loads %s, which sw.js does not keep for offline use", page, m[1])
			}
		}
	}
	for _, m := range regexp.MustCompile(`'([\w-]+\.\w+)'`).FindAllStringSubmatch(shell, -1) {
		read(m[1])
	}
}
