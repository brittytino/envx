package dotenv

import (
	"strings"
	"testing"
	"time"
)

func TestRoundTrip(t *testing.T) {
	in := map[string]string{
		"A": "plain", "B": "has space", "C": "it's", "D": "multi\nline $x \"q\"",
		"E": "", "F": "a#b", "G": `back\slash`, "H": "postgres://u:p@h:5432/db?x=1",
	}
	out, err := Parse(Format(in))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, p := range out {
		got[p.Key] = p.Value
	}
	for k, v := range in {
		if got[k] != v {
			t.Errorf("%s: got %q want %q", k, got[k], v)
		}
	}
}

func TestParseVariants(t *testing.T) {
	p, err := Parse("# c\nexport A=1 # tail\nB=\"x y\"\nC='lit $z'\nD=\nA=2\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"A": "2", "B": "x y", "C": "lit $z", "D": ""}
	if len(p) != 4 {
		t.Fatalf("got %v", p)
	}
	for _, kv := range p {
		if want[kv.Key] != kv.Value {
			t.Errorf("%s=%q", kv.Key, kv.Value)
		}
	}
	if _, err := Parse("bad line"); err == nil {
		t.Error("expected error")
	}
}

func values(t *testing.T, text string) map[string]string {
	t.Helper()
	p, err := Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]string{}
	for _, kv := range p {
		m[kv.Key] = kv.Value
	}
	return m
}

func TestRoundTripHard(t *testing.T) {
	in := map[string]string{
		"JSON": "{\n  \"a\": \"$x\",\n  \"b\": 1\n}", "PEM": "-----BEGIN KEY-----\nabc==\n-----END KEY-----\n", "BOTH": "it's\n\"two\" \\ $lines",
		"CRLF": "a\r\nb", "TRAIL": "a\"  \n  b\"  ", "SPACE": "  x  ", "HASH": "a #b", "QUOTE": `"`, "TICK": "'", "NL": "\n", "UTF": "zażółć 日本",
	}
	got := values(t, Format(in))
	for k, v := range in {
		if got[k] != v {
			t.Errorf("%s: got %q want %q", k, got[k], v)
		}
	}
	// what other libraries can't undo stays out of the file
	if s := Format(map[string]string{"J": "{\n\"a\": 1}"}); s != "J='{\n\"a\": 1}'\n" {
		t.Errorf("%q", s)
	}
}

func TestParseEdges(t *testing.T) {
	m := values(t, "\ufeffA=1\r\n  export B = 'x\r\ny' # note\nC=\"q\" tail\nD=a=b=\nE=v # c\nG=\"two  \nlines\"\n\nH=")
	want := map[string]string{"A": "1", "B": "x\ny", "C": "q", "D": "a=b=", "E": "v", "G": "two  \nlines", "H": ""}
	if len(m) != len(want) {
		t.Fatal(m)
	}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("%s: got %q want %q", k, m[k], v)
		}
	}
	// an unquoted key file is the usual mistake: say where, don't repeat the text
	for _, bad := range []string{"K=1\n\nMIIEsecret/x==\n", "A='x\ny'\n\nMIIEsecret", "A=\"MIIEsecret\n"} {
		_, err := Parse(bad)
		if err == nil || strings.Contains(err.Error(), "MIIE") || !strings.Contains(err.Error(), "line ") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if _, err := Parse("A='x\ny'\n\nbad"); err == nil || !strings.HasPrefix(err.Error(), "line 4:") {
		t.Error(err)
	}
}

func TestParseIsLinear(t *testing.T) { // the server parses uploads of up to 4 MB
	start := time.Now()
	Parse("A=\"" + strings.Repeat("\n", 4<<20))
	Parse(strings.Repeat("A=\"\n\"\n", 500000))
	if d := time.Since(start); d > 10*time.Second {
		t.Fatal(d)
	}
}

func TestYAML(t *testing.T) {
	got := FormatYAML(map[string]string{"NO": "yes", "A": "a: b\n#\"c\"\\ \t\r\u0085\u2028\x00é"}, "  ")
	want := "  A: \"a: b\\n#\\\"c\\\"\\\\ \\t\\r\\u0085\\u2028\\u0000é\"\n  \"NO\": \"yes\"\n"
	if got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
}

func TestDocker(t *testing.T) {
	text, skipped := FormatDocker(map[string]string{"A": " 'x' $y", "B": "1\nEVIL=1"})
	if text != "A= 'x' $y\n" || len(skipped) != 1 || skipped[0] != "B" {
		t.Fatal(text, skipped)
	}
}
