package dotenv

import "testing"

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
