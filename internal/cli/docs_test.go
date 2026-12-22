package cli

import (
	"os"
	"testing"
)

// docs/CLI.md is made from the commands themselves. After a change: ENVX_UPDATE_DOCS=1 go test ./internal/cli -run TestDocs
func TestDocs(t *testing.T) {
	const file = "../../docs/CLI.md"
	want := markdown()
	if os.Getenv("ENVX_UPDATE_DOCS") == "1" {
		if err := os.WriteFile(file, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if b, _ := os.ReadFile(file); string(b) != want {
		t.Fatal("docs/CLI.md is out of date, see the comment above")
	}
}
