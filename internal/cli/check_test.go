package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func (w *world) set(env, svc string, kv map[string]string) {
	w.t.Helper()
	w.api(w.token(), "PUT", "/api/orgs/team/projects/shop/secrets", map[string]any{"env": env, "service": svc, "set": kv})
}

func (w *world) git(args ...string) {
	w.t.Helper()
	if out, err := git(w.repo, append([]string{"-c", "user.name=t", "-c", "user.email=t@x.io"}, args...)...).CombinedOutput(); err != nil {
		w.t.Fatalf("git %v: %s", args, out)
	}
}

func TestUsedNames(t *testing.T) {
	for text, want := range map[string]string{
		"const a = process.env.API_URL;":                          "API_URL",
		"process.env['A1'] + import.meta.env.VITE_X":              "A1 VITE_X",
		"const { DB, KEY: k, OPT = 'x' } = process.env":           "DB KEY",
		"process.env.A || 'b'; process.env.B ?? c":                "",
		"process.env.NODE_ENV; process.env.VERCEL_URL":            "",
		`os.environ["A"]; os.environ.get('B'); os.getenv("C")`:    "A B C",
		`os.getenv("C", "x")`:                                     "",
		`os.Getenv("DB"); v, ok := os.LookupEnv("E")`:             "DB E",
		`ENV["A"]; ENV.fetch('B')`:                                "A B",
		`System.getenv("J"); env::var("R"); env('LARAVEL')`:       "J LARAVEL R",
		`url = env("DATABASE_URL")`:                               "DATABASE_URL",
		`Deno.env.get("D"); $_ENV['P']; System.fetch_env!("EX")`:  "D EX P",
		`GetEnvironmentVariable("CS"); myprocess.environment.XYZ`: "CS",
	} {
		if got := strings.Join(mapKeys(usedNames(text)), " "); got != want {
			t.Errorf("%s: %q, want %q", text, got, want)
		}
	}
}

func TestCheck(t *testing.T) {
	w := newWorld(t)
	w.set("dev", "", map[string]string{"DB": "x", "PORT_NO": "abc"})
	w.set("dev", "api", map[string]string{"API_KEY": "k"})
	w.write("apps/api/main.go", "package main\n\nvar a = os.Getenv(\"DB\") + os.Getenv(\"API_KEY\") + os.Getenv(\"FORGOTTEN\")\n")
	w.write("apps/api/main_test.go", `os.Getenv("ONLY_IN_TESTS")`)
	w.write("lib/a.ts", "process.env.API_KEY; process.env.NOWHERE")
	has(t, w.ok("check", "-e", "dev"), "unknown  dev · api: FORGOTTEN is read in apps/api/main.go:3", "unknown  dev · shared: NOWHERE")
	hasNot(t, w.ok("check"), "ONLY_IN_TESTS", "API_KEY")
	w.bad("", "check", "--strict")
	w.ok("check", "--strict", "--ignore", "FORG*, NOWHERE")

	has(t, w.ok("require", "STRIPE", "--in", "main", "--about", "Payments"), "Saved the rule for STRIPE")
	w.ok("require", "PORT_NO", "--kind", "number", "--in", "dev")
	w.ok("require", "PORT_NO", "--about", "where it listens") // the rest stays
	has(t, w.ok("require"), "STRIPE", "main", "Payments", "number", "where it listens")
	if r := w.runIn("", "", "check", "--no-code"); r.code != 1 || !strings.Contains(r.out, "WRONG    dev · shared: PORT_NO is not a number") {
		t.Fatal(r)
	}
	if r := w.runIn("apps/api", "", "check", "-e", "main"); r.code != 1 || !strings.Contains(r.out, "MISSING  main · api: STRIPE is required") {
		t.Fatal(r)
	}
	if r := w.runIn("", "", "run", "--", "echo", "hi"); r.code != 0 || !strings.Contains(r.err, "PORT_NO has the wrong kind of value") {
		t.Fatal(r)
	}
	if r := w.bad("Nothing was started", "run", "-e", "main", "--strict", "--", "echo", "hi"); strings.Contains(r.out, "hi") {
		t.Fatal(r)
	}
	w.ok("require", "PORT_NO", "STRIPE", "--off")
	has(t, w.ok("require"), "No rules yet")
}

func TestExample(t *testing.T) {
	w := newWorld(t)
	w.set("dev", "", map[string]string{"DB": "postgres://u:hunter22@h/db"})
	w.ok("require", "DB", "--about", "Main database", "--example", "postgres://localhost/shop")
	w.ok("require", "STRIPE", "--in", "main")
	r := w.runIn("", "", "example")
	if r.code != 0 || !strings.Contains(r.err, "!.env.example") {
		t.Fatal(r)
	}
	text := w.read(".env.example")
	has(t, text, "# Main database · required\nDB=", "postgres://localhost/shop", "# required in main\nSTRIPE=\n")
	hasNot(t, text, "hunter22")
	w.ok("example", "--check")
	w.set("dev", "", map[string]string{"NEW": "x"})
	w.bad("out of date", "example", "--check")
	has(t, w.ok("example", "--format", "ts", "--stdout"), "    /** Main database · required */\n    DB: string;\n", "    NEW?: string;\n")
}

func TestMasker(t *testing.T) {
	k := newMasker(map[string]string{
		"API_KEY": "abcdefgh1234", "LONGER_KEY": "abcdefgh1234xyz", "DATABASE_URL": "postgres://u:p%40ss-word@db/x", "LOG": "debug", "PORT": "3000",
		"PEM_KEY": "-----BEGIN KEY-----\nMIIEvQIBADANBgkqhkiG9w0\nshort\n-----END KEY-----", "Q_TOKEN": `quo"te&and=more`,
	})
	in := "key abcdefgh1234 and abcdefgh1234xyz, debug 3000 abcdefgh12 pw p@ss-word p%40ss-word MIIEvQIBADANBgkqhkiG9w0 quo\\\"te&and=more end abcdefg"
	want := "key [API_KEY] and [LONGER_KEY], debug 3000 abcdefgh12 pw [DATABASE_URL] [DATABASE_URL] [PEM_KEY] [Q_TOKEN] end abcdefg"
	for size := 1; size <= len(in); size++ { // wherever the output is cut
		var out bytes.Buffer
		w := &maskWriter{k: k, to: &out}
		for i := 0; i < len(in); i += size {
			w.Write([]byte(in[i:min(len(in), i+size)]))
		}
		w.finish()
		if out.String() != want {
			t.Fatalf("size %d:\n%s\n%s", size, out.String(), want)
		}
	}
}

func TestMaskerForms(t *testing.T) {
	mask := func(name, value, in string) string {
		var out bytes.Buffer
		newMasker(map[string]string{name: value}).apply(&out, []byte(in), true)
		return out.String()
	}
	for _, x := range [][4]string{
		{"DB_PASSWORD", "hunter2", "pw=hunter2", "pw=[DB_PASSWORD]"},
		{"DATABASE_URL", "postgres://app:p#ss/W0rd!x9@db/x", "p#ss/W0rd!x9", "[DATABASE_URL]"},
		{"DATABASE_URL", "postgres://app:p@ssW0rd9@db/x", "p@ssW0rd9", "[DATABASE_URL]"},
		{"DATABASE_URL", "postgres://app:s3cretX9@db/x?mail=a@b.c", "s3cretX9", "[DATABASE_URL]"},
		{"DATABASE_URL", "jdbc:postgresql://app:S3cretPw99x@db/x", "S3cretPw99x", "[DATABASE_URL]"},
		{"DATABASE_URL", "//user:passw0rd@host/x", "passw0rd", "[DATABASE_URL]"},
		{"REDIS_URL", "redis://:onlyPw77@h", "onlyPw77", "[REDIS_URL]"},
		{"DATABASE_URL", "postgres://postgres:postgres@localhost/x", "postgres is up", "postgres is up"},
		{"DATA_DIR", "/home/user/project", "/home/user/project/src/a.go:3:", "/home/user/project/src/a.go:3:"},
		{"APP_NAME", "my-cool-application", "my-cool-application", "my-cool-application"},
		{"ORIGINS", "app.example.com,www.example.com", "app.example.com,www.example.com", "app.example.com,www.example.com"},
		{"PUBLIC_ID", "a8Kx93mZq0Lw7", "a8Kx93mZq0Lw7", "a8Kx93mZq0Lw7"},
		{"PRIVATE_KEY_PATH", "/etc/app/key.pem", "/etc/app/key.pem", "/etc/app/key.pem"},
		{"SESSION", "a8Kx93mZq0Lw7", "a8Kx93mZq0Lw7", "[SESSION]"},
		{"API_KEY", "/a8Kx93mZq0Lw7/x+y==", "/a8Kx93mZq0Lw7/x+y==", "[API_KEY]"},
	} {
		if got := mask(x[0], x[1], x[2]); got != x[3] {
			t.Errorf("%s=%s: %q became %q", x[0], x[1], x[2], got)
		}
	}
	if k := newMasker(map[string]string{"PASS": "abc", "USE_TOKEN": "true"}); len(k.short) != 1 || k.short[0] != "PASS" {
		t.Fatal(k.short)
	}
}

func TestRunMask(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	w := newWorld(t)
	w.set("dev", "", map[string]string{"API_KEY": "abcdefgh1234"})
	sh := func(script string, flags ...string) result {
		return w.runIn("", "input", append(append([]string{"run"}, flags...), "--", "sh", "-c", script)...)
	}
	if r := sh("cat; echo $API_KEY; echo $API_KEY >&2; exit 7", "--mask"); r.out != "input[API_KEY]\n" || !strings.Contains(r.err, "[API_KEY]") || r.code != 7 {
		t.Fatal(r)
	}
	if r := sh("echo $API_KEY"); r.out != "abcdefgh1234\n" {
		t.Fatal(r)
	}
	if r := sh("kill -TERM $$", "--mask"); r.code != 143 {
		t.Fatal(r)
	}
	if r := sh("true", "--mask", "--no-mask"); r.code != 0 {
		t.Fatal(r)
	}
	if r := w.runIn("", "", "run", "--mask", "--", "no-such-command"); r.code != 127 {
		t.Fatal(r)
	}
	w.env = append(w.env, "CLAUDECODE=1")
	if r := sh("echo $API_KEY"); r.out != "[API_KEY]\n" || !strings.Contains(r.err, "AI tool") {
		t.Fatal(r)
	}
	if r := sh("echo $API_KEY", "--no-mask"); r.out != "abcdefgh1234\n" {
		t.Fatal(r)
	}
	start := time.Now() // something left in the background doesn't keep envx waiting
	if r := sh("sleep 20 & echo done"); r.out != "done\n" || r.code != 0 || time.Since(start) > 10*time.Second {
		t.Fatal(r, time.Since(start))
	}
	// a signal sent to envx reaches the command
	cmd := w.command("", "", "run", "--mask", "--", "sh", "-c", "trap 'echo bye; exit 3' TERM; echo up; while :; do sleep 0.05; done")
	out := &syncBuffer{}
	cmd.Stdout = out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200 && !strings.Contains(out.String(), "up"); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	cmd.Process.Signal(sigterm)
	cmd.Wait()
	if cmd.ProcessState.ExitCode() != 3 || !strings.Contains(out.String(), "bye") {
		t.Fatal(cmd.ProcessState, out.String())
	}
}

func TestScanStaged(t *testing.T) {
	w := newWorld(t)
	w.set("dev", "", map[string]string{"API_KEY": "zq8Kx2mPv7Lw4Tn"})
	w.write("a.txt", "one\ntwo\n")
	w.git("add", ".")
	w.git("commit", "-qm", "x")
	w.ok("scan", "--staged") // nothing staged
	w.write("a.txt", "one\nkey = zq8Kx2mPv7Lw4Tn\ntwo\n++ b/x zq8Kx2mPv7Lw4Tn\n")
	w.ok("scan", "--staged") // changed, but not part of the commit
	w.git("add", ".")
	r := w.runIn("", "", "scan", "--staged")
	if r.code != 1 || !strings.Contains(r.out, "a.txt:2 ") || !strings.Contains(r.out, "API_KEY (dev)") || !strings.Contains(r.out, "a.txt:4 ") {
		t.Fatal(r)
	}
	hasNot(t, r.out+r.err, "zq8Kx2mPv7Lw4Tn")
	w.write("a.txt", strings.Repeat("x", pieceSize-5)+"zq8Kx2mPv7Lw4Tn"+strings.Repeat("y", 70000)+"\n") // on a border
	w.git("add", ".")
	if r := w.runIn("", "", "scan", "--staged"); r.code != 1 || strings.Count(r.out, "LEAK") != 1 {
		t.Fatal(r)
	}
	w.write("a.txt", "key = zq8Kx2mPv7Lw4Tn # envx:allow\n")
	w.git("add", ".")
	w.ok("scan", "--staged")

	// keys that are known by their form, also without a sign-in or a server
	aws := "AK" + "IAQ3EGTZ7VXK5MNPWR"
	w.write("b.env", "AWS="+aws+"\nX="+"AK"+"IAIOSFODNN7EXAMPLE\n")
	w.git("add", ".")
	out := w.as("").runIn("", "", "scan", "--staged")
	if out.code != 1 || !strings.Contains(out.out, "b.env:1 ") || strings.Contains(out.out, "b.env:2") || !strings.Contains(out.err, "were not compared") {
		t.Fatal(out)
	}
	w.write("b.env", "")
	w.git("add", ".")
	if out := w.as("").runIn("", "", "scan", "--staged"); out.code != 0 { // never in the way of a commit
		t.Fatal(out)
	}

	has(t, w.ok("scan", "--hook"), "From now on")
	has(t, w.ok("scan", "--hook"), "already")
	hook := filepath.Join(w.repo, ".git/hooks/pre-commit")
	if st, err := os.Stat(hook); err != nil || (runtime.GOOS != "windows" && st.Mode()&0o100 == 0) {
		t.Fatal(st, err)
	}
	os.WriteFile(hook, []byte("#!/bin/sh\nmine\n"), 0o755)
	w.bad("Add this line", "scan", "--hook")
	w.git("config", "core.hooksPath", t.TempDir())
	w.bad("other repositories", "scan", "--hook")
}

func TestHookRuns(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	w := newWorld(t)
	w.set("dev", "", map[string]string{"API_KEY": "zq8Kx2mPv7Lw4Tn"})
	w.ok("scan", "--hook")
	bin := t.TempDir()
	if err := os.Symlink(os.Args[0], filepath.Join(bin, "envx")); err != nil {
		t.Fatal(err)
	}
	w.write("a.txt", "zq8Kx2mPv7Lw4Tn\n")
	w.git("add", ".")
	commit := func() ([]byte, error) {
		cmd := exec.Command("git", "-c", "user.name=t", "-c", "user.email=t@x.io", "commit", "-qm", "x")
		cmd.Dir = w.repo
		cmd.Env = []string{"ENVX_TEST_CLI=1", "HOME=" + w.home, "PATH=" + bin + ":" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1"}
		return cmd.CombinedOutput()
	}
	if out, err := commit(); err == nil || !strings.Contains(string(out), "API_KEY (dev)") {
		t.Fatal(string(out), err)
	}
	w.write("a.txt", "fine\n")
	w.git("add", ".")
	if out, err := commit(); err != nil {
		t.Fatal(string(out))
	}
}

func TestScanAI(t *testing.T) {
	w := newWorld(t)
	w.set("dev", "", map[string]string{"API_KEY": "zq8Kx2mPv7Lw4Tn"})
	w.write(".gitignore", ".cursor\n")
	has(t, w.ok("scan", "--ai"), "0 files checked")
	w.write(".cursor/mcp.json", "{\n\"env\": {\"K\": \"zq8Kx2mPv7Lw4Tn\"}}")
	os.MkdirAll(filepath.Join(w.home, ".claude"), 0o755)
	os.WriteFile(filepath.Join(w.home, ".claude/settings.json"), []byte(`{"token": "gh`+`p_16C7e42F292c6912E7710c838347Ae178B4a"}`), 0o600)
	r := w.runIn("", "", "scan", "--ai")
	if r.code != 1 || !strings.Contains(r.out, ".cursor/mcp.json:2") || !strings.Contains(r.out, "~/.claude/settings.json:1") || !strings.Contains(r.out, "a GitHub token") {
		t.Fatal(r)
	}
	hasNot(t, r.out, "zq8Kx2mPv7Lw4Tn", "16C7e42F")
	w.bad("choose one", "scan", "--ai", "--staged")
}
