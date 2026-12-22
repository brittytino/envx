package cli

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/brittytino/envx/internal/dotenv"
)

// ---------- writing files ----------

// writeInside writes a file below root and never anywhere else: links in the repository that point out of it are
// refused, because a pull request can add them.
func writeInside(root, rel string, data []byte, mode fs.FileMode) error {
	r, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer r.Close()
	if dir := filepath.Dir(rel); dir != "." {
		if err := r.MkdirAll(dir, 0o755); err != nil {
			if _, e := r.Stat(dir); e != nil { // before Go 1.27, MkdirAll only says "file exists" about a link that leads out
				err = e
			}
			return outside(rel, err)
		}
	}
	st, err := r.Lstat(rel)
	switch {
	case err == nil && !st.Mode().IsRegular(): // a link that stays inside the repository is somebody's intention
		f, err := r.OpenFile(rel, os.O_WRONLY|os.O_TRUNC, mode)
		if err != nil {
			return outside(rel, err)
		}
		if to, err := f.Stat(); err != nil || !to.Mode().IsRegular() {
			f.Close()
			return fmt.Errorf("%s is not a file", rel)
		}
		f.Chmod(mode)
		_, err = f.Write(data)
		if e := f.Close(); err == nil {
			err = e
		}
		return err
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return outside(rel, err)
	}
	// new content in a new file, so nobody ever reads half of it
	rnd := make([]byte, 6)
	rand.Read(rnd)
	tmp := rel + ".tmp-" + hex.EncodeToString(rnd)
	f, err := r.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return outside(rel, err)
	}
	_, err = f.Write(data)
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = r.Rename(tmp, rel)
	}
	if err != nil {
		r.Remove(tmp)
	}
	return err
}

func outside(rel string, err error) error {
	if strings.Contains(err.Error(), "escapes") {
		return fmt.Errorf("%s leads out of this repository through a link, so it isn't written. Remove the link, or name another file with -o", rel)
	}
	return err
}

// writeSecrets writes variables to a file that only its owner can read. Paths inside the repository get
// writeInside's protection; anything else was named by the person at the keyboard.
func writeSecrets(root, path string, data []byte) {
	abs, err := filepath.Abs(path)
	check(err)
	if rel, ok := below(root, abs); ok {
		check(writeInside(root, rel, data, 0o600))
	} else {
		st, err := os.Stat(abs)
		check(os.WriteFile(abs, data, 0o600))
		if err == nil && st.Mode().IsRegular() {
			os.Chmod(abs, 0o600) // an existing file keeps its old mode
		}
	}
	warnIfCommitted(path)
}

// below returns abs relative to root if it is inside. Both are resolved first: /tmp may be a link to /private/tmp.
func below(root, abs string) (string, bool) {
	for _, resolve := range []bool{false, true} {
		dir := filepath.Dir(abs)
		if resolve {
			var err error
			if root, err = filepath.EvalSymlinks(root); err != nil {
				return "", false
			}
			if dir, err = filepath.EvalSymlinks(dir); err != nil {
				return "", false
			}
		}
		if rel, err := filepath.Rel(root, filepath.Join(dir, filepath.Base(abs))); err == nil && filepath.IsLocal(rel) {
			return rel, true
		}
	}
	return "", false
}

func git(dir string, args ...string) *exec.Cmd {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	return cmd
}

// ignored tells whether git leaves a file alone. Outside a repository, and without git, there is nothing to fear.
func ignored(path string) bool {
	err := git(filepath.Dir(path), "check-ignore", "-q", "--", filepath.Base(path)).Run()
	var ee *exec.ExitError
	return !(errors.As(err, &ee) && ee.ExitCode() == 1)
}

func warnIfCommitted(path string) {
	if st, err := os.Lstat(path); err == nil && st.Mode().IsRegular() && !ignored(path) {
		note("%s is not in .gitignore. Add `%s` to it so that secrets are never committed", path, filepath.Base(path))
	}
}

// readEnv reads a .env file into a map. Its errors never contain values.
func readEnv(path string) (map[string]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pairs, err := dotenv.Parse(string(b))
	if err != nil {
		return nil, fmt.Errorf("%s, %v", path, err)
	}
	m := map[string]string{}
	for _, kv := range pairs {
		m[kv.Key] = kv.Value
	}
	return m, nil
}
