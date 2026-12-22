package vault

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/brittytino/envx/internal/fsx"
)

// Origin says where a master key was found.
type Origin struct {
	Env  string // environment variable, or
	File string // path of the key file
	Next bool   // waiting to replace the current key: the key of a rotation
}

func (o Origin) String() string {
	if o.Env != "" {
		return o.Env
	}
	return o.File
}

// Source is "environment" or "file".
func (o Origin) Source() string {
	if o.Env != "" {
		return "environment"
	}
	return "file"
}

const (
	EnvKey  = "ENVX_MASTER_KEY"
	EnvNext = "ENVX_MASTER_KEY_NEW" // the key to change to, for installations that keep it in the environment
	EnvOld  = "ENVX_MASTER_KEY_OLD" // an earlier key, for opening an old backup

	fileName = "master.key"
)

// File is where the key lives when it isn't given in the environment.
func File(dataDir string) string { return filepath.Join(dataDir, fileName) }

func nextFile(dataDir string) string    { return File(dataDir) + ".new" }
func oldFile(dataDir, id string) string { return File(dataDir) + ".old-" + id }

func decode(s string) ([]byte, bool) {
	k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	return k, err == nil && len(k) == 32
}

func fromEnv(name string, next bool) (*Vault, error) {
	s := strings.TrimSpace(os.Getenv(name))
	if s == "" {
		return nil, nil
	}
	k, ok := decode(s)
	if !ok {
		return nil, fmt.Errorf("%s must be 32 random bytes, base64-encoded (make one with: envx keygen)", name)
	}
	return newVault(k, Origin{Env: name, Next: next}), nil
}

// fromFile returns nil when the file doesn't exist. Any other trouble is an error: a key that can't be read right
// now must never be taken for one that was never there.
func fromFile(path string, next bool) (*Vault, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("can't read the master key: %w", err)
	}
	k, ok := decode(string(b))
	if !ok {
		return nil, fmt.Errorf("%s doesn't hold a complete master key. Put the right one back from your copy. If this is a new installation without any data, delete the file and start again", path)
	}
	return newVault(k, Origin{File: path, Next: next}), nil
}

// Find returns the keys this installation could be using, the most likely one first. There can be two while a
// rotation is under way. An empty list means there is no key at all.
func Find(dataDir string) ([]*Vault, error) {
	cur, err := fromEnv(EnvKey, false)
	if err != nil {
		return nil, err
	}
	var next *Vault
	if cur == nil {
		if cur, err = fromFile(File(dataDir), false); err != nil {
			return nil, err
		}
		next, _ = fromFile(nextFile(dataDir), true) // an incomplete file was never used for anything
	}
	envNext, err := fromEnv(EnvNext, true)
	if err != nil {
		return nil, err
	}
	var out []*Vault
	for _, v := range []*Vault{cur, next, envNext} {
		if v != nil {
			out = append(out, v)
		}
	}
	return out, nil
}

// Older returns keys that were replaced earlier. Backups from that time still need them.
func Older(dataDir string) []*Vault {
	var out []*Vault
	if v, _ := fromEnv(EnvOld, false); v != nil {
		out = append(out, v)
	}
	files, _ := filepath.Glob(filepath.Join(globEscape(dataDir), fileName+".old-*"))
	for _, f := range files {
		if v, _ := fromFile(f, false); v != nil {
			out = append(out, v)
		}
	}
	return out
}

func globEscape(s string) string {
	if filepath.Separator == '\\' { // there is no escaping on Windows, and these can't be part of a name there except [
		return s
	}
	return strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`).Replace(s)
}

// Create makes the key file of a new installation. It never overwrites one.
func Create(dataDir string) (*Vault, error) { return writeKey(File(dataDir), false) }

func writeKey(path string, next bool) (*Vault, error) {
	s := GenerateKey()
	if err := fsx.WriteNew(path, []byte(s+"\n")); err != nil {
		return nil, fmt.Errorf("can't create the master key: %w", err)
	}
	k, _ := decode(s)
	return newVault(k, Origin{File: path, Next: next}), nil
}

// Next prepares the key a rotation changes to: the one in ENVX_MASTER_KEY_NEW or, where the key is a file, a new
// file beside it. That file stays there until Promote, so a crash in between loses nothing.
func Next(dataDir string, cur *Vault) (*Vault, error) {
	v, err := fromEnv(EnvNext, true)
	if err != nil {
		return nil, err
	}
	if v != nil {
		if v.id == cur.id {
			return nil, fmt.Errorf("%s is the key that is already in use. Make a new one with: envx keygen", EnvNext)
		}
		return v, nil
	}
	if cur.Origin.Env != "" {
		return nil, fmt.Errorf("this installation gets its master key from %s. Make a new one with `envx keygen`, keep it safe, and run this again with %s set to it as well", cur.Origin.Env, EnvNext)
	}
	path := nextFile(dataDir)
	if v, err := fromFile(path, true); err == nil && v != nil {
		return v, nil // left by an attempt that stopped before it changed anything
	} else if err != nil {
		if err := os.Remove(path); err != nil { // incomplete, so nothing was ever encrypted with it
			return nil, err
		}
	}
	return writeKey(path, true)
}

// Promote makes v, a key from Next that the database already uses, the installation's key. The old key file is
// kept under another name because older backups need it. It can be repeated after a crash.
func Promote(dataDir string, v *Vault) (kept string, err error) {
	if v.Origin.File == "" {
		return "", nil // whoever runs the server changes the environment
	}
	path := File(dataDir)
	if old, err := fromFile(path, false); err != nil {
		return "", err
	} else if old != nil && old.id != v.id {
		if kept, err = keep(dataDir, old); err != nil {
			return "", err
		}
	}
	if err := os.Rename(v.Origin.File, path); err != nil {
		return kept, err
	}
	v.Origin = Origin{File: path}
	return kept, fsx.SyncDir(dataDir)
}

// Retire puts the key file aside after a change to a key from the environment, so that it can't be mistaken for
// the current one.
func Retire(dataDir string) (kept string, err error) {
	old, err := fromFile(File(dataDir), false)
	if err != nil || old == nil {
		return "", err
	}
	if kept, err = keep(dataDir, old); err != nil {
		return "", err
	}
	return kept, os.Remove(File(dataDir))
}

func keep(dataDir string, old *Vault) (string, error) {
	path := oldFile(dataDir, old.id)
	err := fsx.WriteNew(path, []byte(base64.StdEncoding.EncodeToString(old.master)+"\n"))
	if errors.Is(err, fs.ErrExist) {
		if v, rerr := fromFile(path, false); rerr == nil && v != nil && v.id == old.id {
			err = nil // from an earlier try
		}
	}
	return path, err
}

// InFile returns the key in the key file even when the environment has another one, to explain a mix-up.
func InFile(dataDir string) *Vault {
	v, _ := fromFile(File(dataDir), false)
	return v
}
