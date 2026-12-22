// Package vault implements envelope encryption: values are sealed with a
// per-project data key (DEK) which is itself wrapped by a master key.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type Vault struct{ master []byte }

// Load reads the master key from ENVX_MASTER_KEY (base64, 32 bytes) or from
// <dataDir>/master.key, generating the file on first run.
func Load(dataDir string) (*Vault, error) {
	if s := strings.TrimSpace(os.Getenv("ENVX_MASTER_KEY")); s != "" {
		k, err := base64.StdEncoding.DecodeString(s)
		if err != nil || len(k) != 32 {
			return nil, errors.New("ENVX_MASTER_KEY must be 32 random bytes, base64-encoded (generate with: envx keygen)")
		}
		return &Vault{master: k}, nil
	}
	path := filepath.Join(dataDir, "master.key")
	if b, err := os.ReadFile(path); err == nil {
		k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(k) != 32 {
			return nil, fmt.Errorf("%s is corrupt", path)
		}
		return &Vault{master: k}, nil
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(k)+"\n"), 0o600); err != nil {
		return nil, err
	}
	return &Vault{master: k}, nil
}

// GenerateKey returns a fresh base64 master key.
func GenerateKey() string {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	return base64.StdEncoding.EncodeToString(k)
}

// NewDEK returns a fresh data key and its wrapped form.
func (v *Vault) NewDEK() (plain, wrapped []byte, err error) {
	plain = make([]byte, 32)
	if _, err = rand.Read(plain); err != nil {
		return
	}
	wrapped, err = Seal(v.master, plain, []byte("envx-dek"))
	return
}

func (v *Vault) UnwrapDEK(wrapped []byte) ([]byte, error) {
	return Open(v.master, wrapped, []byte("envx-dek"))
}

// SealMaster / OpenMaster protect instance-level data that belongs to no project (e.g. 2FA secrets).
func (v *Vault) SealMaster(pt []byte, aad string) ([]byte, error) {
	return Seal(v.master, pt, []byte("envx-instance|"+aad))
}
func (v *Vault) OpenMaster(blob []byte, aad string) ([]byte, error) {
	return Open(v.master, blob, []byte("envx-instance|"+aad))
}

// Seal encrypts with AES-256-GCM. Output is nonce||ciphertext.
func Seal(key, plaintext, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, aad), nil
}

func Open(key, blob, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(blob) < gcm.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}
	return gcm.Open(nil, blob[:gcm.NonceSize()], blob[gcm.NonceSize():], aad)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}
