// Package vault implements envelope encryption: values are sealed with a
// per-project data key (DEK) which is itself wrapped by a master key.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
)

// Vault holds one master key and remembers where it came from.
type Vault struct {
	master []byte
	id     string
	Origin Origin
}

func newVault(master []byte, o Origin) *Vault {
	m := hmac.New(sha256.New, master)
	m.Write([]byte("envx-key-id"))
	return &Vault{master: master, id: hex.EncodeToString(m.Sum(nil)[:5]), Origin: o}
}

// ID tells keys apart without giving anything about them away. It is safe to print and to store.
func (v *Vault) ID() string { return v.id }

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
	wrapped, err = v.WrapDEK(plain)
	return
}

func (v *Vault) WrapDEK(plain []byte) ([]byte, error) {
	return Seal(v.master, plain, []byte("envx-dek"))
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
