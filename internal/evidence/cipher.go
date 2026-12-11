package evidence

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

// AlgoAESGCM is the canonical algorithm string recorded in evidence
// manifests. Choosing AES-GCM (not ChaCha20-Poly1305) is deliberate:
// AES-NI is universal on every federal hardware target we'll meet,
// and the Go crypto/aes implementation is constant-time on those
// chips. AES-256-GCM also matches the NIST 800-53 SC-28 recommendation
// for symmetric encryption of federal data at rest.
const AlgoAESGCM = "AES-256-GCM"

// nonceLength is GCM's standard 96-bit nonce size.
const nonceLength = 12

// Errors returned by the cipher.
var (
	ErrKeyLength       = errors.New("evidence cipher: key must be 32 bytes (AES-256)")
	ErrNonceMissing    = errors.New("evidence cipher: blob shorter than nonce")
	ErrCiphertextEmpty = errors.New("evidence cipher: ciphertext empty after nonce")
)

// Encrypt seals plaintext under a fresh random nonce and returns
// nonce || ciphertext (the on-disk encoding). The caller persists
// the returned blob; Decrypt reverses the operation.
//
// The on-disk layout — nonce concatenated with ciphertext — is the
// simplest format that lets a verifier read the file without an
// out-of-band index. The manifest records the nonce in hex so an
// investigator with cleartext expectations can confirm the cipher
// without parsing the binary file.
func Encrypt(plaintext, key []byte) (blob []byte, nonceHex string, err error) {
	if len(key) != 32 {
		return nil, "", ErrKeyLength
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, "", fmt.Errorf("aes.NewCipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, "", fmt.Errorf("cipher.NewGCM: %w", err)
	}
	nonce := make([]byte, nonceLength)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, "", fmt.Errorf("nonce: %w", err)
	}
	ct := gcm.Seal(nil, nonce, plaintext, nil)
	out := make([]byte, 0, len(nonce)+len(ct))
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, hex.EncodeToString(nonce), nil
}

// Decrypt opens a nonce||ciphertext blob produced by Encrypt and
// returns the plaintext.
//
// AEAD failure (modified ciphertext, wrong key, wrong nonce) returns
// an authentication error from the GCM layer; the caller should
// surface it as integrity failure (the bundle has been tampered with
// or the wrong key was supplied), not as a usability error.
func Decrypt(blob, key []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, ErrKeyLength
	}
	if len(blob) < nonceLength {
		return nil, ErrNonceMissing
	}
	if len(blob) == nonceLength {
		return nil, ErrCiphertextEmpty
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes.NewCipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("cipher.NewGCM: %w", err)
	}
	nonce, ct := blob[:nonceLength], blob[nonceLength:]
	pt, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, fmt.Errorf("aead open: %w", err)
	}
	return pt, nil
}
