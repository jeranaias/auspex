package evidence

import (
	"bytes"
	"errors"
	"testing"
)

func fixedKey() []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i + 0x40)
	}
	return k
}

func TestEncryptDecrypt_RoundTrip(t *testing.T) {
	plaintext := []byte("synthetic_recon found 3 open ports on 198.51.100.42")
	key := fixedKey()

	blob, nonceHex, err := Encrypt(plaintext, key)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if nonceHex == "" {
		t.Error("expected nonceHex to be populated")
	}
	if bytes.Contains(blob, plaintext) {
		t.Error("ciphertext appears to contain plaintext bytes — encryption is broken")
	}
	pt, err := Decrypt(blob, key)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(pt, plaintext) {
		t.Fatalf("plaintext mismatch: got %q, want %q", pt, plaintext)
	}
}

func TestEncrypt_NonceUniquenessAcrossCalls(t *testing.T) {
	key := fixedKey()
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		_, nonceHex, err := Encrypt([]byte("same plaintext"), key)
		if err != nil {
			t.Fatalf("Encrypt %d: %v", i, err)
		}
		if seen[nonceHex] {
			t.Fatalf("nonce reuse at iteration %d (%s)", i, nonceHex)
		}
		seen[nonceHex] = true
	}
}

func TestEncrypt_RejectsWrongKeyLength(t *testing.T) {
	for _, n := range []int{0, 16, 31, 33, 64} {
		key := make([]byte, n)
		if _, _, err := Encrypt([]byte("x"), key); !errors.Is(err, ErrKeyLength) {
			t.Errorf("Encrypt with %d-byte key: expected ErrKeyLength, got %v", n, err)
		}
	}
}

func TestDecrypt_DetectsTampering(t *testing.T) {
	key := fixedKey()
	blob, _, err := Encrypt([]byte("auth result: SUCCESS"), key)
	if err != nil {
		t.Fatal(err)
	}
	// Flip a bit somewhere inside the ciphertext (after the nonce).
	tampered := append([]byte(nil), blob...)
	tampered[nonceLength+3] ^= 0x01
	if _, err := Decrypt(tampered, key); err == nil {
		t.Fatal("Decrypt should fail on tampered ciphertext")
	}
}

func TestDecrypt_DetectsWrongKey(t *testing.T) {
	blob, _, err := Encrypt([]byte("payload"), fixedKey())
	if err != nil {
		t.Fatal(err)
	}
	otherKey := make([]byte, 32)
	for i := range otherKey {
		otherKey[i] = byte(i + 0x80)
	}
	if _, err := Decrypt(blob, otherKey); err == nil {
		t.Fatal("Decrypt should fail with wrong key")
	}
}

func TestDecrypt_RejectsTooShortBlob(t *testing.T) {
	key := fixedKey()
	if _, err := Decrypt([]byte{}, key); !errors.Is(err, ErrNonceMissing) {
		t.Errorf("empty blob: expected ErrNonceMissing, got %v", err)
	}
	short := make([]byte, nonceLength) // exactly nonce-length, no ciphertext
	if _, err := Decrypt(short, key); !errors.Is(err, ErrCiphertextEmpty) {
		t.Errorf("nonce-only blob: expected ErrCiphertextEmpty, got %v", err)
	}
}
