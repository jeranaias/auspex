package policy

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fixedKeypair returns a deterministic Ed25519 keypair derived from a fixed seed.
// Used for reproducible test signatures.
func fixedKeypair() (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return priv.Public().(ed25519.PublicKey), priv
}

func compileFixture(t *testing.T) *SignetPolicy {
	t.Helper()
	doc, err := ParseFile("testdata/valid/acme-external.yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	compiled, err := Compile(doc, DefaultCompileOptions())
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return compiled
}

func TestSignVerify_RoundTrip(t *testing.T) {
	pub, priv := fixedKeypair()
	p := compileFixture(t)

	if err := Sign(p, priv, SignOptions{
		SignedBy: "user-jmorgan",
		SignedAt: time.Date(2026, 5, 8, 12, 0, 0, 0, time.UTC),
	}); err != nil {
		t.Fatalf("sign: %v", err)
	}

	if p.Signature == "" {
		t.Fatal("signature not populated")
	}
	if p.SignedBy != "user-jmorgan" {
		t.Errorf("signed_by: got %q", p.SignedBy)
	}
	if !strings.HasPrefix(p.Signature, "ed25519:") {
		t.Errorf("signature missing ed25519: prefix: %s", p.Signature)
	}

	if err := Verify(p, pub); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestSign_DeterministicGivenSameInputs(t *testing.T) {
	_, priv := fixedKeypair()
	at := time.Date(2026, 5, 8, 12, 0, 0, 0, time.UTC)

	p1 := compileFixture(t)
	if err := Sign(p1, priv, SignOptions{SignedBy: "user-jmorgan", SignedAt: at}); err != nil {
		t.Fatal(err)
	}

	p2 := compileFixture(t)
	if err := Sign(p2, priv, SignOptions{SignedBy: "user-jmorgan", SignedAt: at}); err != nil {
		t.Fatal(err)
	}

	if p1.Signature != p2.Signature {
		t.Errorf("Ed25519 signatures should be deterministic for identical inputs:\n%s\n%s",
			p1.Signature, p2.Signature)
	}
}

func TestVerify_TamperedFails(t *testing.T) {
	pub, priv := fixedKeypair()
	p := compileFixture(t)

	if err := Sign(p, priv, SignOptions{SignedBy: "user-jmorgan"}); err != nil {
		t.Fatal(err)
	}

	// Tamper with engagement ID
	p.EngagementID = "eng-2026-0517-tampered"

	err := Verify(p, pub)
	if !errors.Is(err, ErrSignatureMismatch) {
		t.Errorf("expected ErrSignatureMismatch, got %v", err)
	}
}

func TestVerify_WrongKeyFails(t *testing.T) {
	_, priv := fixedKeypair()
	p := compileFixture(t)

	if err := Sign(p, priv, SignOptions{SignedBy: "user-jmorgan"}); err != nil {
		t.Fatal(err)
	}

	// Different key
	wrongPub, _, _ := ed25519.GenerateKey(nil)
	err := Verify(p, wrongPub)
	if !errors.Is(err, ErrSignatureMismatch) {
		t.Errorf("expected ErrSignatureMismatch with wrong key, got %v", err)
	}
}

func TestVerify_NoSignatureFails(t *testing.T) {
	pub, _ := fixedKeypair()
	p := compileFixture(t)

	err := Verify(p, pub)
	if !errors.Is(err, ErrNotSigned) {
		t.Errorf("expected ErrNotSigned, got %v", err)
	}
}

func TestSign_AlreadySignedRefused(t *testing.T) {
	_, priv := fixedKeypair()
	p := compileFixture(t)

	_ = Sign(p, priv, SignOptions{SignedBy: "user-jmorgan"})

	err := Sign(p, priv, SignOptions{SignedBy: "user-other"})
	if !errors.Is(err, ErrAlreadySigned) {
		t.Errorf("expected ErrAlreadySigned, got %v", err)
	}
}

func TestSign_AllowResign(t *testing.T) {
	_, priv := fixedKeypair()
	p := compileFixture(t)

	_ = Sign(p, priv, SignOptions{SignedBy: "user-jmorgan"})

	if err := Sign(p, priv, SignOptions{
		SignedBy:    "user-msmith",
		AllowResign: true,
	}); err != nil {
		t.Errorf("AllowResign: %v", err)
	}
	if p.SignedBy != "user-msmith" {
		t.Errorf("signed_by: got %q, want user-msmith", p.SignedBy)
	}
}

func TestSign_RequiresSignedBy(t *testing.T) {
	_, priv := fixedKeypair()
	p := compileFixture(t)

	if err := Sign(p, priv, SignOptions{SignedBy: ""}); err == nil {
		t.Fatal("expected error for empty SignedBy")
	}
}

func TestKeypair_FileRoundTrip(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "priv.pem")
	pubPath := filepath.Join(dir, "pub.pem")

	pub, priv, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}

	if err := SavePrivateKey(privPath, priv, false); err != nil {
		t.Fatalf("SavePrivateKey: %v", err)
	}
	if err := SavePublicKey(pubPath, pub, false); err != nil {
		t.Fatalf("SavePublicKey: %v", err)
	}

	gotPriv, err := LoadPrivateKey(privPath)
	if err != nil {
		t.Fatalf("LoadPrivateKey: %v", err)
	}
	gotPub, err := LoadPublicKey(pubPath)
	if err != nil {
		t.Fatalf("LoadPublicKey: %v", err)
	}

	if !priv.Equal(gotPriv) {
		t.Error("private key did not round-trip")
	}
	if !pub.Equal(gotPub) {
		t.Error("public key did not round-trip")
	}
}

func TestSavePrivateKey_RefusesOverwrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "priv.pem")
	_, priv, _ := GenerateKeypair()

	if err := SavePrivateKey(path, priv, false); err != nil {
		t.Fatal(err)
	}
	err := SavePrivateKey(path, priv, false)
	if err == nil {
		t.Fatal("expected error on overwrite without force")
	}
	// With force, should succeed
	if err := SavePrivateKey(path, priv, true); err != nil {
		t.Errorf("force=true should overwrite: %v", err)
	}
}

func TestPrivateKey_FileMode0600(t *testing.T) {
	if isWindows() {
		t.Skip("file modes are not POSIX on Windows")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "priv.pem")
	_, priv, _ := GenerateKeypair()
	if err := SavePrivateKey(path, priv, false); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("private key mode: got %v, want 0600", info.Mode().Perm())
	}
}

func isWindows() bool {
	return os.PathSeparator == '\\' && string(os.PathListSeparator) == ";"
}

func TestBase64URL_RoundTrip(t *testing.T) {
	cases := [][]byte{
		nil,
		{},
		{0x01},
		{0x01, 0x02},
		{0x01, 0x02, 0x03},
		{0x01, 0x02, 0x03, 0x04},
		make([]byte, 64), // ed25519 signature size
	}
	for _, c := range cases {
		enc := base64URLEncode(c)
		dec, err := base64URLDecode(enc)
		if err != nil {
			t.Errorf("decode %q: %v", enc, err)
			continue
		}
		if string(dec) != string(c) {
			t.Errorf("round-trip mismatch: %x → %q → %x", c, enc, dec)
		}
	}
}
