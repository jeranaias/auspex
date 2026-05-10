package audit

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestFileTSA_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	priv := filepath.Join(dir, "tsa.priv.pem")
	pub := filepath.Join(dir, "tsa.pub.pem")
	if err := GenerateFileTSAKey(priv, pub); err != nil {
		t.Fatalf("GenerateFileTSAKey: %v", err)
	}

	tsa, err := NewFileTSA(priv, "file:test")
	if err != nil {
		t.Fatalf("NewFileTSA: %v", err)
	}

	digest := []byte("0123456789abcdef0123456789abcdef")
	token, err := tsa.Sign(digest)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	pubKey, err := LoadFileTSAPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	ts, gotDigest, err := VerifyFileTSAToken(token, pubKey)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if string(gotDigest) != string(digest) {
		t.Errorf("digest mismatch")
	}
	if time.Since(ts) > time.Minute {
		t.Errorf("timestamp too old: %s", ts)
	}
}

func TestFileTSA_TamperedTokenFailsVerify(t *testing.T) {
	dir := t.TempDir()
	priv := filepath.Join(dir, "tsa.priv.pem")
	pub := filepath.Join(dir, "tsa.pub.pem")
	if err := GenerateFileTSAKey(priv, pub); err != nil {
		t.Fatal(err)
	}
	tsa, _ := NewFileTSA(priv, "file:test")
	pubKey, _ := LoadFileTSAPublicKey(pub)

	token, _ := tsa.Sign([]byte("digest-bytes"))
	// Mutate one byte inside the digest hex line.
	for i, c := range token {
		if c == '6' { // any digit
			token[i] = '7'
			break
		}
	}
	if _, _, err := VerifyFileTSAToken(token, pubKey); err == nil {
		t.Fatal("expected tamper detection")
	}
}

func TestWriter_AnchorAppendsTSAEntry(t *testing.T) {
	dir := t.TempDir()
	chainPath := filepath.Join(dir, "chain.jsonl")
	priv := filepath.Join(dir, "tsa.priv.pem")
	pub := filepath.Join(dir, "tsa.pub.pem")
	if err := GenerateFileTSAKey(priv, pub); err != nil {
		t.Fatal(err)
	}
	tsa, err := NewFileTSA(priv, "file:test")
	if err != nil {
		t.Fatal(err)
	}

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	w, err := NewWriter(chainPath, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(Entry{
		EngagementID: "ENG-1",
		Kind:         KindStateTransition,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(Entry{
		EngagementID: "ENG-1",
		Kind:         KindCheckResult,
	}); err != nil {
		t.Fatal(err)
	}
	headBefore := w.Head()

	anchored, err := w.Anchor(tsa)
	if err != nil {
		t.Fatalf("Anchor: %v", err)
	}
	if anchored.Kind != KindTSAAnchor {
		t.Errorf("Kind = %s, want %s", anchored.Kind, KindTSAAnchor)
	}
	if anchored.Detail["head_digest"] != headBefore {
		t.Errorf("anchor head_digest = %v, want %s", anchored.Detail["head_digest"], headBefore)
	}
	if anchored.Detail["tsa_issuer"] != "file:test" {
		t.Errorf("anchor tsa_issuer = %v, want file:test", anchored.Detail["tsa_issuer"])
	}

	// Chain still verifies under the same HMAC key.
	res, err := Verify(chainPath, key)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Valid {
		t.Fatalf("chain invalid after anchor: %+v", res.FirstFailure)
	}
}

func TestWriter_AnchorRejectsEmptyChain(t *testing.T) {
	dir := t.TempDir()
	chainPath := filepath.Join(dir, "chain.jsonl")
	priv := filepath.Join(dir, "tsa.priv.pem")
	pub := filepath.Join(dir, "tsa.pub.pem")
	_ = GenerateFileTSAKey(priv, pub)
	tsa, _ := NewFileTSA(priv, "file:test")

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	w, _ := NewWriter(chainPath, key)
	if _, err := w.Anchor(tsa); err == nil {
		t.Fatal("expected error on empty chain anchor")
	}
}

func TestHTTPTSA_NotImplementedYet(t *testing.T) {
	tsa := &HTTPTSA{URL: "https://freetsa.org/tsr"}
	if _, err := tsa.Sign([]byte("digest")); !errors.Is(err, ErrHTTPTSANotImplemented) {
		t.Errorf("expected ErrHTTPTSANotImplemented, got %v", err)
	}
}
