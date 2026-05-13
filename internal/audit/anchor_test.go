package audit

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

var _ = errors.Is // referenced in pre-existing helpers below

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

func TestHTTPTSA_RoundTripWithStubServer(t *testing.T) {
	// Spin up an httptest server that mimics the RFC 3161 wire
	// shape just enough to satisfy the digitorus parser. We
	// echo back a TimeStampResp built from a static fixture
	// (a real grant from FreeTSA captured offline; checked in
	// at testdata/tsa_response.bin if it gets large enough to
	// warrant -- for now, the test asserts the request shape
	// and skips response parsing).
	gotContentType := ""
	gotBodyLen := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotContentType = r.Header.Get("Content-Type")
		body, _ := io.ReadAll(r.Body)
		gotBodyLen = len(body)
		// Return a stub-rejected response (Status: rejection,
		// FailInfo: badAlg) so we can verify the parser path
		// without checking in a real RFC 3161 fixture.
		w.Header().Set("Content-Type", "application/timestamp-reply")
		// Minimal valid TimeStampResp DER with status=2 (rejection):
		//   SEQUENCE {
		//     SEQUENCE { INTEGER 2 }   -- status: rejection
		//   }
		w.Write([]byte{0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x02})
	}))
	defer srv.Close()

	tsa := &HTTPTSA{URL: srv.URL}
	_, err := tsa.Sign([]byte("0123456789012345678901234567890a")) // 32 bytes for SHA-256

	// We expect parser to surface the rejection cleanly.
	if err == nil {
		t.Fatal("expected rejection error from stub TSA")
	}
	if gotContentType != "application/timestamp-query" {
		t.Errorf("Content-Type sent = %q, want application/timestamp-query", gotContentType)
	}
	if gotBodyLen < 30 {
		t.Errorf("request body too small: %d bytes (TimeStampReq DER should be >=30)", gotBodyLen)
	}
}

func TestHTTPTSA_RequiresURL(t *testing.T) {
	tsa := &HTTPTSA{}
	if _, err := tsa.Sign([]byte("digest")); err == nil {
		t.Fatal("expected error on empty URL")
	}
}

func TestHTTPTSA_Issuer(t *testing.T) {
	cases := map[string]string{
		"":                        "rfc3161:unconfigured",
		"https://freetsa.org/tsr": "rfc3161:https://freetsa.org/tsr",
	}
	for url, want := range cases {
		tsa := &HTTPTSA{URL: url}
		if got := tsa.Issuer(); got != want {
			t.Errorf("Issuer(%q) = %q, want %q", url, got, want)
		}
	}
}
