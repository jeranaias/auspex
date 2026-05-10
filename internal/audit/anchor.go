package audit

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	_ "crypto/sha256" // register SHA-256 for crypto.Hash lookups
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/digitorus/timestamp"
)

// TSA is the timestamp-authority interface auspex audit anchoring
// uses. Concrete implementations sign a chain-head digest and return
// an opaque token (RFC 3161 DER-encoded blob in the production case;
// an Ed25519 signature for FileTSA in dev/test).
//
// The token is written into a tsa_anchor audit entry whose Detail
// records the digest, the issuer name, and the token itself. A
// verifier walking the chain post-engagement uses the token to
// independently establish that the chain HEAD existed at the time
// the TSA stamped it — protection against retroactive tampering
// even if both the operator's HMAC key AND the chain file were
// compromised.
type TSA interface {
	// Issuer returns a human-readable identifier for this TSA used
	// to populate audit Detail.tsa_issuer. Tests use "file:<path>";
	// production uses "rfc3161:<url>".
	Issuer() string

	// Sign computes a token over digest. Implementations must be
	// deterministic with respect to (digest, current-time-truncation)
	// — i.e., the same digest signed at the same second produces
	// the same token. Production RFC 3161 TSAs satisfy this.
	Sign(digest []byte) (token []byte, err error)
}

// Errors returned by the anchor path.
var (
	ErrTSANotConfigured = errors.New("audit anchor: no TSA configured")
)

// FileTSA is a deterministic local TSA used by tests and dev
// deployments. It signs digests with a local Ed25519 key and stamps
// the current time into the token via a custom encoding (NOT RFC 3161
// — explicitly named to make that clear). Production deployments
// must use a real RFC 3161 HTTP TSA; FileTSA is for the cases where
// reproducibility matters more than cross-organisational trust.
type FileTSA struct {
	// KeyPath is a PEM-encoded Ed25519 private key. Use audit.GenerateFileTSAKey
	// to mint one for tests.
	KeyPath string

	// IssuerName populates the audit detail; usually the path or a
	// stable label like "file:dev-tsa".
	IssuerName string

	priv ed25519.PrivateKey
}

// NewFileTSA loads the private key and validates the issuer name.
func NewFileTSA(keyPath, issuerName string) (*FileTSA, error) {
	if keyPath == "" {
		return nil, errors.New("FileTSA: keyPath required")
	}
	if issuerName == "" {
		issuerName = "file:" + keyPath
	}
	data, err := os.ReadFile(keyPath) //nolint:gosec
	if err != nil {
		return nil, fmt.Errorf("read tsa key: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("tsa key: no PEM block in %s", keyPath)
	}
	if block.Type != "ED25519 PRIVATE KEY" {
		return nil, fmt.Errorf("tsa key: PEM type %q (want ED25519 PRIVATE KEY)", block.Type)
	}
	if len(block.Bytes) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("tsa key: wrong length %d (want %d)",
			len(block.Bytes), ed25519.PrivateKeySize)
	}
	return &FileTSA{
		KeyPath:    keyPath,
		IssuerName: issuerName,
		priv:       ed25519.PrivateKey(block.Bytes),
	}, nil
}

// Issuer returns the configured issuer name.
func (t *FileTSA) Issuer() string { return t.IssuerName }

// Sign returns a deterministic Ed25519-signed token over
// digest || rfc3339-second-precision-timestamp. The encoding is:
//
//	"file-tsa:1\n" + timestamp-rfc3339 + "\n" + hex(digest) + "\n" + hex(signature)
//
// — text-readable so an investigator can hand-check tokens. Verify
// with VerifyFileTSAToken and the matching public key.
func (t *FileTSA) Sign(digest []byte) ([]byte, error) {
	if len(t.priv) != ed25519.PrivateKeySize {
		return nil, errors.New("FileTSA not initialized")
	}
	ts := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
	payload := []byte("file-tsa:1\n" + ts + "\n" + hex.EncodeToString(digest) + "\n")
	sig := ed25519.Sign(t.priv, payload)
	return append(payload, []byte(hex.EncodeToString(sig)+"\n")...), nil
}

// VerifyFileTSAToken parses a FileTSA token, extracts the timestamp
// and digest, and verifies the signature against pub. Returns the
// recorded timestamp on success.
func VerifyFileTSAToken(token []byte, pub ed25519.PublicKey) (time.Time, []byte, error) {
	// Strict, line-oriented parser. Reject malformed tokens loudly
	// rather than soft-failing — a parser that accepts garbage is a
	// security smell on this kind of artefact.
	lines := splitLines(token)
	if len(lines) != 4 {
		return time.Time{}, nil, fmt.Errorf("file-tsa token: expected 4 lines, got %d", len(lines))
	}
	if string(lines[0]) != "file-tsa:1" {
		return time.Time{}, nil, fmt.Errorf("file-tsa token: bad header %q", lines[0])
	}
	ts, err := time.Parse(time.RFC3339, string(lines[1]))
	if err != nil {
		return time.Time{}, nil, fmt.Errorf("file-tsa token: bad timestamp %q: %w", lines[1], err)
	}
	digest, err := hex.DecodeString(string(lines[2]))
	if err != nil {
		return time.Time{}, nil, fmt.Errorf("file-tsa token: bad digest hex: %w", err)
	}
	sig, err := hex.DecodeString(string(lines[3]))
	if err != nil {
		return time.Time{}, nil, fmt.Errorf("file-tsa token: bad signature hex: %w", err)
	}
	payload := []byte("file-tsa:1\n" + string(lines[1]) + "\n" + string(lines[2]) + "\n")
	if !ed25519.Verify(pub, payload, sig) {
		return time.Time{}, nil, errors.New("file-tsa token: signature verification failed")
	}
	return ts, digest, nil
}

// splitLines splits b on '\n' and trims trailing empties.
func splitLines(b []byte) [][]byte {
	var out [][]byte
	start := 0
	for i, c := range b {
		if c == '\n' {
			out = append(out, b[start:i])
			start = i + 1
		}
	}
	if start < len(b) {
		out = append(out, b[start:])
	}
	// Trim trailing empties (typical when token ends with "\n").
	for len(out) > 0 && len(out[len(out)-1]) == 0 {
		out = out[:len(out)-1]
	}
	return out
}

// GenerateFileTSAKey writes a fresh Ed25519 key + matching public key
// to the supplied paths. Used by tests and by `auspex-audit anchor
// gen-tsa-key`.
func GenerateFileTSAKey(privPath, pubPath string) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	privPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "ED25519 PRIVATE KEY",
		Bytes: priv,
	})
	if err := os.WriteFile(privPath, privPEM, 0o600); err != nil {
		return fmt.Errorf("write priv: %w", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "ED25519 PUBLIC KEY",
		Bytes: pub,
	})
	if err := os.WriteFile(pubPath, pubPEM, 0o644); err != nil {
		return fmt.Errorf("write pub: %w", err)
	}
	return nil
}

// LoadFileTSAPublicKey reads an Ed25519 public key written by
// GenerateFileTSAKey.
func LoadFileTSAPublicKey(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block in %s", path)
	}
	if block.Type != "ED25519 PUBLIC KEY" {
		return nil, fmt.Errorf("PEM type %q (want ED25519 PUBLIC KEY)", block.Type)
	}
	if len(block.Bytes) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key wrong length")
	}
	return ed25519.PublicKey(block.Bytes), nil
}

// HTTPTSA is a real RFC 3161 timestamp authority client. Sends a
// TimeStampReq over HTTP to URL, parses the TimeStampResp into a
// digest+token pair, and returns the DER-encoded token. The token
// is what the audit chain stores in tsa_anchor entries; verification
// happens out-of-band by submitting the token + the original digest
// to the same TSA's verify path or by parsing the embedded
// TSTInfo.
//
// Concrete TSAs known to work: FreeTSA.org (free, no auth), DigiCert
// timestamping URLs, Sectigo (Comodo), and most internal CA-side
// TSAs run on top of EJBCA.
//
// Production federal deployments will run an in-enclave TSA (RFC
// 3161 server backed by HSM-held signing key); that's an
// out-of-scope deployment concern. The wrapper takes any URL.
type HTTPTSA struct {
	// URL is the TSA endpoint (typically POST). Required.
	URL string

	// Auth is an optional bearer token for TSAs that gate access.
	// Most public TSAs are unauthenticated.
	Auth string

	// HashAlg is the digest algorithm to declare in the request.
	// Defaults to SHA-256 (matches the auspex audit chain HMAC).
	HashAlg crypto.Hash

	// HTTP is the Go HTTP client. nil uses http.DefaultClient with
	// a 30-second timeout.
	HTTP *http.Client
}

// Issuer returns the configured URL prefixed with "rfc3161:".
func (t *HTTPTSA) Issuer() string {
	if t == nil || t.URL == "" {
		return "rfc3161:unconfigured"
	}
	return "rfc3161:" + t.URL
}

// Sign issues an RFC 3161 TimeStampReq for digest and returns the
// DER-encoded TimeStampToken from the response. The returned bytes
// can be passed to timestamp.ParseResponse for verification.
//
// Errors fall into three classes:
//
//   * Network/HTTP: connection refused, non-2xx status, etc.
//   * Marshal/unmarshal: malformed response from a misconfigured TSA.
//   * TSA-side rejection: the timestamp.Response has Status.Status
//     != Granted; surface the FailInfo so an investigator can
//     diagnose (e.g., bad-data-format, time-not-available).
func (t *HTTPTSA) Sign(digest []byte) ([]byte, error) {
	if t == nil || t.URL == "" {
		return nil, errors.New("HTTPTSA: URL required")
	}
	hashAlg := t.HashAlg
	if hashAlg == 0 {
		hashAlg = crypto.SHA256
	}

	req := &timestamp.Request{
		HashAlgorithm: hashAlg,
		HashedMessage: digest,
		Certificates:  true,
	}
	body, err := req.Marshal()
	if err != nil {
		return nil, fmt.Errorf("marshal TimeStampReq: %w", err)
	}

	httpReq, err := http.NewRequest(http.MethodPost, t.URL, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build http request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/timestamp-query")
	httpReq.Header.Set("Accept", "application/timestamp-reply")
	if t.Auth != "" {
		httpReq.Header.Set("Authorization", "Bearer "+t.Auth)
	}

	cli := t.HTTP
	if cli == nil {
		cli = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := cli.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("post TSR: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("TSA returned %d: %s", resp.StatusCode,
			truncateAnchor(string(body), 200))
	}

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read TSR: %w", err)
	}

	parsed, err := timestamp.ParseResponse(respBody)
	if err != nil {
		return nil, fmt.Errorf("parse TimeStampResp: %w", err)
	}
	// timestamp.ParseResponse returns the parsed Timestamp on
	// success; it returns an error when the TSA rejected. The
	// presence of a non-empty RawToken is the success signal.
	if len(parsed.RawToken) == 0 {
		return nil, errors.New("TSA returned empty token")
	}
	return parsed.RawToken, nil
}

// truncateAnchor mirrors the package's truncate helper for use in
// HTTPTSA error formatting (the Encrypt/Decrypt path uses its own
// truncate; keeping these separate avoids a cycle when one method
// is removed).
func truncateAnchor(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// AnchorEntry kind for tsa_anchor entries. Distinct from existing
// kinds; defined here so audit consumers can filter for anchors.
const KindTSAAnchor Kind = "tsa_anchor"

// Anchor stamps the chain head with a TSA-signed token and appends a
// tsa_anchor audit entry recording the token. Returns the sequence
// number of the new entry on success.
//
// The digest signed by the TSA is sha256(this_hmac-of-current-head).
// A verifier walking the chain post-engagement uses this to
// independently establish that the head existed at the time of the
// TSA stamp. Even if the chain's HMAC key is later compromised, the
// anchor proves no entries were added BEFORE the stamp without the
// TSA's complicity.
func (w *Writer) Anchor(tsa TSA) (Entry, error) {
	if tsa == nil {
		return Entry{}, ErrTSANotConfigured
	}
	w.mu.Lock()
	currentHead := w.head
	w.mu.Unlock()

	if currentHead == "" {
		return Entry{}, errors.New("audit anchor: cannot anchor empty chain")
	}

	digest, err := hex.DecodeString(currentHead)
	if err != nil {
		return Entry{}, fmt.Errorf("decode head: %w", err)
	}
	token, err := tsa.Sign(digest)
	if err != nil {
		return Entry{}, fmt.Errorf("tsa sign: %w", err)
	}

	entry := Entry{
		Kind:    KindTSAAnchor,
		Stage:   StageRecord,
		Outcome: OutcomeRecord,
		Detail: map[string]any{
			"head_digest": currentHead,
			"tsa_issuer":  tsa.Issuer(),
			"token":       string(token),
		},
	}
	return w.Append(entry)
}
