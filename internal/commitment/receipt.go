package commitment

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// Errors returned by issue / verify operations.
var (
	ErrUnsigned           = errors.New("receipt is not signed")
	ErrSignatureInvalid   = errors.New("receipt signature does not verify")
	ErrExpired            = errors.New("receipt has expired")
	ErrRequestMismatch    = errors.New("receipt does not bind to this request")
	ErrEngagementMismatch = errors.New("receipt is for a different engagement")
)

// IssueOptions controls receipt issuance.
type IssueOptions struct {
	Request   RequestSummary
	SignedBy  string
	Reason    string
	ExpiresIn time.Duration

	// SignedAt overrides the timestamp; zero means time.Now().UTC().
	SignedAt time.Time
}

// Issue produces a signed Receipt for the given request and operator key.
//
// The receipt's RequestHash binds it to the request's substantive content.
// Re-presenting a different request produces a hash mismatch and the gate
// refuses the receipt.
func Issue(opts IssueOptions, priv ed25519.PrivateKey) (*Receipt, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid private key size: got %d, want %d",
			len(priv), ed25519.PrivateKeySize)
	}
	if opts.SignedBy == "" {
		return nil, fmt.Errorf("SignedBy required")
	}
	if opts.ExpiresIn <= 0 {
		return nil, fmt.Errorf("ExpiresIn must be > 0")
	}
	if opts.Request.EngagementID == "" {
		return nil, fmt.Errorf("request EngagementID required")
	}

	hash, err := HashRequest(opts.Request)
	if err != nil {
		return nil, err
	}

	now := opts.SignedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC().Truncate(time.Second)

	id, err := newCommitmentID(now)
	if err != nil {
		return nil, fmt.Errorf("generate commitment id: %w", err)
	}

	r := &Receipt{
		SchemaVersion:  SchemaVersion,
		CommitmentID:   id,
		EngagementID:   opts.Request.EngagementID,
		RequestHash:    hash,
		Action:         opts.Request.Action,
		Category:       opts.Request.Category,
		RiskTier:       opts.Request.RiskTier,
		Target:         opts.Request.Target,
		Tool:           opts.Request.Tool,
		Classification: opts.Request.Classification,
		Reason:         opts.Reason,
		SignedBy:       opts.SignedBy,
		SignedAt:       now,
		ExpiresAt:      now.Add(opts.ExpiresIn),
	}

	canon, err := r.canonicalForSigning()
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, canon)
	r.Signature = "ed25519:" + base64URLNoPad(sig)
	return r, nil
}

// VerifyOptions controls receipt verification.
type VerifyOptions struct {
	// Request is the request the receipt is being checked against.
	// Hash mismatch produces ErrRequestMismatch.
	Request RequestSummary

	// At is the time used for expiry comparison. Zero means time.Now().UTC().
	At time.Time
}

// Verify checks signature, expiry, and request-binding for the receipt.
//
// Returns nil on success. Sentinel errors identify each failure mode.
func Verify(r *Receipt, pub ed25519.PublicKey, opts VerifyOptions) error {
	if r == nil {
		return fmt.Errorf("nil receipt")
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid public key size: got %d, want %d",
			len(pub), ed25519.PublicKeySize)
	}
	if r.Signature == "" {
		return ErrUnsigned
	}

	// Engagement match
	if opts.Request.EngagementID != "" && r.EngagementID != opts.Request.EngagementID {
		return fmt.Errorf("%w: receipt=%s request=%s",
			ErrEngagementMismatch, r.EngagementID, opts.Request.EngagementID)
	}

	// Request binding
	if opts.Request != (RequestSummary{}) {
		expectedHash, err := HashRequest(opts.Request)
		if err != nil {
			return fmt.Errorf("hash request: %w", err)
		}
		if expectedHash != r.RequestHash {
			return fmt.Errorf("%w: receipt=%s request=%s",
				ErrRequestMismatch, r.RequestHash, expectedHash)
		}
	}

	// Expiry
	now := opts.At
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if !r.ExpiresAt.IsZero() && now.After(r.ExpiresAt) {
		return fmt.Errorf("%w at %s (now %s)",
			ErrExpired, r.ExpiresAt.Format(time.RFC3339), now.Format(time.RFC3339))
	}

	// Signature
	sig, err := decodeSignature(r.Signature)
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}
	canon, err := r.canonicalForSigning()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, canon, sig) {
		return ErrSignatureInvalid
	}
	return nil
}

// LoadReceipt reads a receipt from disk (YAML).
func LoadReceipt(path string) (*Receipt, error) {
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return ParseReceipt(data)
}

// ParseReceipt parses a YAML-encoded receipt.
func ParseReceipt(data []byte) (*Receipt, error) {
	var r Receipt
	if err := yaml.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("parse receipt: %w", err)
	}
	return &r, nil
}

// WriteReceipt writes a receipt as YAML to path with mode 0640.
func WriteReceipt(path string, r *Receipt) error {
	data, err := yaml.Marshal(r)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o640)
}

// MarshalReceipt returns the YAML serialization of a receipt.
func MarshalReceipt(r *Receipt) ([]byte, error) {
	return yaml.Marshal(r)
}

// --- helpers ---

// newCommitmentID generates a sortable, unique-per-second identifier
// of the form "cmt-YYYYMMDD-HHMMSS-<8 hex>". Not as collision-resistant
// as a full UUID but human-readable and chronologically sortable.
func newCommitmentID(now time.Time) (string, error) {
	rnd := make([]byte, 4)
	if _, err := io.ReadFull(rand.Reader, rnd); err != nil {
		return "", err
	}
	return fmt.Sprintf("cmt-%s-%s",
		now.UTC().Format("20060102-150405"),
		hex.EncodeToString(rnd)), nil
}

// base64URLNoPad: URL-safe base64 without padding (RFC 4648 §5).
// Mirrors policy.base64URLNoPad to keep packages independent.
func base64URLNoPad(src []byte) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	if len(src) == 0 {
		return ""
	}
	dstLen := (len(src)*8 + 5) / 6
	dst := make([]byte, dstLen)
	di, si := 0, 0
	n := (len(src) / 3) * 3
	for si < n {
		val := uint(src[si])<<16 | uint(src[si+1])<<8 | uint(src[si+2])
		dst[di] = alphabet[val>>18&0x3F]
		dst[di+1] = alphabet[val>>12&0x3F]
		dst[di+2] = alphabet[val>>6&0x3F]
		dst[di+3] = alphabet[val&0x3F]
		di += 4
		si += 3
	}
	rem := len(src) - n
	if rem > 0 {
		val := uint(src[si]) << 16
		if rem == 2 {
			val |= uint(src[si+1]) << 8
		}
		dst[di] = alphabet[val>>18&0x3F]
		dst[di+1] = alphabet[val>>12&0x3F]
		di += 2
		if rem == 2 {
			dst[di] = alphabet[val>>6&0x3F]
			di++
		}
	}
	return string(dst[:di])
}

func decodeSignature(sig string) ([]byte, error) {
	const prefix = "ed25519:"
	if len(sig) < len(prefix) || sig[:len(prefix)] != prefix {
		return nil, fmt.Errorf("signature missing %q prefix", prefix)
	}
	return base64URLDecode(sig[len(prefix):])
}

func base64URLDecode(s string) ([]byte, error) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	var lookup [256]int8
	for i := range lookup {
		lookup[i] = -1
	}
	for i := range alphabet {
		lookup[alphabet[i]] = int8(i)
	}
	if len(s) == 0 {
		return nil, nil
	}
	dst := make([]byte, len(s)*6/8)
	di, si := 0, 0
	var val uint
	var nbits uint
	for si < len(s) {
		v := lookup[s[si]]
		if v < 0 {
			return nil, fmt.Errorf("invalid base64url char at offset %d", si)
		}
		val = val<<6 | uint(v)
		nbits += 6
		si++
		if nbits >= 8 {
			nbits -= 8
			dst[di] = byte(val >> nbits)
			di++
		}
	}
	return dst[:di], nil
}

// Reserved for future use (timestamp encoding for commitment IDs).
var _ = binary.BigEndian
