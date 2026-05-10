package policy

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// Errors returned by sign/verify operations.
var (
	ErrAlreadySigned     = errors.New("policy is already signed; refuse to re-sign without explicit override")
	ErrNotSigned         = errors.New("policy carries no signature")
	ErrSignatureMismatch = errors.New("signature does not match canonical form")
)

// SignOptions controls the signing operation.
type SignOptions struct {
	// SignedBy is the operator's identifier (e.g., "user-jmorgan").
	SignedBy string
	// SignedAt is the timestamp recorded; zero value means time.Now().UTC().
	SignedAt time.Time
	// AllowResign permits replacing an existing signature. Default false.
	AllowResign bool
}

// Sign computes an Ed25519 signature over the canonical (signature-stripped)
// form of a policy and populates the policy's signature fields.
//
// The canonical form excludes signature, signed_by, and signed_at — these
// are populated AFTER signing so that the signature covers only the policy's
// substantive content.
func Sign(p *SignetPolicy, priv ed25519.PrivateKey, opts SignOptions) error {
	if p == nil {
		return fmt.Errorf("nil policy")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("invalid private key size: got %d, want %d", len(priv), ed25519.PrivateKeySize)
	}
	if opts.SignedBy == "" {
		return fmt.Errorf("SignedBy required")
	}
	if p.Signature != "" && !opts.AllowResign {
		return ErrAlreadySigned
	}

	canon, err := canonicalForSigning(p)
	if err != nil {
		return err
	}

	sig := ed25519.Sign(priv, canon)

	p.Signature = "ed25519:" + base64URLEncode(sig)
	p.SignedBy = opts.SignedBy
	if opts.SignedAt.IsZero() {
		p.SignedAt = time.Now().UTC().Truncate(time.Second)
	} else {
		p.SignedAt = opts.SignedAt.UTC().Truncate(time.Second)
	}
	return nil
}

// Verify validates a policy's Ed25519 signature against the provided public key.
//
// Returns nil on success; ErrNotSigned if the policy has no signature;
// ErrSignatureMismatch if verification fails.
func Verify(p *SignetPolicy, pub ed25519.PublicKey) error {
	if p == nil {
		return fmt.Errorf("nil policy")
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid public key size: got %d, want %d", len(pub), ed25519.PublicKeySize)
	}
	if p.Signature == "" {
		return ErrNotSigned
	}

	sig, err := decodeSignature(p.Signature)
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}

	// Re-marshal without the signature fields. To avoid mutating the input,
	// shallow-copy the policy and zero the signature fields on the copy.
	clone := *p
	clone.Signature = ""
	clone.SignedBy = ""
	clone.SignedAt = time.Time{}

	canon, err := canonicalForSigning(&clone)
	if err != nil {
		return err
	}

	if !ed25519.Verify(pub, canon, sig) {
		return ErrSignatureMismatch
	}
	return nil
}

// canonicalForSigning emits the policy's canonical YAML with signature
// fields zeroed and pipeline configs normalized.
//
// Pipeline normalization: typed Config structs are round-tripped to
// map[string]any so the marshaled form is stable across sign/verify
// cycles. Without normalization, sign-time produces struct-order YAML
// (declaration order) while verify-time after deserialization produces
// map-order YAML (alphabetical), causing legitimate signatures to fail
// verification.
func canonicalForSigning(p *SignetPolicy) ([]byte, error) {
	norm, err := normalizeForCanonical(p)
	if err != nil {
		return nil, err
	}
	return yaml.Marshal(norm)
}

func normalizeForCanonical(p *SignetPolicy) (*SignetPolicy, error) {
	clone := *p
	clone.Signature = ""
	clone.SignedBy = ""
	clone.SignedAt = time.Time{}

	// Deep-copy pipeline so we can normalize without mutating input.
	clone.Pipeline = make([]SignetCheck, len(p.Pipeline))
	for i, c := range p.Pipeline {
		clone.Pipeline[i] = SignetCheck{Check: c.Check}
		if c.Config == nil {
			continue
		}

		// Already a map: copy as-is, dropping empties.
		if m, ok := c.Config.(map[string]any); ok {
			if len(m) == 0 {
				continue
			}
			clone.Pipeline[i].Config = m
			continue
		}

		// Typed struct: round-trip through YAML to convert to map.
		b, err := yaml.Marshal(c.Config)
		if err != nil {
			return nil, fmt.Errorf("normalize check %s: %w", c.Check, err)
		}
		var m map[string]any
		if err := yaml.Unmarshal(b, &m); err != nil {
			return nil, fmt.Errorf("normalize check %s: %w", c.Check, err)
		}
		if len(m) == 0 {
			continue
		}
		clone.Pipeline[i].Config = m
	}
	return &clone, nil
}

// --- key management ---

// GenerateKeypair returns a fresh Ed25519 keypair using crypto/rand.
func GenerateKeypair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("ed25519 keygen: %w", err)
	}
	return pub, priv, nil
}

// SavePrivateKey writes a private key to disk in PKCS8 PEM form with 0600 mode.
//
// Refuses to overwrite an existing file unless force is true.
func SavePrivateKey(path string, priv ed25519.PrivateKey, force bool) error {
	if !force {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("%s already exists; pass force=true to overwrite", path)
		}
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return fmt.Errorf("marshal pkcs8: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// SavePublicKey writes a public key to disk in PKIX PEM form with 0644 mode.
func SavePublicKey(path string, pub ed25519.PublicKey, force bool) error {
	if !force {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("%s already exists; pass force=true to overwrite", path)
		}
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return fmt.Errorf("marshal pkix: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: der,
	})
	if err := os.WriteFile(path, pemBytes, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// LoadPrivateKey reads a PKCS8 PEM-encoded Ed25519 private key from disk.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block in %s", path)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse pkcs8: %w", err)
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key in %s is not Ed25519 (got %T)", path, key)
	}
	return priv, nil
}

// LoadPublicKey reads a PKIX PEM-encoded Ed25519 public key from disk.
func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	pub, err := LoadPublicKeyFromPEM(data)
	if err != nil {
		return nil, fmt.Errorf("load %s: %w", path, err)
	}
	return pub, nil
}

// LoadPublicKeyFromPEM parses a PKIX PEM-encoded Ed25519 public key
// from bytes (e.g., the inline public_key field on an
// authorizing_official record). Useful for callers that already
// hold the PEM in memory.
func LoadPublicKeyFromPEM(data []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse pkix: %w", err)
	}
	pub, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("key is not Ed25519 (got %T)", key)
	}
	return pub, nil
}

// --- helpers ---

func base64URLEncode(b []byte) string {
	return base64URLNoPad(b)
}

// base64URLNoPad implements URL-safe base64 without padding.
// Avoids dependency on encoding/base64 in the hot path; mirrors RFC 4648 Section 5.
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

func base64URLDecode(s string) ([]byte, error) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	var lookup [256]int8
	for i := range lookup {
		lookup[i] = -1
	}
	for i := range alphabet {
		lookup[alphabet[i]] = int8(i)
	}

	srcLen := len(s)
	if srcLen == 0 {
		return nil, nil
	}
	dst := make([]byte, srcLen*6/8)
	di, si := 0, 0
	var val uint
	var nbits uint
	for si < srcLen {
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

func decodeSignature(sig string) ([]byte, error) {
	const prefix = "ed25519:"
	if len(sig) < len(prefix) || sig[:len(prefix)] != prefix {
		return nil, fmt.Errorf("signature missing %q prefix", prefix)
	}
	return base64URLDecode(sig[len(prefix):])
}
