package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"gopkg.in/yaml.v3"
)

// Canonical returns a deterministic YAML serialization of the engagement document.
//
// The serialization is suitable for hash computation and signing. Two
// engagements with the same logical content produce identical canonical
// output regardless of how the source YAML was structured (whitespace,
// key ordering, comment placement).
func Canonical(doc *Engagement) ([]byte, error) {
	if doc == nil {
		return nil, fmt.Errorf("nil document")
	}

	// Marshal to YAML. yaml.v3 sorts map keys alphabetically by default,
	// which gives us deterministic ordering. Struct fields use declaration
	// order (also deterministic per Go's struct semantics).
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, fmt.Errorf("yaml encode: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("yaml close: %w", err)
	}

	return buf.Bytes(), nil
}

// CanonicalSignetPolicy returns a deterministic YAML serialization of a
// compiled signet policy, suitable for review or hash computation.
func CanonicalSignetPolicy(p *SignetPolicy) ([]byte, error) {
	if p == nil {
		return nil, fmt.Errorf("nil policy")
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(p); err != nil {
		return nil, fmt.Errorf("yaml encode: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("yaml close: %w", err)
	}
	return buf.Bytes(), nil
}

// CanonicalSignetHash returns the SHA-256 hash of the canonical signet policy form.
func CanonicalSignetHash(p *SignetPolicy) (string, error) {
	canon, err := CanonicalSignetPolicy(p)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// canonicalMarshal returns a deterministic YAML serialization of v
// using the package's canonical encoding settings. Used by the
// amendment signing path; kept package-private because it doesn't
// constrain v to a particular type and callers shouldn't reach for it
// when one of the typed Canonical* helpers fits.
func canonicalMarshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("yaml encode: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("yaml close: %w", err)
	}
	return buf.Bytes(), nil
}

// CanonicalHash returns the SHA-256 hash of the canonical form, as hex.
//
// This is the value that becomes the engagement's identity in the audit chain
// and the basis for operator commitment receipts.
func CanonicalHash(doc *Engagement) (string, error) {
	canon, err := Canonical(doc)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}
