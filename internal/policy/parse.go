package policy

import (
	"errors"
	"fmt"
	"io"
	"os"

	"gopkg.in/yaml.v3"
)

// ErrUnknownField is returned when strict-mode parsing encounters an unrecognized field.
var ErrUnknownField = errors.New("unknown field in engagement document")

// ParseFile reads and parses an engagement policy YAML file from disk.
func ParseFile(path string) (*Engagement, error) {
	f, err := os.Open(path) //nolint:gosec // path is operator-supplied
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close() //nolint:errcheck // read-only

	return Parse(f)
}

// Parse reads an engagement policy YAML document from r.
//
// Parsing is strict: unknown top-level fields produce an error, since the
// schema is the source of truth and silently dropping fields is a footgun.
func Parse(r io.Reader) (*Engagement, error) {
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true) // strict mode

	var doc Engagement
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("empty document")
		}
		return nil, fmt.Errorf("yaml decode: %w", err)
	}

	return &doc, nil
}

// MustParse parses an engagement policy from a YAML byte slice, panicking on error.
// Intended for tests and embedded fixtures.
func MustParse(data []byte) *Engagement {
	doc, err := ParseBytes(data)
	if err != nil {
		panic(err)
	}
	return doc
}

// ParseBytes parses an engagement policy from a YAML byte slice.
func ParseBytes(data []byte) (*Engagement, error) {
	var doc Engagement
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("yaml unmarshal: %w", err)
	}
	return &doc, nil
}
