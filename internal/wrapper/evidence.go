package wrapper

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/thornveil-ai/auspex/internal/evidence"
)

// Manifest is the per-invocation evidence summary.
//
// Written to <evidence_dir>/manifest.yaml at the end of execution.
// Includes everything needed to audit the invocation: tool, params,
// timestamps, exit, hash of all bundled files.
//
// EncAlgo records the encryption-at-rest algorithm in use, or "" when
// the bundle is unencrypted. When EncAlgo is set, each ManifestFile
// records its on-disk hash (over ciphertext) and a separate plain_hash
// (over decrypted bytes), plus the per-file nonce. The bundle_hash
// covers the on-disk content (ciphertext when encrypted) so audit-row
// references stay stable post-encryption.
type Manifest struct {
	SchemaVersion int            `yaml:"schema_version"`
	InvocationID  string         `yaml:"invocation_id"`
	EngagementID  string         `yaml:"engagement_id"`
	Tool          string         `yaml:"tool"`
	Operator      string         `yaml:"operator"`
	Target        string         `yaml:"target"`
	Params        map[string]any `yaml:"params,omitempty"`
	StartedAt     time.Time      `yaml:"started_at"`
	CompletedAt   time.Time      `yaml:"completed_at"`
	DurationMS    int64          `yaml:"duration_ms"`
	ExitCode      int            `yaml:"exit_code"`
	SideEffects   []string       `yaml:"side_effects,omitempty"`
	FindingCount  int            `yaml:"finding_count"`
	BundleHash    string         `yaml:"bundle_hash"` // sha256 over canonical bundle (excluding manifest)
	EncAlgo       string         `yaml:"enc_algo,omitempty"`
	Files         []ManifestFile `yaml:"files"`
}

// ManifestFile names a file in the evidence bundle.
//
// For unencrypted bundles, Hash is the sha256 of the file content.
// For encrypted bundles, Hash is the sha256 of the on-disk ciphertext
// (nonce || GCM ciphertext) and PlainHash is the sha256 of the
// pre-encryption cleartext. Nonce is the hex-encoded GCM nonce.
type ManifestFile struct {
	Name      string `yaml:"name"`
	Hash      string `yaml:"hash"` // sha256:<hex>
	Size      int64  `yaml:"size"`
	PlainHash string `yaml:"plain_hash,omitempty"`
	Nonce     string `yaml:"nonce,omitempty"`
}

// WriteEvidence writes the per-invocation evidence bundle.
//
// Steps:
//  1. The wrapper has already written stdout.log, stderr.log, findings.yaml etc. into evidenceDir
//  2. If inv.EncryptionKey is set, every file in evidenceDir (excluding
//     manifest.yaml) is encrypted in-place: the cleartext is hashed,
//     replaced with AES-256-GCM ciphertext (nonce || tag-protected
//     ciphertext), and ManifestFile records both hashes plus the nonce.
//  3. WriteEvidence walks evidenceDir, computes a hash per (now possibly
//     encrypted) file, builds the manifest.
//  4. Writes manifest.yaml inside evidenceDir.
//  5. Returns the manifest's BundleHash for audit-chain reference. The
//     bundle hash always covers the on-disk content; an audit row
//     referencing this hash binds the engagement chain to the
//     ciphertext, which is what AOs need for chain-of-custody.
func WriteEvidence(evidenceDir string, inv Invocation, out *Output, tool string) (*Manifest, error) {
	if err := os.MkdirAll(evidenceDir, 0o750); err != nil {
		return nil, fmt.Errorf("mkdir evidence: %w", err)
	}

	encAlgo := ""
	var sidecars map[string]ciphertextSidecar
	if len(inv.EncryptionKey) > 0 {
		encAlgo = evidence.AlgoAESGCM
		s, err := encryptBundleFiles(evidenceDir, inv.EncryptionKey)
		if err != nil {
			return nil, fmt.Errorf("encrypt bundle: %w", err)
		}
		sidecars = s
	}

	files, bundleHash, err := hashBundleFiles(evidenceDir, sidecars)
	if err != nil {
		return nil, err
	}

	m := &Manifest{
		SchemaVersion: SchemaVersion,
		InvocationID:  inv.InvocationID,
		EngagementID:  inv.EngagementID,
		Tool:          tool,
		Operator:      inv.Operator,
		Target:        inv.Target,
		Params:        inv.Params,
		StartedAt:     out.StartedAt,
		CompletedAt:   out.CompletedAt,
		DurationMS:    out.Duration.Milliseconds(),
		ExitCode:      out.ExitCode,
		SideEffects:   out.SideEffects,
		FindingCount:  len(out.Findings),
		BundleHash:    bundleHash,
		EncAlgo:       encAlgo,
		Files:         files,
	}

	manifestPath := filepath.Join(evidenceDir, "manifest.yaml")
	data, err := yaml.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("marshal manifest: %w", err)
	}
	if err := writeFile(manifestPath, data, 0o640); err != nil {
		return nil, fmt.Errorf("write manifest: %w", err)
	}
	return m, nil
}

// encryptBundleFiles encrypts every non-manifest file in evidenceDir
// in place under key, returning a per-file map of (plain-hash, nonce)
// for the caller to record in the manifest.
func encryptBundleFiles(evidenceDir string, key []byte) (map[string]ciphertextSidecar, error) {
	entries, err := os.ReadDir(evidenceDir)
	if err != nil {
		return nil, fmt.Errorf("read evidence dir: %w", err)
	}
	side := map[string]ciphertextSidecar{}
	for _, e := range entries {
		if e.IsDir() || e.Name() == "manifest.yaml" {
			continue
		}
		path := filepath.Join(evidenceDir, e.Name())
		plain, err := os.ReadFile(path) //nolint:gosec
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", e.Name(), err)
		}
		plainSum := sha256.Sum256(plain)

		blob, nonceHex, err := evidence.Encrypt(plain, key)
		if err != nil {
			return nil, fmt.Errorf("encrypt %s: %w", e.Name(), err)
		}
		if err := writeFile(path, blob, 0o640); err != nil {
			return nil, fmt.Errorf("rewrite %s: %w", e.Name(), err)
		}
		side[e.Name()] = ciphertextSidecar{
			plainHashHex: hex.EncodeToString(plainSum[:]),
			nonceHex:     nonceHex,
		}
	}
	return side, nil
}

// ciphertextSidecar carries the plain-hash + nonce derived during
// encryption to the manifest population step.
type ciphertextSidecar struct {
	plainHashHex string
	nonceHex     string
}

// hashBundleFiles walks evidenceDir, hashes each file (excluding any
// existing manifest), and returns the file list plus the canonical
// bundle hash (sha256 over filename||hash for each, in sorted order).
func hashBundleFiles(evidenceDir string, sidecars map[string]ciphertextSidecar) ([]ManifestFile, string, error) {
	entries, err := os.ReadDir(evidenceDir)
	if err != nil {
		return nil, "", fmt.Errorf("read evidence dir: %w", err)
	}

	var files []ManifestFile
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if e.Name() == "manifest.yaml" {
			continue
		}
		path := filepath.Join(evidenceDir, e.Name())
		fi, err := os.Stat(path)
		if err != nil {
			return nil, "", err
		}
		hash, err := hashFile(path)
		if err != nil {
			return nil, "", err
		}
		mf := ManifestFile{
			Name: e.Name(),
			Hash: "sha256:" + hash,
			Size: fi.Size(),
		}
		if sc, ok := sidecars[e.Name()]; ok {
			mf.PlainHash = "sha256:" + sc.plainHashHex
			mf.Nonce = sc.nonceHex
		}
		files = append(files, mf)
	}

	// Sort for deterministic bundle hash
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })

	h := sha256.New()
	for _, f := range files {
		h.Write([]byte(f.Name))
		h.Write([]byte{0})
		h.Write([]byte(f.Hash))
		h.Write([]byte{0})
	}
	return files, "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func hashFile(path string) (string, error) {
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// writeFile is a small helper that does atomic-ish file write.
// (Truncate + write; not atomic across crashes, sufficient for v0.1.)
func writeFile(path string, data []byte, mode fs.FileMode) error {
	return os.WriteFile(path, data, mode)
}

// mkdirAll is a thin wrapper for os.MkdirAll exposed for tests / wrappers.
func mkdirAll(path string, mode fs.FileMode) error {
	return os.MkdirAll(path, mode)
}

// readFileImpl is a thin wrapper for os.ReadFile exposed for test helpers.
func readFileImpl(path string) ([]byte, error) {
	return os.ReadFile(path) //nolint:gosec
}
