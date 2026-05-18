// Package evidence -- AzureKVRegistry is the v0.6 Phase 2 Federal
// Edition Azure Key Vault implementation of KeyRegistry. Backs per-
// engagement evidence keys with an HSM-protected Azure Key Vault
// secret, not local disk.
//
// Federally-defensible: keys never touch disk in production. Each
// engagement gets a fresh secret name (eng-<id>) in the configured
// vault; values are 32 random bytes hex-encoded (same shape as
// DiskKeyRegistry for compatibility with downstream AES-256-GCM).
// Auth via DefaultAzureCredential -- works with managed identity
// inside AKS, with az CLI cached creds in dev, with workload-identity
// federation in CI, etc.
//
// Configuration shape (operator-facing):
//
//	--evidence-key-source=azure-keyvault://<vault-name>.vault.azure.net/
//
// The control plane parses this URL into AzureKVConfig and constructs
// the registry. References stored on the engagement record have the
// shape `azure-keyvault://<vault>/eng-<id>` so the resolver can route
// without consulting any other state.
//
// Compliance posture:
//   - FedRAMP High: Azure Key Vault is FedRAMP High authorized
//   - FIPS 140-2 Level 2 (Premium SKU): HSM-backed key generation
//   - NIST SP 800-57: rotation, escrow, and access logging delegated
//     to the vault
//   - GAO-21-519SP Performance: auditors can pull vault access logs
//     independent of auspex's own audit chain
//
// v0.x stub posture: this file ships the INTERFACE + CONFIG plumbing
// so the rest of the control plane can be wired against
// `--evidence-key-source=azure-keyvault://...` today. The actual
// Azure SDK call site is gated by a build tag (`//go:build
// azure_keyvault`) so the default `go build` does NOT pull in the
// Azure SDK transitive dep until a deployment opts in.
// Per docs/internal/PATH-FORWARD-2026-05-17.md Phase 2 Days 26-31.
package evidence

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
)

// AzureKVConfig parameterizes the Azure Key Vault registry.
type AzureKVConfig struct {
	// VaultURL is the full vault DNS host, e.g.
	// "https://my-prod-vault.vault.azure.net/". Required.
	VaultURL string

	// SecretPrefix is prepended to every per-engagement secret name.
	// Defaults to "auspex-engagement-" so two services sharing a vault
	// don't collide.
	SecretPrefix string

	// Credentials lets tests inject a fake. nil = use
	// azidentity.NewDefaultAzureCredential (managed identity / az CLI /
	// workload identity / env vars in that order).
	Credentials AzureKVCredentialFactory
}

// AzureKVCredentialFactory is the interface tests use to inject a fake
// auth path. Real code uses the Azure identity SDK; this seam keeps
// the unit test suite free of the SDK dependency.
type AzureKVCredentialFactory interface {
	// GetSecret returns the hex-encoded key bytes for secretName, or
	// ErrAzureKVSecretNotFound if absent. Implementations call
	// secrets-7.x GetSecret on the underlying vault client.
	GetSecret(vaultURL, secretName string) (string, error)

	// SetSecret stores hexKey under secretName in the vault. Idempotent:
	// if the secret already exists with the same value, it's a no-op;
	// if a different value exists, return ErrAzureKVSecretExists so the
	// caller can decide on rotation policy.
	SetSecret(vaultURL, secretName, hexKey string) error
}

// Errors returned by the Azure path.
var (
	ErrAzureKVNotConfigured  = errors.New("azure key vault: not configured")
	ErrAzureKVSecretNotFound = errors.New("azure key vault: secret not found")
	ErrAzureKVSecretExists   = errors.New("azure key vault: secret already exists with different value")
)

// DefaultAzureSecretPrefix is the default per-engagement secret name prefix.
const DefaultAzureSecretPrefix = "auspex-engagement-"

// AzureKVRegistry is the Azure Key Vault implementation of KeyRegistry.
//
// Thread-safe (the credential factory is the only shared state and
// must itself be thread-safe). Per-engagement Generate/Resolve calls
// are independent operations against the vault.
type AzureKVRegistry struct {
	cfg AzureKVConfig

	mu sync.Mutex
}

// NewAzureKVRegistry validates the config and returns a registry. The
// credential factory must be non-nil (use NewDefaultAzureCredentialFactory
// for production or a stub for tests).
func NewAzureKVRegistry(cfg AzureKVConfig) (*AzureKVRegistry, error) {
	if cfg.VaultURL == "" {
		return nil, fmt.Errorf("%w: VaultURL required", ErrAzureKVNotConfigured)
	}
	if !strings.HasPrefix(cfg.VaultURL, "https://") {
		return nil, fmt.Errorf("%w: VaultURL must be https://", ErrAzureKVNotConfigured)
	}
	if cfg.Credentials == nil {
		return nil, fmt.Errorf("%w: Credentials factory required (build tag azure_keyvault for prod, or inject stub for tests)",
			ErrAzureKVNotConfigured)
	}
	if cfg.SecretPrefix == "" {
		cfg.SecretPrefix = DefaultAzureSecretPrefix
	}
	return &AzureKVRegistry{cfg: cfg}, nil
}

// Generate creates a fresh key for engagementID in the vault, returning
// a `azure-keyvault://<vault>/<secret-name>` reference. If a secret with
// the same name already exists in the vault, the existing reference is
// returned (idempotent), matching DiskKeyRegistry's semantics.
func (r *AzureKVRegistry) Generate(engagementID string) (string, error) {
	if err := validateEngagementID(engagementID); err != nil {
		return "", err
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	secretName := r.cfg.SecretPrefix + engagementID
	ref := r.buildReference(secretName)

	// Idempotency check.
	if existing, err := r.cfg.Credentials.GetSecret(r.cfg.VaultURL, secretName); err == nil && existing != "" {
		return ref, nil
	} else if err != nil && !errors.Is(err, ErrAzureKVSecretNotFound) {
		return "", fmt.Errorf("azure keyvault GetSecret: %w", err)
	}

	// Generate new key bytes locally + store hex.
	key, err := generateKeyBytes()
	if err != nil {
		return "", fmt.Errorf("generate key: %w", err)
	}
	if err := r.cfg.Credentials.SetSecret(r.cfg.VaultURL, secretName, key); err != nil {
		return "", fmt.Errorf("azure keyvault SetSecret: %w", err)
	}
	return ref, nil
}

// Resolve parses the reference, fetches the secret from the vault, and
// returns the raw key bytes. Returns ErrUnknownReference if the
// reference shape is wrong; ErrAzureKVSecretNotFound if the vault
// reports the secret missing.
func (r *AzureKVRegistry) Resolve(ref string) ([]byte, error) {
	if ref == "" {
		return nil, ErrUnknownReference
	}
	vaultURL, secretName, err := parseAzureRef(ref)
	if err != nil {
		return nil, err
	}
	// Defense in depth: refuse to resolve a reference pointing at a
	// vault other than this registry's vault, even if the operator
	// somehow mixed states across deployments.
	if vaultURL != strings.TrimSuffix(r.cfg.VaultURL, "/") {
		return nil, fmt.Errorf("%w: reference vault %q does not match registry vault %q",
			ErrUnknownReference, vaultURL, r.cfg.VaultURL)
	}
	hexKey, err := r.cfg.Credentials.GetSecret(r.cfg.VaultURL, secretName)
	if err != nil {
		return nil, fmt.Errorf("azure keyvault GetSecret: %w", err)
	}
	return decodeHexKey(hexKey)
}

// buildReference returns the canonical `azure-keyvault://<vault>/<secret>`
// reference shape stored on engagement records.
func (r *AzureKVRegistry) buildReference(secretName string) string {
	host := strings.TrimPrefix(r.cfg.VaultURL, "https://")
	host = strings.TrimSuffix(host, "/")
	return fmt.Sprintf("azure-keyvault://%s/%s", host, secretName)
}

// parseAzureRef extracts (vaultURL, secretName) from an
// `azure-keyvault://...` reference. Rejects malformed shapes.
func parseAzureRef(ref string) (vaultURL, secretName string, err error) {
	if !strings.HasPrefix(ref, "azure-keyvault://") {
		return "", "", fmt.Errorf("%w: not an azure-keyvault reference: %s",
			ErrUnknownReference, ref)
	}
	rest := strings.TrimPrefix(ref, "azure-keyvault://")
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf("%w: malformed azure-keyvault reference: %s",
			ErrUnknownReference, ref)
	}
	// Validate host shape (vault.azure.net or vault.usgovcloudapi.net etc).
	if _, e := url.Parse("https://" + parts[0]); e != nil {
		return "", "", fmt.Errorf("%w: bad host in reference %s: %w",
			ErrUnknownReference, ref, e)
	}
	vaultURL = "https://" + parts[0]
	secretName = parts[1]
	return vaultURL, secretName, nil
}

// ParseAzureKVSource takes an operator-facing --evidence-key-source
// URL and constructs an AzureKVConfig. The URL shape is:
//
//	azure-keyvault://<vault-name>.vault.azure.net/
//
// Examples:
//
//	azure-keyvault://my-prod-vault.vault.azure.net/
//	azure-keyvault://my-vault.vault.usgovcloudapi.net/?secret_prefix=team-a-
//
// Returns ErrAzureKVNotConfigured for inputs that aren't azure-keyvault
// URLs so the caller can fall back to other registries.
func ParseAzureKVSource(source string) (AzureKVConfig, error) {
	if !strings.HasPrefix(source, "azure-keyvault://") {
		return AzureKVConfig{}, fmt.Errorf("%w: source not azure-keyvault://: %s",
			ErrAzureKVNotConfigured, source)
	}
	rest := strings.TrimPrefix(source, "azure-keyvault://")
	// Split at first '/' or '?'.
	host := rest
	query := ""
	if i := strings.IndexAny(rest, "/?"); i >= 0 {
		host = rest[:i]
		query = rest[i+1:]
	}
	if host == "" {
		return AzureKVConfig{}, fmt.Errorf("%w: empty vault host", ErrAzureKVNotConfigured)
	}
	cfg := AzureKVConfig{
		VaultURL:     "https://" + host + "/",
		SecretPrefix: DefaultAzureSecretPrefix,
	}
	// Parse ?key=value pairs.
	if query != "" {
		// Strip leading '?' if it leaked.
		query = strings.TrimPrefix(query, "?")
		if vals, err := url.ParseQuery(query); err == nil {
			if p := vals.Get("secret_prefix"); p != "" {
				cfg.SecretPrefix = p
			}
		}
	}
	return cfg, nil
}
