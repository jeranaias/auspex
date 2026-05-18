package evidence

import (
	"errors"
	"strings"
	"sync"
	"testing"
)

// stubAzureCreds is an in-memory AzureKVCredentialFactory for tests.
// Tracks Get + Set calls so tests can assert idempotency, error paths.
type stubAzureCreds struct {
	mu       sync.Mutex
	secrets  map[string]string // (vaultURL + "|" + secretName) -> hex
	getCalls int
	setCalls int
}

func newStubAzureCreds() *stubAzureCreds {
	return &stubAzureCreds{secrets: map[string]string{}}
}

func (s *stubAzureCreds) key(vaultURL, name string) string {
	return strings.TrimSuffix(vaultURL, "/") + "|" + name
}

func (s *stubAzureCreds) GetSecret(vaultURL, name string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.getCalls++
	v, ok := s.secrets[s.key(vaultURL, name)]
	if !ok {
		return "", ErrAzureKVSecretNotFound
	}
	return v, nil
}

func (s *stubAzureCreds) SetSecret(vaultURL, name, hexKey string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setCalls++
	k := s.key(vaultURL, name)
	if existing, ok := s.secrets[k]; ok && existing != hexKey {
		return ErrAzureKVSecretExists
	}
	s.secrets[k] = hexKey
	return nil
}

func TestAzureKVRegistry_GenerateThenResolve(t *testing.T) {
	creds := newStubAzureCreds()
	reg, err := NewAzureKVRegistry(AzureKVConfig{
		VaultURL:    "https://test-vault.vault.azure.net/",
		Credentials: creds,
	})
	if err != nil {
		t.Fatalf("NewAzureKVRegistry: %v", err)
	}
	ref, err := reg.Generate("eng-2026-05-test")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	want := "azure-keyvault://test-vault.vault.azure.net/auspex-engagement-eng-2026-05-test"
	if ref != want {
		t.Errorf("ref = %q, want %q", ref, want)
	}
	if creds.setCalls != 1 {
		t.Errorf("expected 1 SetSecret call, got %d", creds.setCalls)
	}
	key, err := reg.Resolve(ref)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(key) != 32 {
		t.Errorf("expected 32-byte key, got %d", len(key))
	}
}

func TestAzureKVRegistry_GenerateIdempotent(t *testing.T) {
	creds := newStubAzureCreds()
	reg, _ := NewAzureKVRegistry(AzureKVConfig{
		VaultURL:    "https://test-vault.vault.azure.net/",
		Credentials: creds,
	})
	ref1, _ := reg.Generate("eng-idempotent")
	ref2, _ := reg.Generate("eng-idempotent")
	if ref1 != ref2 {
		t.Errorf("expected same ref on re-Generate, got %q vs %q", ref1, ref2)
	}
	if creds.setCalls != 1 {
		t.Errorf("expected exactly 1 SetSecret (idempotent), got %d", creds.setCalls)
	}
}

func TestAzureKVRegistry_DistinctEngagementsDistinctKeys(t *testing.T) {
	creds := newStubAzureCreds()
	reg, _ := NewAzureKVRegistry(AzureKVConfig{
		VaultURL:    "https://test-vault.vault.azure.net/",
		Credentials: creds,
	})
	refA, _ := reg.Generate("eng-A")
	refB, _ := reg.Generate("eng-B")
	if refA == refB {
		t.Error("expected distinct refs for distinct engagements")
	}
	keyA, _ := reg.Resolve(refA)
	keyB, _ := reg.Resolve(refB)
	// Compare byte-by-byte; cryptographically distinct.
	same := true
	for i := range keyA {
		if keyA[i] != keyB[i] {
			same = false
			break
		}
	}
	if same {
		t.Error("expected distinct key bytes for distinct engagements")
	}
}

func TestAzureKVRegistry_RejectMismatchedVaultRef(t *testing.T) {
	creds := newStubAzureCreds()
	reg, _ := NewAzureKVRegistry(AzureKVConfig{
		VaultURL:    "https://prod-vault.vault.azure.net/",
		Credentials: creds,
	})
	_, err := reg.Resolve("azure-keyvault://wrong-vault.vault.azure.net/some-secret")
	if err == nil {
		t.Fatal("expected resolve to reject reference pointing at a different vault")
	}
	if !strings.Contains(err.Error(), "does not match registry vault") {
		t.Errorf("expected vault-mismatch error, got %v", err)
	}
}

func TestAzureKVRegistry_RejectBadRefShapes(t *testing.T) {
	creds := newStubAzureCreds()
	reg, _ := NewAzureKVRegistry(AzureKVConfig{
		VaultURL:    "https://test-vault.vault.azure.net/",
		Credentials: creds,
	})
	cases := []string{
		"",
		"disk:eng-1.hex",
		"azure-keyvault://",
		"azure-keyvault:///empty-host",
		"azure-keyvault://host/", // missing secret
		"file:///etc/passwd",
	}
	for _, ref := range cases {
		if _, err := reg.Resolve(ref); err == nil {
			t.Errorf("expected error for malformed ref %q", ref)
		}
	}
}

func TestAzureKVRegistry_RejectInvalidEngagementID(t *testing.T) {
	creds := newStubAzureCreds()
	reg, _ := NewAzureKVRegistry(AzureKVConfig{
		VaultURL:    "https://test-vault.vault.azure.net/",
		Credentials: creds,
	})
	cases := []string{"", ".", "..", "../etc/passwd", "eng/with/slash", "eng with space"}
	for _, id := range cases {
		if _, err := reg.Generate(id); err == nil {
			t.Errorf("expected rejection for bad id %q", id)
		}
	}
}

func TestNewAzureKVRegistry_ValidatesConfig(t *testing.T) {
	cases := []AzureKVConfig{
		{}, // empty
		{VaultURL: "http://insecure.example.com/", Credentials: newStubAzureCreds()},
		{VaultURL: "https://vault.example.com/"}, // missing credentials
	}
	for i, cfg := range cases {
		if _, err := NewAzureKVRegistry(cfg); err == nil {
			t.Errorf("case %d: expected validation error", i)
		} else if !errors.Is(err, ErrAzureKVNotConfigured) {
			t.Errorf("case %d: expected ErrAzureKVNotConfigured, got %v", i, err)
		}
	}
}

func TestParseAzureKVSource_Variants(t *testing.T) {
	cases := []struct {
		in       string
		wantURL  string
		wantPrfx string
		wantErr  bool
	}{
		{"azure-keyvault://my.vault.azure.net/", "https://my.vault.azure.net/", DefaultAzureSecretPrefix, false},
		{"azure-keyvault://my.vault.usgovcloudapi.net/", "https://my.vault.usgovcloudapi.net/", DefaultAzureSecretPrefix, false},
		{"azure-keyvault://my.vault.azure.net/?secret_prefix=team-a-", "https://my.vault.azure.net/", "team-a-", false},
		{"azure-keyvault://", "", "", true},
		{"disk:///some/path", "", "", true},
		{"", "", "", true},
	}
	for _, tc := range cases {
		cfg, err := ParseAzureKVSource(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("%q: expected error", tc.in)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: unexpected error %v", tc.in, err)
			continue
		}
		if cfg.VaultURL != tc.wantURL {
			t.Errorf("%q: VaultURL = %q, want %q", tc.in, cfg.VaultURL, tc.wantURL)
		}
		if cfg.SecretPrefix != tc.wantPrfx {
			t.Errorf("%q: SecretPrefix = %q, want %q", tc.in, cfg.SecretPrefix, tc.wantPrfx)
		}
	}
}

func TestAzureKVRegistry_BuildReference_Shape(t *testing.T) {
	reg, _ := NewAzureKVRegistry(AzureKVConfig{
		VaultURL:    "https://vault.example.com/",
		Credentials: newStubAzureCreds(),
	})
	ref := reg.buildReference("auspex-engagement-eng-xyz")
	want := "azure-keyvault://vault.example.com/auspex-engagement-eng-xyz"
	if ref != want {
		t.Errorf("ref = %q, want %q", ref, want)
	}
}
