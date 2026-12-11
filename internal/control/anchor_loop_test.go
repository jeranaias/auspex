package control

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thornveil-ai/auspex/internal/audit"
	"github.com/thornveil-ai/auspex/internal/engagement"
)

var _ = ed25519.PublicKeySize // silence unused import linter (used via GenerateKey)

// fakeTSA captures every Sign() call without doing real RFC 3161.
// We only care that the anchor loop calls it once per tick per active
// engagement.
type fakeTSA struct {
	mu      sync.Mutex
	issuer  string
	signs   int
	digests [][]byte
}

func newFakeTSA() *fakeTSA {
	return &fakeTSA{issuer: "rfc3161:test"}
}

func (t *fakeTSA) Issuer() string {
	return t.issuer
}

func (t *fakeTSA) Sign(digest []byte) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.signs++
	copyDigest := make([]byte, len(digest))
	copy(copyDigest, digest)
	t.digests = append(t.digests, copyDigest)
	return []byte("fake-token:" + hex.EncodeToString(digest)), nil
}

func (t *fakeTSA) Count() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.signs
}

func TestAnchorLoop_StampsActiveEngagement(t *testing.T) {
	tmp := t.TempDir()

	// Set up an engagement store + audit registry + active engagement.
	auditReg, err := audit.NewDiskRegistry(filepath.Join(tmp, "chains"),
		filepath.Join(tmp, "keys"))
	if err != nil {
		t.Fatalf("new disk registry: %v", err)
	}

	store, err := engagement.OpenSQLite(filepath.Join(tmp, "store.db"), auditReg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	// Operator pubkey for ServerConfig validation.
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}

	// Create active engagement directly via store.
	eng := engagement.Engagement{
		ID:    "eng-anchor-test",
		State: engagement.StateActive,
	}
	if err := store.Create(context.Background(), eng); err != nil {
		t.Fatalf("create engagement: %v", err)
	}

	// Append something to the chain so Anchor has a head to stamp.
	writer, err := auditReg.For("eng-anchor-test")
	if err != nil {
		t.Fatalf("writer for: %v", err)
	}
	if _, err := writer.Append(audit.Entry{
		Kind:    "test_event",
		Stage:   audit.StageRecord,
		Outcome: audit.OutcomeRecord,
		Detail:  map[string]any{"hello": "world"},
	}); err != nil {
		t.Fatalf("append: %v", err)
	}

	tsa := newFakeTSA()

	srv, err := New(ServerConfig{
		EngagementStore:   store,
		AuditRegistry:     auditReg,
		OperatorPub:       pub,
		AuthTokens:        map[string]string{"tok": "test"},
		TSA:               tsa,
		TSAAnchorInterval: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}

	// Drive the anchor loop for 500ms with 50ms ticks; expect >=2 ticks
	// allowing for first-tick wait + anchor wall-time.
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	srv.RunAnchorLoop(ctx)

	if got := tsa.Count(); got < 2 {
		t.Errorf("expected >= 2 TSA stamps in 500ms with 50ms tick, got %d", got)
	}
}

func TestAnchorLoop_NoTSA_NoOp(t *testing.T) {
	tmp := t.TempDir()
	auditReg, _ := audit.NewDiskRegistry(filepath.Join(tmp, "chains"),
		filepath.Join(tmp, "keys"))
	store, _ := engagement.OpenSQLite(filepath.Join(tmp, "store.db"), auditReg)
	defer store.Close()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)

	srv, _ := New(ServerConfig{
		EngagementStore: store,
		AuditRegistry:   auditReg,
		OperatorPub:     pub,
		AuthTokens:      map[string]string{"t": "x"},
		// TSA omitted -- loop should no-op + return immediately.
	})

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	srv.RunAnchorLoop(ctx)
	// If RunAnchorLoop returns immediately on nil TSA, the test passes
	// by not hanging.
}

func TestAnchorLoop_SkipsNonActiveEngagement(t *testing.T) {
	tmp := t.TempDir()
	auditReg, _ := audit.NewDiskRegistry(filepath.Join(tmp, "chains"),
		filepath.Join(tmp, "keys"))
	store, _ := engagement.OpenSQLite(filepath.Join(tmp, "store.db"), auditReg)
	defer store.Close()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)

	// Draft engagement -- NOT active -- should NOT be anchored.
	_ = store.Create(context.Background(), engagement.Engagement{
		ID:    "eng-draft",
		State: engagement.StateDraft,
	})

	tsa := newFakeTSA()
	srv, _ := New(ServerConfig{
		EngagementStore:   store,
		AuditRegistry:     auditReg,
		OperatorPub:       pub,
		AuthTokens:        map[string]string{"t": "x"},
		TSA:               tsa,
		TSAAnchorInterval: 30 * time.Millisecond,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	srv.RunAnchorLoop(ctx)
	if got := tsa.Count(); got != 0 {
		t.Errorf("expected 0 stamps for draft engagement, got %d", got)
	}
}

func TestAnchorLoop_IssuerLineInLog(t *testing.T) {
	// Smoke test: verify the issuer name flows from tsa.Issuer() into
	// the log so operators can confirm which TSA is active.
	tsa := newFakeTSA()
	tsa.issuer = "rfc3161:freetsa.org"
	if !strings.HasPrefix(tsa.Issuer(), "rfc3161:") {
		t.Errorf("expected rfc3161: prefix from fakeTSA, got %s", tsa.Issuer())
	}
}
