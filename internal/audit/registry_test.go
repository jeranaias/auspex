package audit

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestDiskRegistry_ForCreatesPerEngagementChainAndKey(t *testing.T) {
	dir := t.TempDir()
	chainRoot := filepath.Join(dir, "chains")
	keyDir := filepath.Join(dir, "keys")

	reg, err := NewDiskRegistry(chainRoot, keyDir)
	if err != nil {
		t.Fatalf("NewDiskRegistry: %v", err)
	}
	defer reg.Close()

	w1, err := reg.For("ENG-A")
	if err != nil {
		t.Fatalf("For ENG-A: %v", err)
	}
	if _, err := w1.Append(Entry{EngagementID: "ENG-A", Kind: KindStateTransition}); err != nil {
		t.Fatalf("append A: %v", err)
	}

	w2, err := reg.For("ENG-B")
	if err != nil {
		t.Fatalf("For ENG-B: %v", err)
	}
	if _, err := w2.Append(Entry{EngagementID: "ENG-B", Kind: KindStateTransition}); err != nil {
		t.Fatalf("append B: %v", err)
	}

	if w1 == w2 {
		t.Fatal("DiskRegistry returned the same writer for two engagements")
	}

	for _, id := range []string{"ENG-A", "ENG-B"} {
		chainPath := filepath.Join(chainRoot, id, "chain.jsonl")
		if _, err := os.Stat(chainPath); err != nil {
			t.Fatalf("chain not written for %s: %v", id, err)
		}
		keyPath := filepath.Join(keyDir, id+".hex")
		info, err := os.Stat(keyPath)
		if err != nil {
			t.Fatalf("key not written for %s: %v", id, err)
		}
		// On Windows mode bits don't reflect ACLs but should still be set.
		if info.Mode().IsRegular() == false {
			t.Fatalf("key %s should be a regular file", keyPath)
		}
	}
}

func TestDiskRegistry_ReturnsCachedWriter(t *testing.T) {
	dir := t.TempDir()
	reg, err := NewDiskRegistry(filepath.Join(dir, "c"), filepath.Join(dir, "k"))
	if err != nil {
		t.Fatalf("NewDiskRegistry: %v", err)
	}
	defer reg.Close()

	w1, err := reg.For("ENG-1")
	if err != nil {
		t.Fatalf("first For: %v", err)
	}
	w2, err := reg.For("ENG-1")
	if err != nil {
		t.Fatalf("second For: %v", err)
	}
	if w1 != w2 {
		t.Fatal("DiskRegistry should return the cached writer for the same engagement")
	}
}

func TestDiskRegistry_RecoversFromExistingKey(t *testing.T) {
	dir := t.TempDir()
	chainRoot := filepath.Join(dir, "c")
	keyDir := filepath.Join(dir, "k")

	reg1, err := NewDiskRegistry(chainRoot, keyDir)
	if err != nil {
		t.Fatalf("NewDiskRegistry 1: %v", err)
	}
	w1, err := reg1.For("ENG-X")
	if err != nil {
		t.Fatalf("first For: %v", err)
	}
	first, err := w1.Append(Entry{EngagementID: "ENG-X", Kind: KindStateTransition})
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	reg1.Close()

	// Reopen with a fresh registry; it should reuse the on-disk key and
	// continue the chain.
	reg2, err := NewDiskRegistry(chainRoot, keyDir)
	if err != nil {
		t.Fatalf("NewDiskRegistry 2: %v", err)
	}
	defer reg2.Close()

	w2, err := reg2.For("ENG-X")
	if err != nil {
		t.Fatalf("reopen For: %v", err)
	}
	if got := w2.Sequence(); got != first.Sequence+1 {
		t.Fatalf("expected next sequence %d, got %d", first.Sequence+1, got)
	}
	if got := w2.Head(); got != first.ThisHMAC {
		t.Fatalf("expected head %s, got %s", first.ThisHMAC, got)
	}
}

func TestDiskRegistry_ConcurrentForSameEngagement(t *testing.T) {
	dir := t.TempDir()
	reg, err := NewDiskRegistry(filepath.Join(dir, "c"), filepath.Join(dir, "k"))
	if err != nil {
		t.Fatalf("NewDiskRegistry: %v", err)
	}
	defer reg.Close()

	const goroutines = 16
	results := make([]*Writer, goroutines)
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func(idx int) {
			defer wg.Done()
			w, err := reg.For("ENG-CONCURRENT")
			if err != nil {
				t.Errorf("For: %v", err)
				return
			}
			results[idx] = w
		}(i)
	}
	wg.Wait()

	for i := 1; i < goroutines; i++ {
		if results[i] != results[0] {
			t.Fatalf("goroutine %d got a different writer than goroutine 0", i)
		}
	}
}

func TestDiskRegistry_RejectsUnsafeEngagementID(t *testing.T) {
	dir := t.TempDir()
	reg, err := NewDiskRegistry(filepath.Join(dir, "c"), filepath.Join(dir, "k"))
	if err != nil {
		t.Fatalf("NewDiskRegistry: %v", err)
	}
	defer reg.Close()

	bad := []string{
		"",
		"..",
		".",
		".hidden",
		"a/b",
		`a\b`,
		"with space",
		"with\x00nul",
	}
	for _, id := range bad {
		if _, err := reg.For(id); !errors.Is(err, ErrInvalidEngagementID) {
			t.Errorf("For(%q): expected ErrInvalidEngagementID, got %v", id, err)
		}
	}
}

func TestDiskRegistry_ClosedRegistryRefuses(t *testing.T) {
	dir := t.TempDir()
	reg, err := NewDiskRegistry(filepath.Join(dir, "c"), filepath.Join(dir, "k"))
	if err != nil {
		t.Fatalf("NewDiskRegistry: %v", err)
	}
	if _, err := reg.For("ENG-Z"); err != nil {
		t.Fatalf("For pre-close: %v", err)
	}
	reg.Close()
	if _, err := reg.For("ENG-Z"); !errors.Is(err, ErrRegistryClosed) {
		t.Fatalf("post-close For: expected ErrRegistryClosed, got %v", err)
	}
	// Double-close is a no-op.
	reg.Close()
}

func TestDiskRegistry_VerifyAuthenticatesPerEngagementChain(t *testing.T) {
	dir := t.TempDir()
	reg, err := NewDiskRegistry(filepath.Join(dir, "c"), filepath.Join(dir, "k"))
	if err != nil {
		t.Fatalf("NewDiskRegistry: %v", err)
	}
	defer reg.Close()

	wA, err := reg.For("ENG-A")
	if err != nil {
		t.Fatalf("For: %v", err)
	}
	if _, err := wA.Append(Entry{EngagementID: "ENG-A", Kind: KindStateTransition}); err != nil {
		t.Fatalf("append: %v", err)
	}

	resA, err := reg.Verify("ENG-A")
	if err != nil {
		t.Fatalf("Verify ENG-A: %v", err)
	}
	if !resA.Valid || resA.EntryCount != 1 {
		t.Fatalf("Verify ENG-A: valid=%v count=%d", resA.Valid, resA.EntryCount)
	}

	// ChainPath surfaces the same path the writer is using.
	cp, err := reg.ChainPath("ENG-A")
	if err != nil {
		t.Fatalf("ChainPath: %v", err)
	}
	if cp != wA.path {
		t.Fatalf("ChainPath = %q, writer path = %q", cp, wA.path)
	}

	// Verify on an engagement with no key on disk is an error (not a
	// silent allow-empty).
	if _, err := reg.Verify("ENG-NEVER"); err == nil {
		t.Fatal("Verify on never-opened engagement should error")
	}
}

func TestSharedRegistry_VerifyAndChainPath(t *testing.T) {
	dir := t.TempDir()
	chainPath := filepath.Join(dir, "shared.jsonl")
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 7)
	}
	w, err := NewWriter(chainPath, key)
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	if _, err := w.Append(Entry{EngagementID: "ENG-X", Kind: KindStateTransition}); err != nil {
		t.Fatalf("append: %v", err)
	}

	reg := NewSharedRegistry(w)
	defer reg.Close()

	got, err := reg.ChainPath("ENG-X")
	if err != nil {
		t.Fatalf("ChainPath: %v", err)
	}
	if got != chainPath {
		t.Fatalf("ChainPath = %q, want %q", got, chainPath)
	}
	res, err := reg.Verify("ENG-X")
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.Valid || res.EntryCount != 1 {
		t.Fatalf("Verify: valid=%v count=%d", res.Valid, res.EntryCount)
	}
}

func TestSharedRegistry_AlwaysReturnsSameWriter(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "key.bin")
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	if err := os.WriteFile(keyPath, key, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	chainPath := filepath.Join(dir, "shared.jsonl")
	w, err := NewWriter(chainPath, key)
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}

	reg := NewSharedRegistry(w)
	defer reg.Close()

	a, err := reg.For("ENG-A")
	if err != nil {
		t.Fatalf("For A: %v", err)
	}
	b, err := reg.For("ENG-B")
	if err != nil {
		t.Fatalf("For B: %v", err)
	}
	if a != b {
		t.Fatal("SharedRegistry should return the same writer for any engagement")
	}
}
