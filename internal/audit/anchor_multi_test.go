package audit

import (
	"errors"
	"strings"
	"testing"
)

// stubTSA is a controllable TSA for MultiTSA tests.
type stubTSA struct {
	issuer string
	err    error
	token  []byte
	calls  int
}

func (s *stubTSA) Issuer() string { return s.issuer }
func (s *stubTSA) Sign(digest []byte) ([]byte, error) {
	s.calls++
	if s.err != nil {
		return nil, s.err
	}
	return s.token, nil
}

// TestMultiTSA_PrimaryWinsWhenHealthy confirms the happy path:
// when the primary returns a token, fallbacks are never tried.
func TestMultiTSA_PrimaryWinsWhenHealthy(t *testing.T) {
	primary := &stubTSA{issuer: "rfc3161:primary", token: []byte("token-A")}
	fb1 := &stubTSA{issuer: "rfc3161:fb1", token: []byte("token-B")}
	fb2 := &stubTSA{issuer: "rfc3161:fb2", token: []byte("token-C")}

	m, err := NewMultiTSA(primary, fb1, fb2)
	if err != nil {
		t.Fatal(err)
	}
	got, err := m.Sign([]byte("digest"))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if string(got) != "token-A" {
		t.Errorf("got token %q, want token-A", got)
	}
	if primary.calls != 1 {
		t.Errorf("primary.calls=%d, want 1", primary.calls)
	}
	if fb1.calls != 0 || fb2.calls != 0 {
		t.Errorf("fallbacks called when primary OK: fb1=%d fb2=%d", fb1.calls, fb2.calls)
	}
	if got := m.IssuerOfLastSuccess(); got != "rfc3161:primary" {
		t.Errorf("IssuerOfLastSuccess=%q, want rfc3161:primary", got)
	}
}

// TestMultiTSA_FailoverToFallback confirms a failing primary
// triggers fallback walk. The first healthy fallback wins.
func TestMultiTSA_FailoverToFallback(t *testing.T) {
	primary := &stubTSA{issuer: "rfc3161:primary", err: errors.New("connection refused")}
	fb1 := &stubTSA{issuer: "rfc3161:fb1", err: errors.New("503 service unavailable")}
	fb2 := &stubTSA{issuer: "rfc3161:fb2", token: []byte("token-C")}

	m, _ := NewMultiTSA(primary, fb1, fb2)
	got, err := m.Sign([]byte("digest"))
	if err != nil {
		t.Fatalf("Sign should have succeeded via fb2: %v", err)
	}
	if string(got) != "token-C" {
		t.Errorf("got token %q, want token-C", got)
	}
	if primary.calls != 1 || fb1.calls != 1 || fb2.calls != 1 {
		t.Errorf("expected all 3 tried: primary=%d fb1=%d fb2=%d",
			primary.calls, fb1.calls, fb2.calls)
	}
	if got := m.IssuerOfLastSuccess(); got != "rfc3161:fb2" {
		t.Errorf("IssuerOfLastSuccess=%q, want rfc3161:fb2", got)
	}
}

// TestMultiTSA_AllFailAggregatedError confirms that when every TSA
// fails, the returned error names every issuer + cause -- so a
// federal investigator can see exactly which TSAs were unreachable
// and why.
func TestMultiTSA_AllFailAggregatedError(t *testing.T) {
	primary := &stubTSA{issuer: "rfc3161:primary", err: errors.New("EOF")}
	fb1 := &stubTSA{issuer: "rfc3161:fb1", err: errors.New("403 forbidden")}
	fb2 := &stubTSA{issuer: "rfc3161:fb2", err: errors.New("connection reset")}

	m, _ := NewMultiTSA(primary, fb1, fb2)
	_, err := m.Sign([]byte("digest"))
	if err == nil {
		t.Fatal("expected error when all TSAs fail")
	}
	msg := err.Error()
	for _, want := range []string{"rfc3161:primary", "rfc3161:fb1", "rfc3161:fb2", "all 3"} {
		if !strings.Contains(msg, want) {
			t.Errorf("aggregate error missing %q: %s", want, msg)
		}
	}
	if got := m.IssuerOfLastSuccess(); got != "" {
		t.Errorf("IssuerOfLastSuccess=%q after all-fail, want empty", got)
	}
}

// TestMultiTSA_NilPrimaryPromotesFallback exercises the convenience
// where Primary=nil + non-empty fallbacks promotes the first
// fallback to primary. Used when the operator wants to configure
// auspex with no required-primary intent ("pick first available").
func TestMultiTSA_NilPrimaryPromotesFallback(t *testing.T) {
	fb1 := &stubTSA{issuer: "rfc3161:fb1", token: []byte("token-B")}
	fb2 := &stubTSA{issuer: "rfc3161:fb2", token: []byte("token-C")}

	m, err := NewMultiTSA(nil, fb1, fb2)
	if err != nil {
		t.Fatal(err)
	}
	if m.Primary != fb1 {
		t.Errorf("expected fb1 promoted to primary")
	}
	if len(m.Fallbacks) != 1 || m.Fallbacks[0] != fb2 {
		t.Errorf("expected fb2 to be the only remaining fallback")
	}
}

// TestMultiTSA_HistoryBounded confirms the SignAttempt history is
// capped (does not grow unbounded across long-running engagements).
func TestMultiTSA_HistoryBounded(t *testing.T) {
	primary := &stubTSA{issuer: "rfc3161:primary", token: []byte("t")}
	m, _ := NewMultiTSA(primary)
	for i := 0; i < multiTSAHistorySize*3; i++ {
		_, _ = m.Sign([]byte("d"))
	}
	if got := len(m.History()); got != multiTSAHistorySize {
		t.Errorf("history len=%d, want %d", got, multiTSAHistorySize)
	}
}

// TestMultiTSA_Issuer_ListsAll confirms the composite Issuer() shows
// every configured TSA so the audit log records the failover scope.
func TestMultiTSA_Issuer_ListsAll(t *testing.T) {
	primary := &stubTSA{issuer: "rfc3161:primary"}
	fb1 := &stubTSA{issuer: "rfc3161:fb1"}
	fb2 := &stubTSA{issuer: "rfc3161:fb2"}

	m, _ := NewMultiTSA(primary, fb1, fb2)
	got := m.Issuer()
	want := "multi-tsa:rfc3161:primary+rfc3161:fb1+rfc3161:fb2"
	if got != want {
		t.Errorf("Issuer()=%q, want %q", got, want)
	}
}

// TestMultiTSA_NilSafe confirms zero-value MultiTSA does not panic.
func TestMultiTSA_NilSafe(t *testing.T) {
	var m *MultiTSA
	if got := m.Issuer(); got != "multi-tsa:unconfigured" {
		t.Errorf("nil Issuer()=%q, want multi-tsa:unconfigured", got)
	}
	if _, err := m.Sign([]byte("x")); err == nil {
		t.Error("expected error on nil Sign")
	}
}

// TestNewMultiTSA_RequiresAtLeastOne checks construction validation.
func TestNewMultiTSA_RequiresAtLeastOne(t *testing.T) {
	if _, err := NewMultiTSA(nil); err == nil {
		t.Error("expected error when nothing is configured")
	}
}
