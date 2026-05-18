package interop

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// stubAGTClient is an in-memory AGTClient for tests. Records every
// submit + lets the test control health-check response + per-event
// acknowledgement shape.
type stubAGTClient struct {
	mu          sync.Mutex
	submissions []AGTSubmission
	healthErr   error
	healthResp  *AGTHealth
	ackShape    func(ev AGTSubmission) (*AGTAcknowledgement, error)
	submitErr   error
	healthCalls int64
}

func newStubAGT() *stubAGTClient {
	return &stubAGTClient{
		healthResp: &AGTHealth{Status: "ok", AGTVersion: "1.2.0", AuthRequired: false},
		ackShape: func(ev AGTSubmission) (*AGTAcknowledgement, error) {
			return &AGTAcknowledgement{
				Status:         "accepted",
				AGTSessionID:   "agt-session-" + ev.EngagementID,
				AGTEventID:     "agt-event-" + ev.HMACDigest,
				AcknowledgedAt: time.Now().UTC(),
			}, nil
		},
	}
}

func (s *stubAGTClient) HealthCheck(ctx context.Context) (*AGTHealth, error) {
	atomic.AddInt64(&s.healthCalls, 1)
	if s.healthErr != nil {
		return nil, s.healthErr
	}
	return s.healthResp, nil
}

func (s *stubAGTClient) Submit(ctx context.Context, ev AGTSubmission) (*AGTAcknowledgement, error) {
	s.mu.Lock()
	s.submissions = append(s.submissions, ev)
	s.mu.Unlock()
	if s.submitErr != nil {
		return nil, s.submitErr
	}
	return s.ackShape(ev)
}

func TestNewAGTAdapter_RequiresClient(t *testing.T) {
	_, err := NewAGTAdapter(nil)
	if !errors.Is(err, ErrAGTNotConfigured) {
		t.Errorf("expected ErrAGTNotConfigured, got %v", err)
	}
}

func TestAGTAdapter_HealthCheck_OK(t *testing.T) {
	stub := newStubAGT()
	a, _ := NewAGTAdapter(stub)
	h, err := a.HealthCheck(context.Background())
	if err != nil {
		t.Fatalf("HealthCheck: %v", err)
	}
	if h.Status != "ok" || h.AGTVersion != "1.2.0" {
		t.Errorf("unexpected health: %+v", h)
	}
}

func TestAGTAdapter_HealthCheck_DegradedSurfacesError(t *testing.T) {
	stub := newStubAGT()
	stub.healthResp = &AGTHealth{Status: "degraded"}
	a, _ := NewAGTAdapter(stub)
	_, err := a.HealthCheck(context.Background())
	if !errors.Is(err, ErrAGTHealthDegraded) {
		t.Errorf("expected ErrAGTHealthDegraded, got %v", err)
	}
}

func TestAGTAdapter_Submit_Accepted(t *testing.T) {
	stub := newStubAGT()
	a, _ := NewAGTAdapter(stub)
	ev := MakeSubmission("eng-A", "strategist", "check_result", "allow",
		"sha256:abc", "hmac:def", map[string]any{"target": "10.20.0.10"})
	ack, err := a.Submit(context.Background(), ev)
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if ack.Status != "accepted" {
		t.Errorf("ack.Status = %q, want accepted", ack.Status)
	}
	stats := a.Stats()
	if stats.Submitted != 1 || stats.Accepted != 1 {
		t.Errorf("stats = %+v, want Submitted=1 Accepted=1", stats)
	}
}

func TestAGTAdapter_Submit_Rejected(t *testing.T) {
	stub := newStubAGT()
	stub.ackShape = func(ev AGTSubmission) (*AGTAcknowledgement, error) {
		return &AGTAcknowledgement{
			Status:         "rejected",
			RejectReason:   "engagement outside AGT scope",
			AcknowledgedAt: time.Now().UTC(),
		}, nil
	}
	a, _ := NewAGTAdapter(stub)
	_, err := a.Submit(context.Background(), MakeSubmission("eng-X", "strategist", "check_result", "allow", "", "", nil))
	if !errors.Is(err, ErrAGTRejected) {
		t.Errorf("expected ErrAGTRejected, got %v", err)
	}
	stats := a.Stats()
	if stats.Rejected != 1 {
		t.Errorf("stats.Rejected = %d, want 1", stats.Rejected)
	}
}

func TestAGTAdapter_Submit_Queued(t *testing.T) {
	stub := newStubAGT()
	stub.ackShape = func(ev AGTSubmission) (*AGTAcknowledgement, error) {
		return &AGTAcknowledgement{Status: "queued", AGTEventID: "q-001"}, nil
	}
	a, _ := NewAGTAdapter(stub)
	ack, err := a.Submit(context.Background(), MakeSubmission("eng-Q", "executor", "tool_invocation", "allow", "", "", nil))
	if err != nil {
		t.Fatalf("Submit (queued): %v", err)
	}
	if ack.Status != "queued" {
		t.Errorf("ack.Status = %q, want queued", ack.Status)
	}
	if a.Stats().Queued != 1 {
		t.Errorf("stats.Queued = %d, want 1", a.Stats().Queued)
	}
}

func TestAGTAdapter_Submit_TransportError(t *testing.T) {
	stub := newStubAGT()
	stub.submitErr = errors.New("agt offline")
	a, _ := NewAGTAdapter(stub)
	_, err := a.Submit(context.Background(), MakeSubmission("eng-T", "strategist", "check_result", "allow", "", "", nil))
	if err == nil {
		t.Fatal("expected transport error")
	}
	if a.Stats().Failed != 1 {
		t.Errorf("stats.Failed = %d, want 1", a.Stats().Failed)
	}
}

func TestAGTAdapter_Submit_UnknownAckStatus(t *testing.T) {
	stub := newStubAGT()
	stub.ackShape = func(ev AGTSubmission) (*AGTAcknowledgement, error) {
		return &AGTAcknowledgement{Status: "🤷"}, nil
	}
	a, _ := NewAGTAdapter(stub)
	_, err := a.Submit(context.Background(), MakeSubmission("eng-U", "strategist", "check_result", "allow", "", "", nil))
	if err == nil {
		t.Fatal("expected unknown-ack error")
	}
	if a.Stats().Failed != 1 {
		t.Errorf("stats.Failed = %d, want 1", a.Stats().Failed)
	}
}

func TestMakeSubmission_PopulatesEmittedAt(t *testing.T) {
	ev := MakeSubmission("eng-Z", "executor", "check_result", "allow", "h", "d", nil)
	if ev.EmittedAt.IsZero() {
		t.Error("EmittedAt should be auto-populated")
	}
	if ev.EngagementID != "eng-Z" {
		t.Errorf("EngagementID = %q, want eng-Z", ev.EngagementID)
	}
}

func TestAGTAdapter_Submit_ParallelStatsCorrect(t *testing.T) {
	stub := newStubAGT()
	a, _ := NewAGTAdapter(stub)
	const N = 20
	var wg sync.WaitGroup
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = a.Submit(context.Background(),
				MakeSubmission("eng-P", "strategist", "check_result", "allow", "", "", nil))
		}()
	}
	wg.Wait()
	stats := a.Stats()
	if stats.Submitted != N || stats.Accepted != N {
		t.Errorf("parallel stats = %+v, want Submitted/Accepted=%d", stats, N)
	}
}
