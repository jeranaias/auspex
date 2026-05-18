package interop

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// stubCalderaClient is an in-memory CalderaMCPClient for tests. Tracks
// every call so tests can assert invocation count + ordering.
type stubCalderaClient struct {
	mu             sync.Mutex
	abilities      []CalderaAbility
	results        map[string]*CalderaInvocationResult
	listCalls      int
	invokeCalls    int
	invokeAbility  string
	invokeTarget   string
	listErr        error
	invokeErr      error
}

func newStubCalderaClient() *stubCalderaClient {
	return &stubCalderaClient{
		results: map[string]*CalderaInvocationResult{},
		abilities: []CalderaAbility{
			{
				ID: "ab-001", Name: "discover-admin-shares",
				Tactic: "discovery", TechniqueID: "T1135",
				Platforms: []string{"windows"}, Executor: "psh",
			},
			{
				ID: "ab-002", Name: "kerberoast",
				Tactic: "credential-access", TechniqueID: "T1558.003",
				Platforms: []string{"windows", "linux"}, Executor: "psh",
			},
			{
				ID: "ab-003", Name: "linux-enum",
				Tactic: "discovery", TechniqueID: "T1018",
				Platforms: []string{"linux"}, Executor: "sh",
			},
		},
	}
}

func (s *stubCalderaClient) ListAbilities(ctx context.Context) ([]CalderaAbility, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.listCalls++
	if s.listErr != nil {
		return nil, s.listErr
	}
	out := make([]CalderaAbility, len(s.abilities))
	copy(out, s.abilities)
	return out, nil
}

func (s *stubCalderaClient) InvokeAbility(ctx context.Context, abilityID, target string) (*CalderaInvocationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.invokeCalls++
	s.invokeAbility = abilityID
	s.invokeTarget = target
	if s.invokeErr != nil {
		return nil, s.invokeErr
	}
	if r, ok := s.results[abilityID]; ok {
		return r, nil
	}
	// Default result.
	start := time.Now().UTC().Truncate(time.Second)
	return &CalderaInvocationResult{
		AbilityID:   abilityID,
		Target:      target,
		Stdout:      "default-stdout for " + abilityID,
		Stderr:      "",
		ExitCode:    0,
		StartedAt:   start,
		CompletedAt: start.Add(3 * time.Second),
	}, nil
}

func TestNewAdapter_RequiresClient(t *testing.T) {
	_, err := NewCalderaMCPAdapter(nil)
	if !errors.Is(err, ErrCalderaNotConfigured) {
		t.Errorf("expected ErrCalderaNotConfigured, got %v", err)
	}
}

func TestAdapter_RefreshCatalog_BuildsIndexes(t *testing.T) {
	stub := newStubCalderaClient()
	a, _ := NewCalderaMCPAdapter(stub)
	if err := a.RefreshCatalog(context.Background()); err != nil {
		t.Fatalf("RefreshCatalog: %v", err)
	}
	if stub.listCalls != 1 {
		t.Errorf("expected 1 listCalls, got %d", stub.listCalls)
	}

	// byID lookup.
	a.mu.RLock()
	if _, ok := a.byID["ab-001"]; !ok {
		t.Error("byID missing ab-001")
	}
	if len(a.byTechID["T1135"]) != 1 {
		t.Errorf("byTechID[T1135] expected 1, got %d", len(a.byTechID["T1135"]))
	}
	a.mu.RUnlock()
}

func TestAdapter_FindByTechnique_PlatformFilter(t *testing.T) {
	stub := newStubCalderaClient()
	a, _ := NewCalderaMCPAdapter(stub)
	_ = a.RefreshCatalog(context.Background())

	// T1018 has one ability, linux only.
	got := a.FindByTechnique("T1018", "linux")
	if len(got) != 1 || got[0].ID != "ab-003" {
		t.Errorf("expected ab-003 for T1018/linux, got %+v", got)
	}

	// T1018 + windows should match nothing.
	got = a.FindByTechnique("T1018", "windows")
	if len(got) != 0 {
		t.Errorf("expected no match for T1018/windows, got %+v", got)
	}

	// T1558.003 supports both -- platform filter on linux matches.
	got = a.FindByTechnique("T1558.003", "linux")
	if len(got) != 1 || got[0].ID != "ab-002" {
		t.Errorf("expected ab-002 for T1558.003/linux, got %+v", got)
	}

	// Empty platform = match any platform.
	got = a.FindByTechnique("T1135", "")
	if len(got) != 1 {
		t.Errorf("expected 1 ability for T1135 with no platform filter, got %d", len(got))
	}
}

func TestAdapter_Invoke_EmitsThreeFindings(t *testing.T) {
	stub := newStubCalderaClient()
	stub.results["ab-001"] = &CalderaInvocationResult{
		AbilityID: "ab-001",
		Stdout:    "Shares discovered: ADMIN$, C$, IPC$",
		ExitCode:  0,
		StartedAt: time.Date(2026, 5, 17, 12, 0, 0, 0, time.UTC),
		CompletedAt: time.Date(2026, 5, 17, 12, 0, 5, 0, time.UTC),
	}
	a, _ := NewCalderaMCPAdapter(stub)
	_ = a.RefreshCatalog(context.Background())

	out, err := a.Invoke(context.Background(), "ab-001", "10.20.0.10")
	if err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	if out.ExitCode != 0 {
		t.Errorf("exit code = %d, want 0", out.ExitCode)
	}
	if len(out.Findings) != 3 {
		t.Fatalf("expected 3 findings, got %d", len(out.Findings))
	}
	kinds := map[string]bool{}
	for _, f := range out.Findings {
		kinds[f.Kind] = true
	}
	for _, want := range []string{"caldera_invocation", "attck_reference", "shell_exec_output"} {
		if !kinds[want] {
			t.Errorf("missing finding kind %q", want)
		}
	}

	// caldera_invocation must carry duration_ms.
	for _, f := range out.Findings {
		if f.Kind == "caldera_invocation" {
			if dms, ok := f.Detail["duration_ms"].(int64); !ok || dms != 5000 {
				t.Errorf("expected duration_ms=5000, got %v", f.Detail["duration_ms"])
			}
		}
		if f.Kind == "attck_reference" {
			if tid, _ := f.Detail["technique_id"].(string); tid != "T1135" {
				t.Errorf("expected technique_id=T1135, got %v", f.Detail["technique_id"])
			}
		}
	}
}

func TestAdapter_Invoke_UnknownAbility(t *testing.T) {
	stub := newStubCalderaClient()
	a, _ := NewCalderaMCPAdapter(stub)
	_ = a.RefreshCatalog(context.Background())
	_, err := a.Invoke(context.Background(), "does-not-exist", "10.20.0.10")
	if !errors.Is(err, ErrCalderaAbilityNotFound) {
		t.Errorf("expected ErrCalderaAbilityNotFound, got %v", err)
	}
}

func TestAdapter_Invoke_ClientError(t *testing.T) {
	stub := newStubCalderaClient()
	stub.invokeErr = errors.New("mcp transport failure")
	a, _ := NewCalderaMCPAdapter(stub)
	_ = a.RefreshCatalog(context.Background())
	_, err := a.Invoke(context.Background(), "ab-001", "10.20.0.10")
	if err == nil || !strings.Contains(err.Error(), "mcp transport failure") {
		t.Errorf("expected wrapped transport error, got %v", err)
	}
}

func TestAdapter_RefreshCatalog_ListError(t *testing.T) {
	stub := newStubCalderaClient()
	stub.listErr = errors.New("rpc timeout")
	a, _ := NewCalderaMCPAdapter(stub)
	err := a.RefreshCatalog(context.Background())
	if err == nil || !strings.Contains(err.Error(), "rpc timeout") {
		t.Errorf("expected wrapped list error, got %v", err)
	}
}

func TestPlatformMatches_CaseInsensitive(t *testing.T) {
	if !platformMatches([]string{"Windows"}, "windows") {
		t.Error("expected Windows/windows to match")
	}
	if !platformMatches([]string{"LINUX"}, "Linux") {
		t.Error("expected LINUX/Linux to match")
	}
	if platformMatches([]string{"linux"}, "windows") {
		t.Error("expected linux/windows to NOT match")
	}
	if !platformMatches([]string{"linux"}, "") {
		t.Error("expected empty want to always match")
	}
}
