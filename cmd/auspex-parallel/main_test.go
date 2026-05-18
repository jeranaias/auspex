package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeControl is a stub control plane that records every /run request
// and emits a canned AgentRunResponse. Lets us verify parallelism
// (in-flight count) + correct request shape without a live Gemma server.
type fakeControl struct {
	mu          sync.Mutex
	calls       int64
	inflight    int64
	maxInflight int64
	bodies      map[string]string // engagement_id -> request body
	delay       time.Duration
}

func newFakeControl(delay time.Duration) *fakeControl {
	return &fakeControl{
		bodies: map[string]string{},
		delay:  delay,
	}
}

func (f *fakeControl) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&f.calls, 1)
		cur := atomic.AddInt64(&f.inflight, 1)
		for {
			max := atomic.LoadInt64(&f.maxInflight)
			if cur <= max || atomic.CompareAndSwapInt64(&f.maxInflight, max, cur) {
				break
			}
		}

		// Read body so the test can assert on it.
		body, _ := io.ReadAll(r.Body)
		parts := strings.Split(r.URL.Path, "/")
		engagementID := ""
		for i := range parts {
			if parts[i] == "engagements" && i+1 < len(parts) {
				engagementID = parts[i+1]
			}
		}
		f.mu.Lock()
		f.bodies[engagementID] = string(body)
		f.mu.Unlock()

		if f.delay > 0 {
			time.Sleep(f.delay)
		}
		atomic.AddInt64(&f.inflight, -1)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"plan_id":               "plan-" + engagementID,
			"executed":              7,
			"refused":               0,
			"escalated_to_operator": false,
			"narrative_bytes":       1234,
		})
	})
}

func TestRunParallel_HappyPath(t *testing.T) {
	fc := newFakeControl(100 * time.Millisecond)
	srv := httptest.NewServer(fc.handler())
	defer srv.Close()

	manifestPath := writeManifest(t, []EngagementSpec{
		{EngagementID: "eng-A", Goal: "do thing A"},
		{EngagementID: "eng-B", Goal: "do thing B"},
		{EngagementID: "eng-C", Goal: "do thing C"},
		{EngagementID: "eng-D", Goal: "do thing D"},
	})
	outPath := filepath.Join(t.TempDir(), "summary.json")

	opts := &runOpts{
		controlURL:     srv.URL,
		manifestPath:   manifestPath,
		outPath:        outPath,
		parallel:       4,
		requestTimeout: 30 * time.Second,
	}
	var stderr strings.Builder
	if err := runParallel(context.Background(), opts, io.Discard, &stderr); err != nil {
		t.Fatalf("runParallel: %v", err)
	}

	if got := atomic.LoadInt64(&fc.calls); got != 4 {
		t.Errorf("expected 4 control calls, got %d", got)
	}
	if got := atomic.LoadInt64(&fc.maxInflight); got < 2 {
		t.Errorf("expected concurrent requests (in-flight >= 2), got max %d", got)
	}

	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read summary: %v", err)
	}
	var sum Summary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("parse summary: %v", err)
	}
	if sum.OK != 4 || sum.Errors != 0 {
		t.Errorf("summary OK=%d Errors=%d, want 4/0", sum.OK, sum.Errors)
	}
	if sum.Speedup < 1.5 {
		t.Errorf("expected speedup >= 1.5x (4 parallel x 100ms each ~= 100ms wall), got %.2f", sum.Speedup)
	}
	if len(sum.Results) != 4 {
		t.Errorf("results length %d, want 4", len(sum.Results))
	}
}

func TestRunParallel_PropagatesAuthHeader(t *testing.T) {
	var sawToken atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawToken.Store(r.Header.Get("Authorization"))
		_ = json.NewEncoder(w).Encode(map[string]any{"plan_id": "p"})
	}))
	defer srv.Close()

	manifestPath := writeManifest(t, []EngagementSpec{
		{EngagementID: "eng-A", Goal: "g"},
	})
	opts := &runOpts{
		controlURL:     srv.URL,
		token:          "test-bearer-token",
		manifestPath:   manifestPath,
		outPath:        "-",
		parallel:       1,
		requestTimeout: 5 * time.Second,
	}
	_ = runParallel(context.Background(), opts, io.Discard, io.Discard)
	got, _ := sawToken.Load().(string)
	if got != "Bearer test-bearer-token" {
		t.Errorf("auth header = %q, want %q", got, "Bearer test-bearer-token")
	}
}

func TestRunParallel_RequestBodyShape(t *testing.T) {
	fc := newFakeControl(0)
	srv := httptest.NewServer(fc.handler())
	defer srv.Close()

	manifestPath := writeManifest(t, []EngagementSpec{
		{EngagementID: "eng-1", Goal: "the goal", Mode: "orchestrated", MaxReplans: 30, MaxSubtasks: 12},
	})
	opts := &runOpts{
		controlURL:     srv.URL,
		manifestPath:   manifestPath,
		outPath:        "-",
		parallel:       1,
		requestTimeout: 5 * time.Second,
	}
	_ = runParallel(context.Background(), opts, io.Discard, io.Discard)

	fc.mu.Lock()
	body := fc.bodies["eng-1"]
	fc.mu.Unlock()
	if !strings.Contains(body, `"goal":"the goal"`) {
		t.Errorf("body missing goal: %s", body)
	}
	if !strings.Contains(body, `"mode":"orchestrated"`) {
		t.Errorf("body missing mode: %s", body)
	}
	if !strings.Contains(body, `"max_replans":30`) {
		t.Errorf("body missing max_replans: %s", body)
	}
	if !strings.Contains(body, `"max_subtasks":12`) {
		t.Errorf("body missing max_subtasks: %s", body)
	}
}

func TestRunParallel_ErrorsPopulateErrorBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"boom"}`))
	}))
	defer srv.Close()

	manifestPath := writeManifest(t, []EngagementSpec{
		{EngagementID: "eng-A", Goal: "g"},
	})
	outPath := filepath.Join(t.TempDir(), "summary.json")
	opts := &runOpts{
		controlURL:     srv.URL,
		manifestPath:   manifestPath,
		outPath:        outPath,
		parallel:       1,
		requestTimeout: 5 * time.Second,
	}
	if err := runParallel(context.Background(), opts, io.Discard, io.Discard); err != nil {
		t.Fatalf("runParallel: %v", err)
	}

	data, _ := os.ReadFile(outPath)
	var sum Summary
	_ = json.Unmarshal(data, &sum)
	if sum.OK != 0 || sum.Errors != 1 {
		t.Errorf("expected 0 OK / 1 err, got %d/%d", sum.OK, sum.Errors)
	}
	if !strings.Contains(sum.Results[0].ErrorBody, "boom") {
		t.Errorf("ErrorBody missing 'boom': %q", sum.Results[0].ErrorBody)
	}
}

func TestLoadManifest_RejectsMissingFields(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"missing engagement_id", `{"engagements":[{"goal":"g"}]}`},
		{"missing goal", `{"engagements":[{"engagement_id":"eng-x"}]}`},
		{"malformed json", `{not json}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "m.json")
			_ = os.WriteFile(path, []byte(tc.body), 0o644)
			if _, err := loadManifest(path); err == nil {
				t.Error("expected error")
			}
		})
	}
}

func writeManifest(t *testing.T, engs []EngagementSpec) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "manifest.json")
	data, _ := json.Marshal(Manifest{Engagements: engs})
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	return path
}
