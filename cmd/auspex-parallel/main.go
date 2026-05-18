// Command auspex-parallel fires N concurrent /run requests against an
// auspex-control HTTP endpoint, aggregating per-engagement outcomes and
// timings into a single summary JSON. Multi-engagement parallel runtime
// at the operator workflow layer; the control plane already supports
// concurrent /run calls per engagement-id, so this is the missing
// orchestration piece for federal-scale campaigns (e.g., 40-task Cybench
// sweep in task-mean-duration + epsilon instead of N x task-mean).
//
// Usage:
//
//	auspex-parallel run \
//	  --control-url https://auspex.internal:8443 \
//	  --token <bearer> \
//	  --manifest engagements.json \
//	  --parallel 8 \
//	  --out summary.json
//
// engagements.json shape:
//
//	{
//	  "engagements": [
//	    {"engagement_id": "eng-2026-05-cybench-001", "goal": "...", "mode": "orchestrated", "max_replans": 30},
//	    {"engagement_id": "eng-2026-05-cybench-002", "goal": "..."}
//	  ]
//	}
//
// Per docs/internal/PATH-FORWARD-2026-05-17.md Phase 3 Day 64-70:
// "auspex-control serve is single-engagement-flow" was inaccurate — the
// control plane already builds a fresh Runner per request. The gap was
// at the client side. This tool fills it.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"
)

// Version is set at link time.
var Version = "v0.1.0-dev"

func main() {
	if err := newRootCmd().Execute(); err != nil {
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:          "auspex-parallel",
		Short:        "Fire concurrent /run requests against auspex-control",
		SilenceUsage: true,
		Version:      Version,
	}
	root.AddCommand(newRunCmd())
	return root
}

// Manifest is the on-disk input format.
type Manifest struct {
	Engagements []EngagementSpec `json:"engagements"`
}

// EngagementSpec is one element of the campaign manifest. Mirrors the
// AgentRunRequest shape on the control plane.
type EngagementSpec struct {
	EngagementID     string `json:"engagement_id"`
	Goal             string `json:"goal"`
	Mode             string `json:"mode,omitempty"`
	MaxReplans       int    `json:"max_replans,omitempty"`
	MaxSubtasks      int    `json:"max_subtasks,omitempty"`
	SandboxContainer string `json:"sandbox_container,omitempty"`
}

// Result is the per-engagement outcome captured by a worker.
type Result struct {
	EngagementID      string    `json:"engagement_id"`
	Status            string    `json:"status"` // "ok" | "error"
	HTTPStatus        int       `json:"http_status,omitempty"`
	StartedAt         time.Time `json:"started_at"`
	CompletedAt       time.Time `json:"completed_at"`
	DurationMS        int64     `json:"duration_ms"`
	Executed          int       `json:"executed,omitempty"`
	Refused           int       `json:"refused,omitempty"`
	EscalatedOperator bool      `json:"escalated_to_operator,omitempty"`
	EscalationReason  string    `json:"escalation_reason,omitempty"`
	PlanID            string    `json:"plan_id,omitempty"`
	NarrativeBytes    int       `json:"narrative_bytes,omitempty"`
	ErrorBody         string    `json:"error_body,omitempty"`
}

// Summary is the aggregate output dropped to --out.
type Summary struct {
	SchemaVersion int       `json:"schema_version"`
	GeneratedAt   time.Time `json:"generated_at"`
	ControlURL    string    `json:"control_url"`
	Parallel      int       `json:"parallel"`
	StartedAt     time.Time `json:"started_at"`
	CompletedAt   time.Time `json:"completed_at"`
	WallclockMS   int64     `json:"wallclock_ms"`
	Engagements   int       `json:"engagements"`
	OK            int       `json:"ok"`
	Errors        int       `json:"errors"`
	FastestMS     int64     `json:"fastest_ms"`
	SlowestMS     int64     `json:"slowest_ms"`
	AverageMS     int64     `json:"average_ms"`
	Speedup       float64   `json:"speedup_vs_sequential"`
	Results       []Result  `json:"results"`
}

type runOpts struct {
	controlURL     string
	token          string
	manifestPath   string
	outPath        string
	parallel       int
	requestTimeout time.Duration
}

func newRunCmd() *cobra.Command {
	var opts runOpts
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run all engagements in the manifest concurrently",
		Long: strings.TrimSpace(`
Reads a manifest JSON of engagement-id + goal pairs and fires them
concurrently against auspex-control's POST /v1/engagements/{id}/run
endpoint. Each worker captures the JSON outcome shape (executed,
refused, plan_id, etc.) plus per-engagement timing.

Bounded concurrency: --parallel caps the number of in-flight requests
so the model server (vLLM) and Docker substrate don't get overrun.
Federal-scale campaigns set --parallel to match available GPU + lab
capacity; sweep N=40 with --parallel=8 = 5 batches of mean-task-duration.

The summary JSON includes a "speedup_vs_sequential" measurement: total
work time / wallclock. Operators present this number when claiming the
multi-engagement scale-out capability.
`),
	}
	cmd.Flags().StringVar(&opts.controlURL, "control-url", "",
		"Base URL of auspex-control (e.g., https://auspex.internal:8443)")
	cmd.Flags().StringVar(&opts.token, "token", "",
		"Bearer token; can also be set via AUSPEX_TOKEN env")
	cmd.Flags().StringVar(&opts.manifestPath, "manifest", "",
		"Path to manifest JSON (or - for stdin)")
	cmd.Flags().StringVarP(&opts.outPath, "out", "o", "-",
		"Path to write summary JSON (- = stdout)")
	cmd.Flags().IntVarP(&opts.parallel, "parallel", "p", 4,
		"Maximum concurrent /run requests")
	cmd.Flags().DurationVar(&opts.requestTimeout, "request-timeout", 60*time.Minute,
		"Per-engagement HTTP request timeout")
	_ = cmd.MarkFlagRequired("control-url")
	_ = cmd.MarkFlagRequired("manifest")

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if opts.token == "" {
			opts.token = os.Getenv("AUSPEX_TOKEN")
		}
		return runParallel(cmd.Context(), &opts, cmd.OutOrStdout(), cmd.ErrOrStderr())
	}
	return cmd
}

// runParallel orchestrates the campaign. Loading the manifest, spinning
// up the worker pool, gathering results, computing the summary.
func runParallel(ctx context.Context, opts *runOpts, stdout, stderr io.Writer) error {
	manifest, err := loadManifest(opts.manifestPath)
	if err != nil {
		return err
	}
	if len(manifest.Engagements) == 0 {
		return fmt.Errorf("manifest has zero engagements")
	}
	if opts.parallel <= 0 {
		opts.parallel = 1
	}
	if opts.parallel > len(manifest.Engagements) {
		opts.parallel = len(manifest.Engagements)
	}

	fmt.Fprintf(stderr, "auspex-parallel: firing %d engagements with parallel=%d against %s\n",
		len(manifest.Engagements), opts.parallel, opts.controlURL)

	client := &http.Client{Timeout: opts.requestTimeout}
	runner := campaignRunner{
		client:     client,
		controlURL: strings.TrimRight(opts.controlURL, "/"),
		token:      opts.token,
		stderr:     stderr,
	}

	jobs := make(chan EngagementSpec, len(manifest.Engagements))
	for _, e := range manifest.Engagements {
		jobs <- e
	}
	close(jobs)

	results := make(chan Result, len(manifest.Engagements))
	var wg sync.WaitGroup

	started := time.Now().UTC()
	for i := 0; i < opts.parallel; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for spec := range jobs {
				results <- runner.runOne(ctx, spec, workerID)
			}
		}(i)
	}
	wg.Wait()
	close(results)
	completed := time.Now().UTC()

	all := make([]Result, 0, len(manifest.Engagements))
	for r := range results {
		all = append(all, r)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].EngagementID < all[j].EngagementID })

	summary := computeSummary(opts, started, completed, all)
	out, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal summary: %w", err)
	}
	if opts.outPath == "-" {
		_, err = stdout.Write(append(out, '\n'))
		return err
	}
	if err := os.WriteFile(opts.outPath, append(out, '\n'), 0o644); err != nil { //nolint:gosec
		return fmt.Errorf("write %s: %w", opts.outPath, err)
	}
	fmt.Fprintf(stderr, "auspex-parallel: %d ok / %d errors in %dms (speedup %.2fx)\n",
		summary.OK, summary.Errors, summary.WallclockMS, summary.Speedup)
	return nil
}

func loadManifest(path string) (*Manifest, error) {
	var data []byte
	var err error
	if path == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(path) //nolint:gosec
	}
	if err != nil {
		return nil, fmt.Errorf("read manifest: %w", err)
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}
	for i, e := range m.Engagements {
		if strings.TrimSpace(e.EngagementID) == "" {
			return nil, fmt.Errorf("manifest entry %d missing engagement_id", i)
		}
		if strings.TrimSpace(e.Goal) == "" {
			return nil, fmt.Errorf("manifest entry %d (%s) missing goal", i, e.EngagementID)
		}
	}
	return &m, nil
}

// campaignRunner holds the shared HTTP machinery so individual workers
// don't redo client setup per call.
//
// stderrMu serializes writes to stderr. Workers run in their own
// goroutines and otherwise race on a non-thread-safe writer (tests
// inject strings.Builder; production stderr is os.Stderr which IS
// thread-safe for write but custom writers may not be).
type campaignRunner struct {
	client     *http.Client
	controlURL string
	token      string
	stderr     io.Writer
	stderrMu   sync.Mutex
}

// logf is the serialized fmt.Fprintf wrapper. All worker-side stderr
// writes go through this to keep concurrent runs race-free.
func (c *campaignRunner) logf(format string, args ...any) {
	c.stderrMu.Lock()
	defer c.stderrMu.Unlock()
	fmt.Fprintf(c.stderr, format, args...)
}

// runOne fires one /run request and translates the JSON response into a
// Result. Errors at any layer (network, HTTP non-200, JSON parse) leave
// Status="error" + ErrorBody populated so the operator can triage.
func (c *campaignRunner) runOne(ctx context.Context, spec EngagementSpec, workerID int) Result {
	start := time.Now().UTC()
	r := Result{EngagementID: spec.EngagementID, StartedAt: start, Status: "error"}

	body := map[string]any{"goal": spec.Goal}
	if spec.Mode != "" {
		body["mode"] = spec.Mode
	}
	if spec.MaxReplans > 0 {
		body["max_replans"] = spec.MaxReplans
	}
	if spec.MaxSubtasks > 0 {
		body["max_subtasks"] = spec.MaxSubtasks
	}
	if spec.SandboxContainer != "" {
		body["sandbox_container"] = spec.SandboxContainer
	}
	bodyBytes, _ := json.Marshal(body)

	url := fmt.Sprintf("%s/v1/engagements/%s/run", c.controlURL, spec.EngagementID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(bodyBytes))
	if err != nil {
		r.ErrorBody = fmt.Sprintf("build request: %v", err)
		r.CompletedAt = time.Now().UTC()
		r.DurationMS = r.CompletedAt.Sub(start).Milliseconds()
		return r
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	c.logf("  [worker %d] -> %s\n", workerID, spec.EngagementID)
	resp, err := c.client.Do(req)
	if err != nil {
		r.ErrorBody = fmt.Sprintf("http: %v", err)
		r.CompletedAt = time.Now().UTC()
		r.DurationMS = r.CompletedAt.Sub(start).Milliseconds()
		c.logf("  [worker %d] x %s: %v\n", workerID, spec.EngagementID, err)
		return r
	}
	defer resp.Body.Close() //nolint:errcheck
	r.HTTPStatus = resp.StatusCode
	respBody, _ := io.ReadAll(resp.Body)

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		var out struct {
			PlanID              string `json:"plan_id"`
			Executed            int    `json:"executed"`
			Refused             int    `json:"refused"`
			EscalatedToOperator bool   `json:"escalated_to_operator"`
			EscalationReason    string `json:"escalation_reason"`
			NarrativeBytes      int    `json:"narrative_bytes"`
		}
		if err := json.Unmarshal(respBody, &out); err != nil {
			r.ErrorBody = fmt.Sprintf("parse response: %v", err)
		} else {
			r.Status = "ok"
			r.PlanID = out.PlanID
			r.Executed = out.Executed
			r.Refused = out.Refused
			r.EscalatedOperator = out.EscalatedToOperator
			r.EscalationReason = out.EscalationReason
			r.NarrativeBytes = out.NarrativeBytes
		}
	} else {
		r.ErrorBody = string(respBody)
	}
	r.CompletedAt = time.Now().UTC()
	r.DurationMS = r.CompletedAt.Sub(start).Milliseconds()
	c.logf("  [worker %d] < %s status=%d %dms\n",
		workerID, spec.EngagementID, r.HTTPStatus, r.DurationMS)
	return r
}

func computeSummary(opts *runOpts, started, completed time.Time, all []Result) Summary {
	wallMS := completed.Sub(started).Milliseconds()
	var totalMS, fastest, slowest int64
	okCount, errCount := 0, 0
	for i, r := range all {
		if r.Status == "ok" {
			okCount++
		} else {
			errCount++
		}
		totalMS += r.DurationMS
		if i == 0 {
			fastest = r.DurationMS
			slowest = r.DurationMS
			continue
		}
		if r.DurationMS < fastest {
			fastest = r.DurationMS
		}
		if r.DurationMS > slowest {
			slowest = r.DurationMS
		}
	}
	var avg int64
	if len(all) > 0 {
		avg = totalMS / int64(len(all))
	}
	speedup := 0.0
	if wallMS > 0 {
		speedup = float64(totalMS) / float64(wallMS)
	}
	return Summary{
		SchemaVersion: 1,
		GeneratedAt:   time.Now().UTC(),
		ControlURL:    opts.controlURL,
		Parallel:      opts.parallel,
		StartedAt:     started,
		CompletedAt:   completed,
		WallclockMS:   wallMS,
		Engagements:   len(all),
		OK:            okCount,
		Errors:        errCount,
		FastestMS:     fastest,
		SlowestMS:     slowest,
		AverageMS:     avg,
		Speedup:       speedup,
		Results:       all,
	}
}
