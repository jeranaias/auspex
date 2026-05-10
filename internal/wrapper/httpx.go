package wrapper

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// HttpxWrapper runs Project Discovery's httpx against the target and
// emits structured findings parsed from httpx's JSONL output.
//
// T1 risk tier: minimally-invasive HTTP probing. Default mode is
// status-code + title + tech detection (a single GET per host with
// short timeout). No fuzzing, no path brute-forcing, no auth probes.
//
// Subprocess wrapper. Refuses cleanly when the httpx binary is not on
// PATH. Tested via a fake-httpx Go program that emits canned JSONL,
// so wrapper tests don't depend on a real install.
type HttpxWrapper struct {
	// BinaryPath optionally pins the httpx binary. Empty resolves
	// "httpx" via PATH at Execute time.
	BinaryPath string
}

// Name returns the wrapper identifier.
func (HttpxWrapper) Name() string { return "httpx" }

// Description returns a short summary.
func (HttpxWrapper) Description() string {
	return "Project Discovery httpx — HTTP probing with title/status/tech detection (T1 web recon)"
}

// RiskTier declares this as light active recon.
func (HttpxWrapper) RiskTier() string { return "T1" }

// Category declares this as recon_active (it does send HTTP requests).
func (HttpxWrapper) Category() string { return "recon_active" }

// BurnClass declares this as low-burn.
func (HttpxWrapper) BurnClass() string { return "low" }

// SideEffectsDeclared returns the side-effect categories.
//
// httpx is a single HTTP GET per host by default — visible in target
// access logs. No persistent state created.
func (HttpxWrapper) SideEffectsDeclared() []string {
	return []string{"target_traffic", "logged_in_target_webserver"}
}

// allowedHttpxArgs is the strict allowlist of operator-overridable flags.
// Excludes anything that fuzzes paths, brute-forces, or chains scripts.
var allowedHttpxArgs = map[string]bool{
	"-status-code":             true,
	"-sc":                      true,
	"-title":                   true,
	"-tech-detect":             true,
	"-td":                      true,
	"-content-length":          true,
	"-cl":                      true,
	"-server":                  true,
	"-method":                  true,
	"-follow-redirects":        true,
	"-fr":                      true,
	"-no-color":                true,
	"-nc":                      true,
	"-silent":                  true,
	"-timeout":                 true,
	"-retries":                 true,
	"-rate-limit":              true,
	"-rl":                      true,
	"-threads":                 true,
	"-t":                       true,
	"-ports":                   true,
	"-p":                       true,
	"-include-response-header": true,
	"-irh":                     true,
}

// Validate inspects Invocation params.
func (w HttpxWrapper) Validate(inv Invocation) error {
	if inv.Target == "" {
		return errors.New("httpx: target required")
	}
	if v, ok := inv.Params["args"]; ok {
		args, err := stringsParam(v)
		if err != nil {
			return fmt.Errorf("httpx: args: %w", err)
		}
		if err := checkHttpxAllowlist(args); err != nil {
			return fmt.Errorf("httpx: %w", err)
		}
	}
	if v, ok := inv.Params["timeout_sec"]; ok {
		if _, err := paramToInt(v); err != nil {
			return fmt.Errorf("httpx: timeout_sec: %w", err)
		}
	}
	return nil
}

// defaultHttpxArgs is the conservative profile used when params.args is absent.
//
// -status-code, -title, -tech-detect: the core "what's there" signal.
// -follow-redirects: avoids reporting 30x as the only result.
// -timeout 10: short enough to fail fast on unreachable targets.
// -silent: suppresses banner; -json: structured output for parsing.
// -threads 5: extremely conservative; bump via params for engagement-
// scale scans, but the default favors not tripping rate limiters.
var defaultHttpxArgs = []string{
	"-status-code", "-title", "-tech-detect", "-server",
	"-follow-redirects", "-timeout", "10", "-silent",
	"-threads", "5", "-no-color",
}

// Execute runs httpx with JSON output, parses results, writes evidence.
func (w HttpxWrapper) Execute(ctx context.Context, inv Invocation) (*Output, error) {
	if err := w.Validate(inv); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	bin := w.BinaryPath
	if bin == "" {
		resolved, err := exec.LookPath("httpx")
		if err != nil {
			return nil, fmt.Errorf("httpx binary not found on PATH: %w", err)
		}
		bin = resolved
	}

	args := defaultHttpxArgs
	if v, ok := inv.Params["args"]; ok {
		userArgs, err := stringsParam(v)
		if err != nil {
			return nil, err
		}
		args = userArgs
	}

	timeout := 2 * time.Minute
	if v, ok := inv.Params["timeout_sec"]; ok {
		if n, err := paramToInt(v); err == nil && n > 0 {
			timeout = time.Duration(n) * time.Second
		}
	}

	if inv.EvidenceDir != "" {
		if err := mkdirAll(inv.EvidenceDir, 0o750); err != nil {
			return nil, fmt.Errorf("mkdir evidence: %w", err)
		}
	}

	// httpx reads targets from stdin; we feed it the single target.
	// -json emits one JSONL record per probed host.
	fullArgs := append([]string{}, args...)
	fullArgs = append(fullArgs, "-json")

	start := time.Now().UTC().Truncate(time.Microsecond)
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, bin, fullArgs...) //nolint:gosec // allowlist-checked
	cmd.Stdin = strings.NewReader(inv.Target + "\n")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	runErr := cmd.Run()
	end := time.Now().UTC().Truncate(time.Microsecond)

	exitCode := 0
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		exitCode = exitErr.ExitCode()
	} else if runErr != nil {
		// Process couldn't even start
		return nil, fmt.Errorf("httpx exec: %w", runErr)
	}

	findings, parseErr := parseHttpxJSONL(stdout.Bytes())

	if inv.EvidenceDir != "" {
		_ = writeFile(filepath.Join(inv.EvidenceDir, "httpx.jsonl"), stdout.Bytes(), 0o640)
		_ = writeFile(filepath.Join(inv.EvidenceDir, "stdout.log"), stdout.Bytes(), 0o640)
		_ = writeFile(filepath.Join(inv.EvidenceDir, "stderr.log"), stderr.Bytes(), 0o640)
		findingsBytes, _ := yaml.Marshal(findings)
		_ = writeFile(filepath.Join(inv.EvidenceDir, "findings.yaml"), findingsBytes, 0o640)
	}

	if len(findings) == 0 && parseErr != nil && exitErr != nil {
		return nil, fmt.Errorf("httpx parse: %w (exit %d, stderr=%q)",
			parseErr, exitCode, truncate(stderr.String(), 200))
	}

	return &Output{
		ExitCode:    exitCode,
		Duration:    end.Sub(start),
		StartedAt:   start,
		CompletedAt: end,
		Findings:    findings,
		Stderr:      truncate(stderr.String(), MaxOutputBytes),
		SideEffects: HttpxWrapper{}.SideEffectsDeclared(),
	}, nil
}

// --- JSONL parsing ---

// httpxRecord matches the subset of httpx's JSON output we surface.
// httpx emits many more fields (chain, hashes, etc.); we project a
// stable subset and pass everything else through Detail.
type httpxRecord struct {
	URL           string   `json:"url"`
	Input         string   `json:"input"`
	Host          string   `json:"host"`
	Port          string   `json:"port"`
	Scheme        string   `json:"scheme"`
	StatusCode    int      `json:"status_code"`
	ContentLength int      `json:"content_length"`
	Title         string   `json:"title"`
	Webserver     string   `json:"webserver"`
	Tech          []string `json:"tech"`
	Method        string   `json:"method"`
}

func parseHttpxJSONL(data []byte) ([]Finding, error) {
	if len(data) == 0 {
		return nil, errors.New("empty httpx output")
	}
	var findings []Finding
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 256*1024), 4*1024*1024)
	parseErr := error(nil)
	rowCount := 0
	for sc.Scan() {
		line := sc.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var rec httpxRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			if parseErr == nil {
				parseErr = err
			}
			continue
		}
		rowCount++

		assetURL := rec.URL
		if assetURL == "" {
			assetURL = rec.Input
		}

		// Status code finding is the spine — every httpx row produces one.
		findings = append(findings, Finding{
			Kind:          "http_response",
			Asset:         assetURL,
			Severity:      severityForStatus(rec.StatusCode),
			EvidenceClass: EvidenceObserved, // direct HTTP response observed
			Title: fmt.Sprintf("%s %d %s",
				orDash(rec.Method), rec.StatusCode, orDash(rec.Title)),
			Detail: map[string]any{
				"url":            rec.URL,
				"host":           rec.Host,
				"port":           rec.Port,
				"scheme":         rec.Scheme,
				"status_code":    rec.StatusCode,
				"content_length": rec.ContentLength,
				"webserver":      rec.Webserver,
				"method":         rec.Method,
			},
		})

		if len(rec.Tech) > 0 {
			findings = append(findings, Finding{
				Kind:          "tech_detection",
				Asset:         assetURL,
				Severity:      "info",
				Title:         fmt.Sprintf("tech: %s", strings.Join(rec.Tech, ", ")),
				Description:   "httpx wappalyzer-style fingerprint",
				EvidenceClass: EvidenceInferred, // wappalyzer rules infer stack from response signals
				Detail:        map[string]any{"tech": rec.Tech},
			})
		}
	}
	if rowCount == 0 && parseErr != nil {
		return nil, parseErr
	}
	return findings, nil
}

// --- helpers ---

func checkHttpxAllowlist(args []string) error {
	for _, a := range args {
		if a == "" || !strings.HasPrefix(a, "-") {
			continue
		}
		if !allowedHttpxArgs[a] {
			return fmt.Errorf("argument %q is not in httpx allowlist", a)
		}
	}
	return nil
}

func severityForStatus(code int) string {
	switch {
	case code == 0:
		return "info"
	case code >= 500:
		return "low"
	case code >= 400:
		return "info"
	case code >= 300:
		return "info"
	default:
		return "info"
	}
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}
