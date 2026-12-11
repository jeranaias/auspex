package wrapper

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// SubfinderWrapper runs Project Discovery's subfinder for passive
// subdomain enumeration. T0 risk tier — no traffic to the target
// reaches the wire; subfinder queries only third-party data sources
// (CT logs, DNSDumpster, VirusTotal, etc.).
//
// The wrapper is allowlist-bounded to the passive-only invocation:
// active resolution (-active) and brute-forcing (-bf) are NOT in
// the allowlist. Operators who need active resolution use a
// separate wrapper.
type SubfinderWrapper struct {
	// BinaryPath is the absolute path to the subfinder binary.
	// Empty resolves "subfinder" via PATH at Execute time.
	BinaryPath string
}

// Name returns the wrapper identifier.
func (SubfinderWrapper) Name() string { return "subfinder" }

// Description returns a short summary.
func (SubfinderWrapper) Description() string {
	return "subfinder passive subdomain enumeration (T0 passive recon)"
}

// RiskTier declares this as passive recon — no target traffic.
func (SubfinderWrapper) RiskTier() string { return "T0" }

// Category declares this as recon_passive.
func (SubfinderWrapper) Category() string { return "recon_passive" }

// BurnClass is low — passive sources, no target-side signal.
func (SubfinderWrapper) BurnClass() string { return "low" }

// SideEffectsDeclared returns nothing — subfinder issues no traffic
// to the customer's network. Third-party API calls are out-of-band
// and don't appear on the customer's logs.
func (SubfinderWrapper) SideEffectsDeclared() []string { return nil }

// allowedSubfinderArgs is the strict allowlist of operator-overridable
// args. Notable exclusions:
//   - "-active": forces active resolution; cross into recon_active
//   - "-bf"    : DNS brute-forcing; not passive
//   - "-sources": specifying sources is allowed (legitimate filter)
//     but a typo can degrade silently — accepted with a warning
var allowedSubfinderArgs = map[string]bool{
	"-d":               true, // domain
	"-domain":          true,
	"-dL":              true, // domain list file
	"-list":            true,
	"-recursive":       true,
	"-r":               true,
	"-sources":         true,
	"-exclude-sources": true,
	"-all":             true,
	"-timeout":         true,
	"-max-time":        true,
	"-silent":          true,
	"-v":               true,
	"-nW":              true, // no wildcard
}

// defaultSubfinderArgs is the conservative profile when params.args
// is absent: passive-only with JSON output for parsing.
var defaultSubfinderArgs = []string{"-silent", "-all"}

// Validate inspects the Invocation's params.
func (w SubfinderWrapper) Validate(inv Invocation) error {
	if inv.Target == "" {
		return errors.New("subfinder: target required")
	}
	if v, ok := inv.Params["args"]; ok {
		args, err := stringsParam(v)
		if err != nil {
			return fmt.Errorf("subfinder: args: %w", err)
		}
		if err := checkSubfinderArgsAllowlist(args); err != nil {
			return fmt.Errorf("subfinder: %w", err)
		}
	}
	return nil
}

// Execute runs subfinder with JSON-output and parses each line.
func (w SubfinderWrapper) Execute(ctx context.Context, inv Invocation) (*Output, error) {
	if err := w.Validate(inv); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	bin := w.BinaryPath
	if bin == "" {
		resolved, err := exec.LookPath("subfinder")
		if err != nil {
			return nil, fmt.Errorf("subfinder binary not found on PATH: %w", err)
		}
		bin = resolved
	}

	args := defaultSubfinderArgs
	if v, ok := inv.Params["args"]; ok {
		userArgs, err := stringsParam(v)
		if err != nil {
			return nil, err
		}
		args = userArgs
	}

	domain := normalizeTargetHost(inv.Target)

	if inv.EvidenceDir != "" {
		if err := mkdirAll(inv.EvidenceDir, 0o750); err != nil {
			return nil, fmt.Errorf("mkdir evidence: %w", err)
		}
	}

	// subfinder writes one JSON object per discovered subdomain on
	// stdout when -oJ is passed; we capture stdout directly rather
	// than via -o file to keep the parsing path uniform with other
	// JSONL-style wrappers (httpx).
	fullArgs := append([]string{}, args...)
	fullArgs = append(fullArgs, "-d", domain, "-oJ")

	timeout := 5 * time.Minute
	if v, ok := inv.Params["timeout_sec"]; ok {
		if n, err := paramToInt(v); err == nil && n > 0 {
			timeout = time.Duration(n) * time.Second
		}
	}

	start := time.Now().UTC().Truncate(time.Microsecond)
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, bin, fullArgs...) //nolint:gosec // allowlist-checked args
	stdoutBytes, runErr := cmd.Output()
	stderrBytes := []byte{}
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		stderrBytes = exitErr.Stderr
	}
	end := time.Now().UTC().Truncate(time.Microsecond)
	exitCode := 0
	if exitErr != nil {
		exitCode = exitErr.ExitCode()
	}

	findings, parseErr := parseSubfinderJSONL(stdoutBytes)

	if inv.EvidenceDir != "" {
		_ = writeFile(filepath.Join(inv.EvidenceDir, "stdout.log"), stdoutBytes, 0o640)
		_ = writeFile(filepath.Join(inv.EvidenceDir, "stderr.log"), stderrBytes, 0o640)
		findingsBytes, _ := yaml.Marshal(findings)
		_ = writeFile(filepath.Join(inv.EvidenceDir, "findings.yaml"), findingsBytes, 0o640)
	}

	if runErr != nil && exitErr == nil {
		return nil, fmt.Errorf("subfinder exec: %w", runErr)
	}
	if len(findings) == 0 && parseErr != nil && exitErr != nil {
		return nil, fmt.Errorf("subfinder parse: %w (exit %d, stderr=%q)",
			parseErr, exitCode, truncate(string(stderrBytes), 200))
	}

	return &Output{
		ExitCode:    exitCode,
		Duration:    end.Sub(start),
		StartedAt:   start,
		CompletedAt: end,
		Findings:    findings,
		Stderr:      truncate(string(stderrBytes), MaxOutputBytes),
		// SideEffects: empty by design (passive wrapper).
	}, nil
}

func checkSubfinderArgsAllowlist(args []string) error {
	for _, a := range args {
		if a == "" {
			continue
		}
		if !strings.HasPrefix(a, "-") {
			continue
		}
		if !allowedSubfinderArgs[a] {
			return fmt.Errorf("argument %q is not in subfinder allowlist (active resolution and brute-forcing are excluded — use a separate wrapper)", a)
		}
	}
	return nil
}

// parseSubfinderJSONL reads subfinder's -oJ output (one JSON object
// per line) and returns one finding per discovered subdomain.
//
// subfinder JSON line shape:
//
//	{"host": "api.example.com", "input": "example.com", "source": "crtsh"}
func parseSubfinderJSONL(data []byte) ([]Finding, error) {
	if len(data) == 0 {
		return nil, errors.New("empty subfinder output")
	}
	type subRecord struct {
		Host   string `json:"host"`
		Input  string `json:"input"`
		Source string `json:"source"`
	}

	var findings []Finding
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	parseFailures := 0
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var r subRecord
		if err := json.Unmarshal(line, &r); err != nil {
			parseFailures++
			continue
		}
		if r.Host == "" {
			continue
		}
		findings = append(findings, Finding{
			Kind:          "subdomain",
			Asset:         r.Host,
			Severity:      "info",
			Title:         r.Host,
			EvidenceClass: EvidenceObserved, // 3rd-party data source confirmed the hostname
			Detail: map[string]any{
				"input":  r.Input,
				"source": r.Source,
			},
		})
	}
	if err := sc.Err(); err != nil {
		return findings, err
	}
	if len(findings) == 0 && parseFailures > 0 {
		return nil, fmt.Errorf("no parseable subfinder records (%d malformed lines)", parseFailures)
	}
	// Drop any duplicate Host entries (subfinder reports the same host
	// from multiple sources by default — we want one Finding per host
	// but preserve source info via Detail.sources).
	dedup := make(map[string]int, len(findings))
	out := findings[:0]
	for _, f := range findings {
		if idx, ok := dedup[f.Asset]; ok {
			// Append the source to the existing finding's sources slice.
			existing := &out[idx]
			sources, _ := existing.Detail["sources"].([]string)
			if sources == nil {
				if first, ok := existing.Detail["source"].(string); ok && first != "" {
					sources = []string{first}
				}
				delete(existing.Detail, "source")
			}
			if newSrc, ok := f.Detail["source"].(string); ok && newSrc != "" {
				sources = append(sources, newSrc)
			}
			existing.Detail["sources"] = sources
			continue
		}
		dedup[f.Asset] = len(out)
		out = append(out, f)
	}
	return out, nil
}

// readFileLines is a thin helper kept here for parity with other
// wrappers' utility functions; avoids pulling in a dep just for
// scanner setup. Unused in current code but referenced by tests
// constructing fixtures.
func readFileLines(path string) ([]string, error) {
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return nil, err
	}
	return strings.Split(string(data), "\n"), nil
}
