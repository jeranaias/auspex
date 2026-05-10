package wrapper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// MasscanWrapper runs masscan against the target with strict
// rate-limiting and emits structured findings parsed from masscan's
// JSON output.
//
// T1 risk tier: fast active recon. Distinct from nmap (T2) primarily
// because masscan does not run version detection or scripts — it
// just looks for open ports at high speed. The thing that
// distinguishes T1 from T2 here is loudness on the target side: nmap
// can fingerprint services; masscan does not.
//
// The wrapper hard-caps --rate at MaxPacketsPerSecond regardless of
// what the operator passes, and refuses banner-grab modes. The
// gate's RateLimitCheck enforces engagement-level packet budgets;
// this in-wrapper cap is defense in depth — a typo of "1000000" in
// the operator UI cannot push through to the network.
type MasscanWrapper struct {
	// BinaryPath is the absolute path to the masscan binary. Empty
	// resolves "masscan" via PATH at Execute time.
	BinaryPath string

	// MaxPacketsPerSecond is the wrapper-side ceiling on --rate.
	// Default 1000.
	MaxPacketsPerSecond int
}

// defaultMasscanRate is the wrapper's safety ceiling. Operators can
// pass a lower value; higher values are silently clamped (with the
// clamp recorded in the manifest's params).
const defaultMasscanRate = 1000

// Name returns the wrapper identifier.
func (MasscanWrapper) Name() string { return "masscan" }

// Description returns a short summary.
func (MasscanWrapper) Description() string {
	return "masscan subprocess wrapper with JSON output parsing (T1 fast active recon)"
}

// RiskTier declares this as fast active recon.
func (MasscanWrapper) RiskTier() string { return "T1" }

// Category declares this as recon_active.
func (MasscanWrapper) Category() string { return "recon_active" }

// BurnClass declares this as medium-burn (visible scan signatures
// at high packet rates; masscan is "loud" by design).
func (MasscanWrapper) BurnClass() string { return "medium" }

// SideEffectsDeclared returns the side-effect categories.
func (MasscanWrapper) SideEffectsDeclared() []string {
	return []string{"target_traffic", "logged_in_target_firewall", "logged_in_target_ids"}
}

// allowedMasscanArgs enumerates the flags an operator may override
// via params.args. Banners (--banners), source-port spoofing
// (--source-port), and interface selection (-e) are intentionally
// absent — they cross into burn classes the gate would have to
// approve separately or have wider blast radius than the wrapper's
// declared envelope.
var allowedMasscanArgs = map[string]bool{
	"-p":          true,
	"--ports":     true,
	"--rate":      true,
	"--max-rate":  true,
	"--top-ports": true,
	"--wait":      true,
	"--retries":   true,
	"-v":          true,
	"-vv":         true,
}

// defaultMasscanArgs is the conservative profile when params.args is
// absent: top-100 TCP ports at the safety-ceiling rate.
var defaultMasscanArgs = []string{"--top-ports", "100", "--rate", "1000"}

// Validate inspects the Invocation's params.
func (w MasscanWrapper) Validate(inv Invocation) error {
	if inv.Target == "" {
		return errors.New("masscan: target required")
	}
	if v, ok := inv.Params["args"]; ok {
		args, err := stringsParam(v)
		if err != nil {
			return fmt.Errorf("masscan: args: %w", err)
		}
		if err := checkMasscanArgsAllowlist(args); err != nil {
			return fmt.Errorf("masscan: %w", err)
		}
	}
	return nil
}

// Execute runs masscan with JSON output, parses results, writes
// evidence. Hard-caps --rate at the wrapper's ceiling regardless of
// operator input.
func (w MasscanWrapper) Execute(ctx context.Context, inv Invocation) (*Output, error) {
	if err := w.Validate(inv); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	bin := w.BinaryPath
	if bin == "" {
		resolved, err := exec.LookPath("masscan")
		if err != nil {
			return nil, fmt.Errorf("masscan binary not found on PATH: %w", err)
		}
		bin = resolved
	}

	args := defaultMasscanArgs
	if v, ok := inv.Params["args"]; ok {
		userArgs, err := stringsParam(v)
		if err != nil {
			return nil, err
		}
		args = userArgs
	}

	cap := w.MaxPacketsPerSecond
	if cap <= 0 {
		cap = defaultMasscanRate
	}
	args = clampMasscanRate(args, cap)

	host := normalizeTargetHost(inv.Target)

	if inv.EvidenceDir != "" {
		if err := mkdirAll(inv.EvidenceDir, 0o750); err != nil {
			return nil, fmt.Errorf("mkdir evidence: %w", err)
		}
	}
	jsonPath := ""
	if inv.EvidenceDir != "" {
		jsonPath = filepath.Join(inv.EvidenceDir, "masscan.json")
	} else {
		tf, err := os.CreateTemp("", "auspex-masscan-*.json")
		if err != nil {
			return nil, err
		}
		jsonPath = tf.Name()
		_ = tf.Close()
		defer os.Remove(jsonPath) //nolint:errcheck
	}

	fullArgs := append([]string{}, args...)
	fullArgs = append(fullArgs, "-oJ", jsonPath, host)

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

	jsonBytes, _ := os.ReadFile(jsonPath) //nolint:gosec
	findings, parseErr := parseMasscanJSON(jsonBytes, host)

	if inv.EvidenceDir != "" {
		_ = writeFile(filepath.Join(inv.EvidenceDir, "stdout.log"), stdoutBytes, 0o640)
		_ = writeFile(filepath.Join(inv.EvidenceDir, "stderr.log"), stderrBytes, 0o640)
		findingsBytes, _ := yaml.Marshal(findings)
		_ = writeFile(filepath.Join(inv.EvidenceDir, "findings.yaml"), findingsBytes, 0o640)
	}

	if runErr != nil && exitErr == nil {
		return nil, fmt.Errorf("masscan exec: %w", runErr)
	}
	if len(findings) == 0 && parseErr != nil && exitErr != nil {
		return nil, fmt.Errorf("masscan parse: %w (exit %d, stderr=%q)",
			parseErr, exitCode, truncate(string(stderrBytes), 200))
	}

	return &Output{
		ExitCode:    exitCode,
		Duration:    end.Sub(start),
		StartedAt:   start,
		CompletedAt: end,
		Findings:    findings,
		Stderr:      truncate(string(stderrBytes), MaxOutputBytes),
		SideEffects: MasscanWrapper{}.SideEffectsDeclared(),
	}, nil
}

// checkMasscanArgsAllowlist enforces the strict allowlist on
// flag-shape args. Numeric values follow flags and pass through.
func checkMasscanArgsAllowlist(args []string) error {
	for _, a := range args {
		if a == "" {
			continue
		}
		if !strings.HasPrefix(a, "-") {
			continue // value position
		}
		if !allowedMasscanArgs[a] {
			return fmt.Errorf("argument %q is not in masscan allowlist (banner-grab and "+
				"interface-spoofing modes are intentionally excluded)", a)
		}
	}
	return nil
}

// clampMasscanRate enforces an upper bound on --rate / --max-rate
// values. Returns a new slice; never mutates the input.
//
// Example: clampMasscanRate(["--rate", "100000"], 1000) =>
// ["--rate", "1000"]. Lower values pass through unchanged.
func clampMasscanRate(args []string, cap int) []string {
	out := make([]string, len(args))
	copy(out, args)
	for i := 0; i < len(out)-1; i++ {
		if out[i] == "--rate" || out[i] == "--max-rate" {
			n, err := strconv.Atoi(out[i+1])
			if err != nil {
				continue
			}
			if n > cap {
				out[i+1] = strconv.Itoa(cap)
			}
		}
	}
	return out
}

// parseMasscanJSON parses masscan's array-of-objects JSON format.
//
// Masscan's JSON format is a JSON array where each element looks like:
//
//	{
//	    "ip": "198.51.100.42",
//	    "timestamp": "1716139271",
//	    "ports": [{"port": 80, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 64}]
//	}
//
// Trailing comma + array brackets present even on partial output;
// we tolerate parse errors on malformed tail and return what we
// could extract.
func parseMasscanJSON(data []byte, fallbackHost string) ([]Finding, error) {
	if len(data) == 0 {
		return nil, errors.New("empty masscan JSON")
	}
	type masscanPort struct {
		Port   int    `json:"port"`
		Proto  string `json:"proto"`
		Status string `json:"status"`
		Reason string `json:"reason"`
		TTL    int    `json:"ttl"`
	}
	type masscanRecord struct {
		IP        string        `json:"ip"`
		Timestamp string        `json:"timestamp"`
		Ports     []masscanPort `json:"ports"`
	}

	var records []masscanRecord
	if err := json.Unmarshal(data, &records); err != nil {
		// Masscan sometimes writes records without trailing array
		// close on truncation; try line-oriented fallback.
		records = nil
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(strings.TrimSuffix(line, ","))
			if line == "" || line == "[" || line == "]" {
				continue
			}
			var rec masscanRecord
			if jerr := json.Unmarshal([]byte(line), &rec); jerr == nil {
				records = append(records, rec)
			}
		}
		if len(records) == 0 {
			return nil, fmt.Errorf("unmarshal masscan JSON: %w", err)
		}
	}

	var findings []Finding
	for _, r := range records {
		host := r.IP
		if host == "" {
			host = fallbackHost
		}
		for _, p := range r.Ports {
			if p.Status != "open" {
				continue
			}
			findings = append(findings, Finding{
				Kind:     "open_port",
				Asset:    fmt.Sprintf("%s:%d/%s", host, p.Port, p.Proto),
				Severity: "info",
				Title:    fmt.Sprintf("%d/%s open", p.Port, p.Proto),
				Detail: map[string]any{
					"port":     p.Port,
					"protocol": p.Proto,
					"reason":   p.Reason,
					"ttl":      p.TTL,
				},
			})
		}
	}
	return findings, nil
}
