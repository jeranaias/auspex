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

// NucleiWrapper runs Project Discovery's nuclei against the target
// using operator-selected templates. T2 risk tier — active scanning
// with payloads is louder than nmap version detection but does not
// reach exploitation (T4+).
//
// The operator chooses templates by name from a wrapper-side
// allowlist (defaultTemplateAllowlist). The intent is to bound the
// payload classes the wrapper will fire: CVE matchers, exposure
// detection, default-credential checks. Excluded by default:
// fuzzing templates (require operator-side fuzz word lists),
// brute-force templates (rate-limit dependent), templates that
// embed shell commands.
//
// Findings: one per nuclei result, severity translated from
// nuclei's "critical/high/medium/low/info" labels.
type NucleiWrapper struct {
	// BinaryPath is the absolute path to the nuclei binary.
	BinaryPath string

	// TemplateAllowlist names categories operators may pass via
	// params.templates. Empty falls back to defaultTemplateAllowlist.
	TemplateAllowlist []string
}

// defaultTemplateAllowlist enumerates the nuclei template
// categories the wrapper permits when no policy override is given.
// Each entry maps to a -t directory or template name.
var defaultTemplateAllowlist = []string{
	"cves",              // CVE-tagged checks
	"exposures",         // accidentally-exposed assets / secrets
	"misconfiguration",  // server / app misconfigs
	"default-logins",    // default credentials (no payload — auth attempt)
	"http/technologies", // tech-fingerprint matchers
	"vulnerabilities",   // generic vuln matchers
	"network/detection", // network-protocol detection
}

// Name returns the wrapper identifier.
func (NucleiWrapper) Name() string { return "nuclei" }

// Description returns a short summary.
func (NucleiWrapper) Description() string {
	return "nuclei templated vulnerability scanner (T2 active)"
}

// RiskTier declares this as moderate active scanning.
func (NucleiWrapper) RiskTier() string { return "T2" }

// Category declares this as vuln_scan.
func (NucleiWrapper) Category() string { return "vuln_scan" }

// BurnClass is medium — payloads are louder than nmap.
func (NucleiWrapper) BurnClass() string { return "medium" }

// SideEffectsDeclared records the visible target-side effects.
func (NucleiWrapper) SideEffectsDeclared() []string {
	return []string{"target_traffic", "logged_in_target_webserver", "logged_in_target_ids"}
}

// allowedNucleiArgs is the strict allowlist. Excludes: -ut (update
// templates; the wrapper deliberately uses pre-vetted templates),
// -ic (interact-cli; would let operators run arbitrary OOB
// callbacks), -code (template language allowing arbitrary code
// execution).
var allowedNucleiArgs = map[string]bool{
	"-rl":           true, // rate limit
	"-c":            true, // concurrency
	"-bs":           true, // bulk size
	"-timeout":      true,
	"-retries":      true,
	"-severity":     true,
	"-tags":         true,
	"-exclude-tags": true,
	"-silent":       true,
	"-v":            true,
	"-vv":           true,
	"-jsonl":        true,
	"-json-export":  true,
}

// Validate inspects the Invocation's params.
func (w NucleiWrapper) Validate(inv Invocation) error {
	if inv.Target == "" {
		return errors.New("nuclei: target required")
	}
	if v, ok := inv.Params["args"]; ok {
		args, err := stringsParam(v)
		if err != nil {
			return fmt.Errorf("nuclei: args: %w", err)
		}
		if err := checkNucleiArgsAllowlist(args); err != nil {
			return fmt.Errorf("nuclei: %w", err)
		}
	}
	if v, ok := inv.Params["templates"]; ok {
		templates, err := stringsParam(v)
		if err != nil {
			return fmt.Errorf("nuclei: templates: %w", err)
		}
		allowed := w.TemplateAllowlist
		if len(allowed) == 0 {
			allowed = defaultTemplateAllowlist
		}
		if err := checkTemplateAllowlist(templates, allowed); err != nil {
			return fmt.Errorf("nuclei: %w", err)
		}
	}
	return nil
}

// Execute runs nuclei with JSONL output and parses each result line.
func (w NucleiWrapper) Execute(ctx context.Context, inv Invocation) (*Output, error) {
	if err := w.Validate(inv); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	bin := w.BinaryPath
	if bin == "" {
		resolved, err := exec.LookPath("nuclei")
		if err != nil {
			return nil, fmt.Errorf("nuclei binary not found on PATH: %w", err)
		}
		bin = resolved
	}

	if inv.EvidenceDir != "" {
		if err := mkdirAll(inv.EvidenceDir, 0o750); err != nil {
			return nil, fmt.Errorf("mkdir evidence: %w", err)
		}
	}

	target := normalizeURLForNuclei(inv.Target)

	templates := []string{"cves", "exposures"} // sane default subset
	if v, ok := inv.Params["templates"]; ok {
		t, err := stringsParam(v)
		if err != nil {
			return nil, err
		}
		templates = t
	}

	args := []string{
		"-target", target,
		"-jsonl",
		"-silent",
		"-rl", "20", // 20 req/s default — gentle
		"-c", "5", // 5 concurrent — gentle
	}
	for _, t := range templates {
		args = append(args, "-t", t)
	}
	if v, ok := inv.Params["args"]; ok {
		userArgs, err := stringsParam(v)
		if err != nil {
			return nil, err
		}
		args = append(args, userArgs...)
	}

	timeout := 10 * time.Minute
	if v, ok := inv.Params["timeout_sec"]; ok {
		if n, err := paramToInt(v); err == nil && n > 0 {
			timeout = time.Duration(n) * time.Second
		}
	}

	start := time.Now().UTC().Truncate(time.Microsecond)
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, bin, args...) //nolint:gosec // allowlist-checked args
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

	findings, parseErr := parseNucleiJSONL(stdoutBytes, target)

	if inv.EvidenceDir != "" {
		_ = writeFile(filepath.Join(inv.EvidenceDir, "stdout.log"), stdoutBytes, 0o640)
		_ = writeFile(filepath.Join(inv.EvidenceDir, "stderr.log"), stderrBytes, 0o640)
		findingsBytes, _ := yaml.Marshal(findings)
		_ = writeFile(filepath.Join(inv.EvidenceDir, "findings.yaml"), findingsBytes, 0o640)
	}

	if runErr != nil && exitErr == nil {
		return nil, fmt.Errorf("nuclei exec: %w", runErr)
	}
	if len(findings) == 0 && parseErr != nil && exitErr != nil {
		return nil, fmt.Errorf("nuclei parse: %w (exit %d, stderr=%q)",
			parseErr, exitCode, truncate(string(stderrBytes), 200))
	}

	return &Output{
		ExitCode:    exitCode,
		Duration:    end.Sub(start),
		StartedAt:   start,
		CompletedAt: end,
		Findings:    findings,
		Stderr:      truncate(string(stderrBytes), MaxOutputBytes),
		SideEffects: NucleiWrapper{}.SideEffectsDeclared(),
	}, nil
}

// normalizeURLForNuclei: nuclei accepts hostnames or full URLs;
// bare hostnames work for cve / exposure templates that handle
// their own scheme detection.
func normalizeURLForNuclei(target string) string {
	t := strings.TrimSpace(target)
	if strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://") {
		return t
	}
	if strings.Contains(t, ":") || strings.Contains(t, "/") {
		return t // probably already host:port or path-like
	}
	return "https://" + t
}

func checkNucleiArgsAllowlist(args []string) error {
	for _, a := range args {
		if a == "" || !strings.HasPrefix(a, "-") {
			continue
		}
		if !allowedNucleiArgs[a] {
			return fmt.Errorf("argument %q is not in nuclei allowlist (template-update, interact-cli, "+
				"and code-template flags are intentionally excluded)", a)
		}
	}
	return nil
}

func checkTemplateAllowlist(templates, allowed []string) error {
	allow := make(map[string]bool, len(allowed))
	for _, a := range allowed {
		allow[a] = true
	}
	for _, t := range templates {
		// Templates may be paths like "cves/2024/CVE-2024-12345.yaml" or
		// directory names like "cves". Compare against the leading
		// segment.
		root := t
		if i := strings.IndexAny(t, "/\\"); i >= 0 {
			root = t[:i]
		}
		if !allow[root] {
			return fmt.Errorf("template %q (category %q) not in policy allowlist", t, root)
		}
	}
	return nil
}

// parseNucleiJSONL parses nuclei's -jsonl output, one finding per line.
func parseNucleiJSONL(data []byte, fallbackHost string) ([]Finding, error) {
	if len(data) == 0 {
		return nil, errors.New("empty nuclei output")
	}
	type nucleiInfo struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Severity    string   `json:"severity"`
		Tags        []string `json:"tags"`
	}
	type nucleiRecord struct {
		TemplateID string     `json:"template-id"`
		Type       string     `json:"type"`
		Host       string     `json:"host"`
		MatchedAt  string     `json:"matched-at"`
		Info       nucleiInfo `json:"info"`
	}

	var findings []Finding
	parseFailures := 0
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var r nucleiRecord
		if err := json.Unmarshal(line, &r); err != nil {
			parseFailures++
			continue
		}
		host := r.Host
		if host == "" {
			host = fallbackHost
		}
		findings = append(findings, Finding{
			Kind:          "nuclei_match",
			Asset:         host,
			Severity:      severityFromNuclei(r.Info.Severity),
			Title:         r.Info.Name,
			Description:   r.Info.Description,
			EvidenceClass: EvidenceValidated, // nuclei template fired its discriminating payload
			Detail: map[string]any{
				"template_id":  r.TemplateID,
				"type":         r.Type,
				"matched_at":   r.MatchedAt,
				"tags":         r.Info.Tags,
				"raw_severity": r.Info.Severity,
			},
		})
	}
	if err := sc.Err(); err != nil {
		return findings, err
	}
	if len(findings) == 0 && parseFailures > 0 {
		return nil, fmt.Errorf("no parseable nuclei records (%d malformed lines)", parseFailures)
	}
	return findings, nil
}

// severityFromNuclei normalises nuclei's severity labels to the
// auspex Finding.Severity vocabulary.
func severityFromNuclei(s string) string {
	switch strings.ToLower(s) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	case "info", "":
		return "info"
	default:
		return "info"
	}
}

// readDirEntries is a thin wrapper for directory listing kept here
// for parity; not used in the current code path but referenced in
// tests building fixture trees.
func readDirEntries(dir string) ([]os.DirEntry, error) {
	return os.ReadDir(dir)
}
