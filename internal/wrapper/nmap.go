package wrapper

import (
	"context"
	"encoding/xml"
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

// NmapWrapper runs nmap against the target and emits structured
// findings parsed from nmap's XML output.
//
// T2 risk tier: real-tool active recon with default service detection.
// Subprocess wrapper — refuses cleanly when nmap is not on PATH so a
// missing binary surfaces as a typed error rather than a runtime panic.
//
// Default invocation profile is "-sT -sV --top-ports 100 -T3", a
// conservative connect-scan with version detection and no scripts. The
// operator can override with params.args (allowlist-checked) for richer
// scans within the policy's permitted side-effect envelope.
type NmapWrapper struct {
	// BinaryPath is the absolute path to the nmap binary. If empty,
	// the wrapper resolves "nmap" via PATH at Execute time. Tests
	// inject a fake binary here.
	BinaryPath string
}

// Name returns the wrapper identifier.
func (NmapWrapper) Name() string { return "nmap" }

// Description returns a short summary.
func (NmapWrapper) Description() string {
	return "nmap subprocess wrapper with XML output parsing (T2 active recon)"
}

// RiskTier declares this as moderate active recon.
func (NmapWrapper) RiskTier() string { return "T2" }

// Category declares this as recon_active.
func (NmapWrapper) Category() string { return "recon_active" }

// BurnClass declares this as medium-burn (visible scan signatures).
func (NmapWrapper) BurnClass() string { return "medium" }

// SideEffectsDeclared returns the side-effect categories.
func (NmapWrapper) SideEffectsDeclared() []string {
	return []string{"target_traffic", "logged_in_target_firewall", "logged_in_target_ids"}
}

// allowedNmapArgs is the strict allowlist of operator-overridable args.
// Anything outside this set is rejected by Validate. The intent is to
// keep wrapped nmap inside the side-effect envelope declared above —
// scripts (--script) and OS-fingerprinting (-O) cross into burn classes
// the gate must approve separately.
var allowedNmapArgs = map[string]bool{
	"-sT":         true, // TCP connect-scan
	"-sV":         true, // Version detection
	"-Pn":         true, // Skip host discovery
	"-n":          true, // No DNS
	"-v":          true, // Verbose (logging only)
	"-vv":         true, // Very verbose
	"-T2":         true, // Polite timing
	"-T3":         true, // Normal timing
	"-T4":         true, // Aggressive timing
	"--top-ports": true,
	"--max-rate":  true,
	"--min-rate":  true,
	"-p":          true, // Port spec
	"--reason":    true,
	"--open":      true,
}

// Validate inspects Invocation params.
func (w NmapWrapper) Validate(inv Invocation) error {
	if inv.Target == "" {
		return errors.New("nmap: target required")
	}
	if v, ok := inv.Params["args"]; ok {
		args, err := stringsParam(v)
		if err != nil {
			return fmt.Errorf("nmap: args: %w", err)
		}
		if err := checkArgsAllowlist(args); err != nil {
			return fmt.Errorf("nmap: %w", err)
		}
	}
	if v, ok := inv.Params["timeout_sec"]; ok {
		if _, err := paramToInt(v); err != nil {
			return fmt.Errorf("nmap: timeout_sec: %w", err)
		}
	}
	return nil
}

// defaultNmapArgs is the conservative profile used when params.args is absent.
var defaultNmapArgs = []string{"-sT", "-sV", "-Pn", "-n", "--top-ports", "100", "-T3", "--reason", "--open"}

// Execute runs nmap with XML output, parses results, writes evidence.
func (w NmapWrapper) Execute(ctx context.Context, inv Invocation) (*Output, error) {
	if err := w.Validate(inv); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	bin := w.BinaryPath
	if bin == "" {
		resolved, err := exec.LookPath("nmap")
		if err != nil {
			return nil, fmt.Errorf("nmap binary not found on PATH: %w", err)
		}
		bin = resolved
	}

	args := defaultNmapArgs
	if v, ok := inv.Params["args"]; ok {
		userArgs, err := stringsParam(v)
		if err != nil {
			return nil, err
		}
		args = userArgs
	}

	timeout := 5 * time.Minute
	if v, ok := inv.Params["timeout_sec"]; ok {
		if n, err := paramToInt(v); err == nil && n > 0 {
			timeout = time.Duration(n) * time.Second
		}
	}

	host := normalizeTargetHost(inv.Target)

	// nmap writes XML to a file when given -oX <path>; this is more
	// reliable than parsing stdout because the wrapper can capture the
	// raw stdout/stderr separately for evidence.
	if inv.EvidenceDir != "" {
		if err := mkdirAll(inv.EvidenceDir, 0o750); err != nil {
			return nil, fmt.Errorf("mkdir evidence: %w", err)
		}
	}
	xmlPath := ""
	if inv.EvidenceDir != "" {
		xmlPath = filepath.Join(inv.EvidenceDir, "nmap.xml")
	} else {
		// In-memory XML via tempfile so the parser still has something
		// to read; cleaned up before return.
		tf, err := os.CreateTemp("", "auspex-nmap-*.xml")
		if err != nil {
			return nil, err
		}
		xmlPath = tf.Name()
		_ = tf.Close()
		defer os.Remove(xmlPath) //nolint:errcheck
	}

	fullArgs := append([]string{}, args...)
	fullArgs = append(fullArgs, "-oX", xmlPath, host)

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

	// Parse XML (best-effort; nmap may write partial XML on timeout)
	xmlBytes, _ := os.ReadFile(xmlPath) //nolint:gosec
	findings, parseErr := parseNmapXML(xmlBytes, host)

	// Write evidence files
	if inv.EvidenceDir != "" {
		_ = writeFile(filepath.Join(inv.EvidenceDir, "stdout.log"), stdoutBytes, 0o640)
		_ = writeFile(filepath.Join(inv.EvidenceDir, "stderr.log"), stderrBytes, 0o640)
		findingsBytes, _ := yaml.Marshal(findings)
		_ = writeFile(filepath.Join(inv.EvidenceDir, "findings.yaml"), findingsBytes, 0o640)
	}

	// Hard error: process didn't even start (vs. nmap exited non-zero with results)
	if runErr != nil && exitErr == nil {
		return nil, fmt.Errorf("nmap exec: %w", runErr)
	}

	// If we got nothing parseable AND nmap exited nonzero, surface that.
	if len(findings) == 0 && parseErr != nil && exitErr != nil {
		return nil, fmt.Errorf("nmap parse: %w (exit %d, stderr=%q)", parseErr, exitCode, truncate(string(stderrBytes), 200))
	}

	return &Output{
		ExitCode:    exitCode,
		Duration:    end.Sub(start),
		StartedAt:   start,
		CompletedAt: end,
		Findings:    findings,
		Stderr:      truncate(string(stderrBytes), MaxOutputBytes),
		SideEffects: NmapWrapper{}.SideEffectsDeclared(),
	}, nil
}

// --- XML parsing ---

type nmapXML struct {
	XMLName xml.Name   `xml:"nmaprun"`
	Hosts   []nmapHost `xml:"host"`
}

type nmapHost struct {
	Status nmapStatus `xml:"status"`
	Addrs  []nmapAddr `xml:"address"`
	Ports  nmapPorts  `xml:"ports"`
}

type nmapStatus struct {
	State string `xml:"state,attr"`
}

type nmapAddr struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
}

type nmapPorts struct {
	Ports []nmapPort `xml:"port"`
}

type nmapPort struct {
	Protocol string      `xml:"protocol,attr"`
	PortID   string      `xml:"portid,attr"`
	State    nmapState   `xml:"state"`
	Service  nmapService `xml:"service"`
}

type nmapState struct {
	State  string `xml:"state,attr"`
	Reason string `xml:"reason,attr"`
}

type nmapService struct {
	Name    string `xml:"name,attr"`
	Product string `xml:"product,attr"`
	Version string `xml:"version,attr"`
	Extra   string `xml:"extrainfo,attr"`
}

func parseNmapXML(data []byte, fallbackHost string) ([]Finding, error) {
	if len(data) == 0 {
		return nil, errors.New("empty nmap XML")
	}
	var run nmapXML
	if err := xml.Unmarshal(data, &run); err != nil {
		return nil, fmt.Errorf("unmarshal nmap XML: %w", err)
	}

	var findings []Finding
	for _, h := range run.Hosts {
		hostAddr := fallbackHost
		for _, a := range h.Addrs {
			if a.AddrType == "ipv4" || a.AddrType == "ipv6" {
				hostAddr = a.Addr
				break
			}
		}
		if h.Status.State != "" && h.Status.State != "up" {
			findings = append(findings, Finding{
				Kind:     "host_down",
				Asset:    hostAddr,
				Severity: "info",
				Title:    "Host not up: " + h.Status.State,
			})
			continue
		}
		for _, p := range h.Ports.Ports {
			if p.State.State != "open" {
				continue
			}
			portN, _ := strconv.Atoi(p.PortID)
			svc := p.Service.Name
			banner := strings.TrimSpace(strings.Join([]string{p.Service.Product, p.Service.Version, p.Service.Extra}, " "))
			f := Finding{
				Kind:          "open_port",
				Asset:         fmt.Sprintf("%s:%s/%s", hostAddr, p.PortID, p.Protocol),
				Severity:      "info",
				Title:         fmt.Sprintf("%s/%s open (%s)", p.PortID, p.Protocol, svc),
				EvidenceClass: EvidenceObserved, // direct sensor signal: SYN-ACK seen
				Detail: map[string]any{
					"port":     portN,
					"protocol": p.Protocol,
					"service":  svc,
					"reason":   p.State.Reason,
					"banner":   banner,
				},
			}
			findings = append(findings, f)
			if banner != "" {
				findings = append(findings, Finding{
					Kind:          "service",
					Asset:         fmt.Sprintf("%s:%s/%s", hostAddr, p.PortID, p.Protocol),
					Severity:      "info",
					Title:         fmt.Sprintf("%s — %s", svc, banner),
					Description:   "nmap version-detection banner",
					EvidenceClass: EvidenceInferred, // banner string -> service identification is an inference
					Detail: map[string]any{
						"product": p.Service.Product,
						"version": p.Service.Version,
						"extra":   p.Service.Extra,
					},
				})
			}
		}
	}
	return findings, nil
}

// --- helpers ---

func stringsParam(v any) ([]string, error) {
	switch x := v.(type) {
	case []string:
		return x, nil
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			s, ok := e.(string)
			if !ok {
				return nil, fmt.Errorf("expected string, got %T", e)
			}
			out = append(out, s)
		}
		return out, nil
	case string:
		// Whitespace-split for convenience (operators often type
		// "-sT -sV --top-ports 100" as one string).
		return strings.Fields(x), nil
	default:
		return nil, fmt.Errorf("expected []string or string, got %T", v)
	}
}

func checkArgsAllowlist(args []string) error {
	for _, a := range args {
		if a == "" {
			continue
		}
		// Numeric / target-position arguments are accepted; flag
		// arguments must be in the allowlist.
		if !strings.HasPrefix(a, "-") {
			continue
		}
		if !allowedNmapArgs[a] {
			return fmt.Errorf("argument %q is not in nmap allowlist (use --params.args with permitted flags only)", a)
		}
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
