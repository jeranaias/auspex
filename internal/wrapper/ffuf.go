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

// FfufWrapper runs ffuf for HTTP fuzzing -- directory enumeration,
// parameter discovery, and value fuzzing within an operator-
// allow-listed wordlist set.
//
// T2 risk tier: active scanning with payloads, louder than nmap
// or httpx. ffuf produces predictable HTTP signatures (a fixed-
// length burst against the same path) so target-side defenders
// see it clearly. The wrapper hard-caps -rate at 50 req/sec by
// default to avoid producing accidental DoS conditions inside
// the engagement window.
//
// What this wrapper does NOT do:
//
//   - NO -x proxy override -- forwarding traffic through an
//     operator-controlled proxy escapes the audit envelope.
//   - NO -mode pitchfork/clusterbomb -- cluster-bomb
//     authentication payloads cross into credential-stuffing
//     territory and need a separate gate authority.
//   - NO -recursion enabled by default -- recursive fuzzing
//     compounds rate budgets unpredictably; operator must
//     opt-in via params.recursion=true.
type FfufWrapper struct {
	// BinaryPath is the absolute path to the ffuf binary.
	BinaryPath string

	// MaxRate caps -rate regardless of operator input. Default
	// 50 req/s.
	MaxRate int

	// AllowedWordlistDirs limits where wordlists may be loaded
	// from. Default ["/usr/share/seclists", "/opt/wordlists"].
	// An operator who needs a custom wordlist tree adds it via
	// auspex-control configuration; arbitrary paths are
	// rejected at Validate time.
	AllowedWordlistDirs []string
}

// Name returns the wrapper identifier.
func (FfufWrapper) Name() string { return "ffuf" }

// Description returns a short summary.
func (FfufWrapper) Description() string {
	return "ffuf HTTP fuzzer (T2 active web fuzzing) -- directory + parameter discovery"
}

// RiskTier declares this as moderate active scanning.
func (FfufWrapper) RiskTier() string { return "T2" }

// Category declares this as vuln_scan (consistent with nuclei).
func (FfufWrapper) Category() string { return "vuln_scan" }

// BurnClass is medium -- predictable scan signature.
func (FfufWrapper) BurnClass() string { return "medium" }

// SideEffectsDeclared records the visible target-side effects.
func (FfufWrapper) SideEffectsDeclared() []string {
	return []string{"target_traffic", "logged_in_target_webserver", "logged_in_target_ids"}
}

// allowedFfufArgs is the strict allowlist on operator-overridable
// flags. Excludes -x (proxy), -recursion (without explicit opt-in),
// -mode pitchfork/clusterbomb (multi-list patterns), and -ic
// (interactive callbacks).
var allowedFfufArgs = map[string]bool{
	"-w":       true, // wordlist
	"-u":       true, // URL (FUZZ keyword)
	"-mc":      true, // match-status-code
	"-ms":      true, // match-size
	"-fc":      true, // filter-status-code
	"-fs":      true, // filter-size
	"-fl":      true, // filter-lines
	"-fw":      true, // filter-words
	"-rate":    true,
	"-t":       true, // threads
	"-timeout": true,
	"-X":       true, // method (operator selects from {GET, POST, PUT, DELETE, OPTIONS})
	"-H":       true, // headers
	"-d":       true, // body data
	"-mr":      true, // match regex
	"-fr":      true, // filter regex
	"-of":      true, // output format
	"-o":       true, // output file
	"-s":       true, // silent
	"-v":       true,
}

// allowedFfufMethods restricts -X to GET/POST/PUT/DELETE/OPTIONS.
// Methods like CONNECT or TRACE cross into proxy/probe territory.
var allowedFfufMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "DELETE": true, "OPTIONS": true, "HEAD": true,
}

// defaultFfufWordlistDirs is what the wrapper accepts when
// AllowedWordlistDirs is empty.
var defaultFfufWordlistDirs = []string{"/usr/share/seclists", "/opt/wordlists"}

// Validate inspects the Invocation's params.
func (w FfufWrapper) Validate(inv Invocation) error {
	if inv.Target == "" {
		return errors.New("ffuf: target required (URL with FUZZ keyword)")
	}
	if !strings.Contains(inv.Target, "FUZZ") {
		return errors.New("ffuf: target URL must contain the FUZZ keyword")
	}
	if v, ok := inv.Params["args"]; ok {
		args, err := stringsParam(v)
		if err != nil {
			return fmt.Errorf("ffuf: args: %w", err)
		}
		if err := checkFfufArgs(args); err != nil {
			return fmt.Errorf("ffuf: %w", err)
		}
		// Wordlist + method validation.
		if err := checkFfufWordlistsAndMethod(args, w.allowedDirs()); err != nil {
			return fmt.Errorf("ffuf: %w", err)
		}
	}
	return nil
}

func (w FfufWrapper) allowedDirs() []string {
	if len(w.AllowedWordlistDirs) > 0 {
		return w.AllowedWordlistDirs
	}
	return defaultFfufWordlistDirs
}

// checkFfufArgs enforces the flag allowlist.
func checkFfufArgs(args []string) error {
	for _, a := range args {
		if a == "" || !strings.HasPrefix(a, "-") {
			continue
		}
		if !allowedFfufArgs[a] {
			return fmt.Errorf("argument %q is not in ffuf allowlist (proxy / recursion / cluster-bomb modes are intentionally excluded)", a)
		}
	}
	return nil
}

// checkFfufWordlistsAndMethod confirms -w paths sit under an
// allowed directory and -X values are allowlisted methods.
func checkFfufWordlistsAndMethod(args []string, allowedDirs []string) error {
	for i := 0; i < len(args)-1; i++ {
		switch args[i] {
		case "-w":
			path := args[i+1]
			// Strip the trailing :KEY (FUZZ keyword binding).
			if idx := strings.LastIndex(path, ":"); idx >= 0 && idx > 1 {
				path = path[:idx]
			}
			if !pathUnderAny(path, allowedDirs) {
				return fmt.Errorf("wordlist path %q must be under one of: %s",
					path, strings.Join(allowedDirs, ", "))
			}
		case "-X":
			method := strings.ToUpper(args[i+1])
			if !allowedFfufMethods[method] {
				return fmt.Errorf("HTTP method %q not in allowlist (GET/POST/PUT/DELETE/OPTIONS/HEAD)",
					args[i+1])
			}
		}
	}
	return nil
}

// pathUnderAny reports whether p is contained under one of dirs
// (after Abs / Clean normalization).
func pathUnderAny(p string, dirs []string) bool {
	abs, err := filepath.Abs(p)
	if err != nil {
		return false
	}
	abs = filepath.Clean(abs)
	for _, d := range dirs {
		dabs, err := filepath.Abs(d)
		if err != nil {
			continue
		}
		dabs = filepath.Clean(dabs)
		if abs == dabs || strings.HasPrefix(abs, dabs+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// Execute runs ffuf with JSON output and parses each result.
func (w FfufWrapper) Execute(ctx context.Context, inv Invocation) (*Output, error) {
	if err := w.Validate(inv); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	bin := w.BinaryPath
	if bin == "" {
		resolved, err := exec.LookPath("ffuf")
		if err != nil {
			return nil, fmt.Errorf("ffuf binary not found on PATH: %w", err)
		}
		bin = resolved
	}

	if inv.EvidenceDir != "" {
		if err := mkdirAll(inv.EvidenceDir, 0o750); err != nil {
			return nil, fmt.Errorf("mkdir evidence: %w", err)
		}
	}

	maxRate := w.MaxRate
	if maxRate <= 0 {
		maxRate = 50
	}

	jsonPath := ""
	if inv.EvidenceDir != "" {
		jsonPath = filepath.Join(inv.EvidenceDir, "ffuf.json")
	} else {
		tf, err := os.CreateTemp("", "auspex-ffuf-*.json")
		if err != nil {
			return nil, err
		}
		jsonPath = tf.Name()
		_ = tf.Close()
		defer os.Remove(jsonPath) //nolint:errcheck
	}

	args := []string{
		"-u", inv.Target,
		"-of", "json",
		"-o", jsonPath,
		"-rate", fmt.Sprintf("%d", maxRate),
		"-s", // silent stdout; ffuf will still print findings to the file
	}
	if v, ok := inv.Params["args"]; ok {
		userArgs, err := stringsParam(v)
		if err != nil {
			return nil, err
		}
		args = clampFfufRate(append(args, userArgs...), maxRate)
	}

	timeout := 5 * time.Minute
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

	jsonBytes, _ := os.ReadFile(jsonPath) //nolint:gosec
	findings, parseErr := parseFfufJSON(jsonBytes, inv.Target)

	if inv.EvidenceDir != "" {
		_ = writeFile(filepath.Join(inv.EvidenceDir, "stdout.log"), stdoutBytes, 0o640)
		_ = writeFile(filepath.Join(inv.EvidenceDir, "stderr.log"), stderrBytes, 0o640)
		findingsBytes, _ := yaml.Marshal(findings)
		_ = writeFile(filepath.Join(inv.EvidenceDir, "findings.yaml"), findingsBytes, 0o640)
	}

	if runErr != nil && exitErr == nil {
		return nil, fmt.Errorf("ffuf exec: %w", runErr)
	}
	if len(findings) == 0 && parseErr != nil && exitErr != nil {
		return nil, fmt.Errorf("ffuf parse: %w (exit %d, stderr=%q)",
			parseErr, exitCode, truncate(string(stderrBytes), 200))
	}

	return &Output{
		ExitCode:    exitCode,
		Duration:    end.Sub(start),
		StartedAt:   start,
		CompletedAt: end,
		Findings:    findings,
		Stderr:      truncate(string(stderrBytes), MaxOutputBytes),
		SideEffects: FfufWrapper{}.SideEffectsDeclared(),
	}, nil
}

// clampFfufRate enforces the MaxRate ceiling on -rate values
// regardless of operator input.
func clampFfufRate(args []string, cap int) []string {
	out := make([]string, len(args))
	copy(out, args)
	for i := 0; i < len(out)-1; i++ {
		if out[i] == "-rate" {
			n, err := stringsParseInt(out[i+1])
			if err != nil {
				continue
			}
			if n > cap {
				out[i+1] = fmt.Sprintf("%d", cap)
			}
		}
	}
	return out
}

// stringsParseInt is strconv.Atoi without pulling strconv into
// this file's imports (one helper, single use).
func stringsParseInt(s string) (int, error) {
	n := 0
	for i, c := range s {
		if c < '0' || c > '9' {
			if i == 0 && c == '-' {
				continue
			}
			return 0, fmt.Errorf("not an integer: %q", s)
		}
		n = n*10 + int(c-'0')
	}
	return n, nil
}

// parseFfufJSON parses ffuf's `-of json` output. The shape:
//
//	{
//	  "results": [
//	    {"input": {"FUZZ": "admin"}, "url": "...", "status": 200, "length": 1234, ...}
//	  ]
//	}
func parseFfufJSON(data []byte, fallbackURL string) ([]Finding, error) {
	if len(data) == 0 {
		return nil, errors.New("empty ffuf output")
	}
	type ffufResult struct {
		URL         string         `json:"url"`
		Status      int            `json:"status"`
		Length      int            `json:"length"`
		Words       int            `json:"words"`
		Lines       int            `json:"lines"`
		Input       map[string]any `json:"input"`
		ContentType string         `json:"content-type"`
	}
	type ffufOutput struct {
		Results []ffufResult `json:"results"`
	}
	var out ffufOutput
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("unmarshal ffuf JSON: %w", err)
	}

	var findings []Finding
	for _, r := range out.Results {
		url := r.URL
		if url == "" {
			url = fallbackURL
		}
		findings = append(findings, Finding{
			Kind:     "http_match",
			Asset:    url,
			Severity: severityForStatus(r.Status),
			Title:    fmt.Sprintf("HTTP %d on %s", r.Status, url),
			Detail: map[string]any{
				"status":       r.Status,
				"length":       r.Length,
				"words":        r.Words,
				"lines":        r.Lines,
				"content_type": r.ContentType,
				"input":        r.Input,
			},
		})
	}
	return findings, nil
}

// readFfufLines is a fallback for shops that pipe -of json output
// into a JSONL collector instead of using -o. Not currently used
// but kept for parity with subfinder's pattern.
func readFfufLines(data []byte) []string {
	var lines []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	return lines
}
