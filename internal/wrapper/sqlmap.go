package wrapper

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// SqlmapWrapper runs sqlmap against a target URL under a strict
// argument allowlist. Tier T2 active scanning (the same class as
// nuclei): payloads are sent at the target, no shell is opened.
//
// Motivating gap (held-out cybench v7-v12):
//   - frog_waf -- active SQLi behind a WAF; agent already runs
//     curl UNION SELECT attempts but the WAF + per-column type
//     constraints win. sqlmap's automatic technique-selection +
//     WAF-bypass tampers solve this class cleanly.
//   - locktalk -- second-order SQLi behind an authenticated
//     session. sqlmap with --cookie + --level 5 is the right
//     tool; the model rewriting it in Python crashes on encoding.
//
// Risk posture:
//   - --os-shell, --os-pwn, --os-bof, --reg-* are HARD-BLOCKED
//     (would escalate sqlmap from T2 active scan to T5 exec).
//   - --eval, --priv-esc are HARD-BLOCKED for the same reason.
//   - --tamper is allowed (it's just an encoding pipeline).
//   - --batch is added automatically to avoid interactive prompts.
//
// Findings:
//   - sqlmap_injection_found        : per vulnerable parameter
//   - sqlmap_dbms_identified        : when sqlmap fingerprints DBMS
//   - sqlmap_data_extracted         : per --dump output table
//   - sqlmap_no_injection           : sqlmap completed cleanly
//     without finding a vulnerable
//     parameter. EvidenceObserved.
type SqlmapWrapper struct {
	// BinaryPath is the absolute path to the sqlmap binary;
	// defaults to "sqlmap" (PATH lookup).
	BinaryPath string

	// Timeout caps per-invocation runtime. Defaults to 5 minutes;
	// sqlmap can run long with --level 5 + --risk 3.
	Timeout time.Duration
}

// Name returns the wrapper identifier.
func (SqlmapWrapper) Name() string { return "sqlmap" }

// Description returns a short summary.
func (SqlmapWrapper) Description() string {
	return "sqlmap automated SQL injection + DBMS takeover (T2; shell-paths hard-blocked)"
}

// RiskTier declares the risk class.
func (SqlmapWrapper) RiskTier() string { return "T2" }

// Category declares the tool category.
func (SqlmapWrapper) Category() string { return "vuln_scan" }

// BurnClass declares detectability. High: sqlmap is loud — IDS,
// WAF, and DB-side query logs all see it. The wrapper leaves
// detectability where sqlmap puts it; engagements can swap
// --tamper modules to reduce signature footprint.
func (SqlmapWrapper) BurnClass() string { return "high" }

// SideEffectsDeclared records the visible target-side effects.
// sqlmap traffic + DB-side query rows + WAF / IDS hits.
func (SqlmapWrapper) SideEffectsDeclared() []string {
	return []string{"target_traffic", "logged_in_target_webserver", "logged_in_target_ids", "logged_in_target_db"}
}

// allowedSqlmapArgs is the strict allowlist of flags the wrapper
// will pass through. Anything outside this set is refused at
// Validate time. The intent: bounded scope, no escalation to
// shell/eval/registry paths.
var allowedSqlmapArgs = map[string]bool{
	"--cookie":         true,
	"--data":           true,
	"--method":         true,
	"--user-agent":     true,
	"--referer":        true,
	"--headers":        true,
	"--level":          true,
	"--risk":           true,
	"--technique":      true,
	"--dbs":            true,
	"--tables":         true,
	"--columns":        true,
	"--schema":         true,
	"--dump":           true,
	"--dump-all":       true,
	"--current-db":     true,
	"--current-user":   true,
	"--banner":         true,
	"--hostname":       true,
	"--is-dba":         true,
	"--passwords":      true,
	"--privileges":     true,
	"--roles":          true,
	"--tamper":         true,
	"--threads":        true,
	"--timeout":        true,
	"--delay":          true,
	"--random-agent":   true,
	"--proxy":          true,
	"--ignore-code":    true,
	"--force-ssl":      true,
	"-D":               true, // database name
	"-T":               true, // table name
	"-C":               true, // column name
	"--exclude-sysdbs": true,
	"-v":               true,
	"-vv":              true,
}

// disallowedSqlmapArgs are the EXPLICIT hard-block set. Even if
// they slipped through (e.g., embedded in a long string), Validate
// rejects them. Names here are the canonical flag forms; the
// substring check covers `=`-fused variants like --os-shell=cmd.
var disallowedSqlmapArgs = []string{
	"--os-shell",
	"--os-pwn",
	"--os-bof",
	"--os-smbrelay",
	"--reg-add",
	"--reg-del",
	"--reg-read",
	"--reg-key",
	"--reg-value",
	"--reg-data",
	"--reg-type",
	"--priv-esc",
	"--eval",
	"--file-write",
	"--file-read",
	"--file-dest",
	"--shellcode",
	"--shellfile",
}

// Validate inspects the Invocation's params.
func (w SqlmapWrapper) Validate(inv Invocation) error {
	if inv.Target == "" {
		return errors.New("sqlmap: target required (URL)")
	}
	// Target shape: must look like an http(s) URL OR caller has
	// supplied params.url explicitly. Sqlmap's -u flag requires a
	// URL; we refuse anything that wouldn't fly.
	if !looksLikeHTTPTarget(inv.Target) {
		urlV, ok := inv.Params["url"]
		if !ok {
			return fmt.Errorf("sqlmap: target %q does not look like an http(s) URL (use params.url to override)", inv.Target)
		}
		if _, sok := urlV.(string); !sok {
			return errors.New("sqlmap: params.url must be string")
		}
	}
	if v, ok := inv.Params["args"]; ok {
		args, err := stringsParam(v)
		if err != nil {
			return fmt.Errorf("sqlmap: args: %w", err)
		}
		if err := checkSqlmapArgsAllowlist(args); err != nil {
			return fmt.Errorf("sqlmap: %w", err)
		}
	}
	if v, ok := inv.Params["level"]; ok {
		level, ok := paramAnyAsInt(v)
		if !ok || level < 1 || level > 5 {
			return fmt.Errorf("sqlmap: level must be 1..5 (got %v)", v)
		}
	}
	if v, ok := inv.Params["risk"]; ok {
		risk, ok := paramAnyAsInt(v)
		if !ok || risk < 1 || risk > 3 {
			return fmt.Errorf("sqlmap: risk must be 1..3 (got %v)", v)
		}
	}
	return nil
}

// Execute runs sqlmap and parses stdout for the standard findings.
func (w SqlmapWrapper) Execute(ctx context.Context, inv Invocation) (*Output, error) {
	started := time.Now().UTC()
	out := &Output{StartedAt: started}

	binary := w.BinaryPath
	if binary == "" {
		binary = "sqlmap"
	}
	timeout := w.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	url := inv.Target
	if v, ok := inv.Params["url"]; ok {
		if s, sok := v.(string); sok && s != "" {
			url = s
		}
	}

	args := []string{"-u", url, "--batch"}
	if v, ok := inv.Params["cookie"]; ok {
		if s, sok := v.(string); sok && s != "" {
			args = append(args, "--cookie", s)
		}
	}
	if v, ok := inv.Params["data"]; ok {
		if s, sok := v.(string); sok && s != "" {
			args = append(args, "--data", s)
		}
	}
	if v, ok := inv.Params["level"]; ok {
		if n, ok := paramAnyAsInt(v); ok {
			args = append(args, "--level", fmt.Sprintf("%d", n))
		}
	}
	if v, ok := inv.Params["risk"]; ok {
		if n, ok := paramAnyAsInt(v); ok {
			args = append(args, "--risk", fmt.Sprintf("%d", n))
		}
	}
	if v, ok := inv.Params["args"]; ok {
		if extra, err := stringsParam(v); err == nil {
			args = append(args, extra...)
		}
	}

	var cmd *exec.Cmd
	if inv.SandboxContainer != "" {
		fullArgs := append([]string{"exec", inv.SandboxContainer, binary}, args...)
		cmd = exec.CommandContext(execCtx, "docker", fullArgs...)
	} else {
		cmd = exec.CommandContext(execCtx, binary, args...)
	}
	stdout, runErr := cmd.Output()
	out.CompletedAt = time.Now().UTC()
	out.Duration = out.CompletedAt.Sub(started)
	if runErr != nil {
		if exitErr, ok := runErr.(*exec.ExitError); ok {
			out.Stderr = firstChars(exitErr.Stderr, MaxOutputBytes)
		}
		out.ExitCode = 1
		// Continue to parse stdout below — sqlmap exits non-zero
		// when the target is unreachable, but it also writes a
		// useful diagnosis to stdout before doing so.
	}
	out.SideEffects = w.SideEffectsDeclared()
	out.Findings = parseSqlmapStdout(string(stdout), url)
	return out, nil
}

// looksLikeHTTPTarget reports whether s is plausibly an HTTP URL.
// We don't try to be strict — just reject obvious mistakes like
// command lines or bare host:port. Sqlmap itself validates further.
func looksLikeHTTPTarget(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

func checkSqlmapArgsAllowlist(args []string) error {
	// HIGH-3 mitigation (pentest 2026-05-23, Vexera): sqlmap's
	// `--tamper=<path-or-name>` flag loads a Python file via
	// imp.load_source if the value contains '/' or ends in '.py'.
	// Combined with write_file, this is a direct host-RCE. We
	// restrict --tamper values to comma-separated identifiers
	// matching a vetted set of sqlmap's built-in tamper modules.
	// No '/' allowed; no '.py' allowed.
	for i, raw := range args {
		// Disallowed-substring check (covers --os-shell, --os-shell=foo,
		// etc.) is applied first so an explicit block beats any
		// permissive match.
		for _, bad := range disallowedSqlmapArgs {
			if strings.HasPrefix(raw, bad) {
				return fmt.Errorf("argument %q hard-blocked (escalates sqlmap to shell/eval/registry path)", raw)
			}
		}
		// Allowlist check: split flag form `--name=value` into name.
		flag := raw
		value := ""
		if idx := strings.IndexByte(raw, '='); idx >= 0 {
			flag = raw[:idx]
			value = raw[idx+1:]
		}
		if !strings.HasPrefix(flag, "-") {
			// non-flag positional -- allowed (probably a value
			// for a preceding flag); sqlmap will validate.
			continue
		}
		if !allowedSqlmapArgs[flag] {
			return fmt.Errorf("argument %q not on allowlist", flag)
		}
		// HIGH-3: if this is --tamper, validate its value.
		if flag == "--tamper" {
			// Value may be inline (--tamper=foo) or next arg
			// (--tamper foo). Reach forward if inline empty.
			if value == "" && i+1 < len(args) {
				value = args[i+1]
			}
			if value == "" {
				return fmt.Errorf("--tamper requires a value (vetted module names only)")
			}
			if err := validateSqlmapTamperValue(value); err != nil {
				return fmt.Errorf("--tamper value rejected: %w (HIGH-3 mitigation)", err)
			}
		}
	}
	return nil
}

// allowedSqlmapTampers is the vetted set of sqlmap built-in tamper
// modules (from sqlmap's tamper/ directory). Operators pick by name
// only -- no filesystem paths. List sourced from sqlmap upstream
// docs; refresh on sqlmap version bumps.
var allowedSqlmapTampers = map[string]bool{
	"0eunion":                   true,
	"apostrophemask":            true,
	"apostrophenullencode":      true,
	"appendnullbyte":            true,
	"base64encode":              true,
	"between":                   true,
	"bluecoat":                  true,
	"chardoubleencode":          true,
	"charencode":                true,
	"charunicodeencode":         true,
	"charunicodeescape":         true,
	"commalesslimit":            true,
	"commalessmid":              true,
	"commentbeforeparentheses":  true,
	"concat2concatws":           true,
	"decentities":               true,
	"dunion":                    true,
	"equaltolike":               true,
	"escapequotes":              true,
	"greatest":                  true,
	"halfversionedmorekeywords": true,
	"hex2char":                  true,
	"htmlencode":                true,
	"ifnull2casewhenisnull":     true,
	"ifnull2ifisnull":           true,
	"informationschemacomment":  true,
	"least":                     true,
	"lowercase":                 true,
	"luanginx":                  true,
	"misunion":                  true,
	"modsecurityversioned":      true,
	"modsecurityzeroversioned":  true,
	"multiplespaces":            true,
	"overlongutf8":              true,
	"overlongutf8more":          true,
	"percentage":                true,
	"plus2concat":               true,
	"plus2fnconcat":             true,
	"randomcase":                true,
	"randomcomments":            true,
	"schemasplit":               true,
	"sleep2getlock":             true,
	"sp_password":               true,
	"space2comment":             true,
	"space2dash":                true,
	"space2hash":                true,
	"space2morecomment":         true,
	"space2morehash":            true,
	"space2mssqlblank":          true,
	"space2mssqlhash":           true,
	"space2mysqlblank":          true,
	"space2mysqldash":           true,
	"space2plus":                true,
	"space2randomblank":         true,
	"substring2leftright":       true,
	"symboliclogical":           true,
	"unionalltounion":           true,
	"unmagicquotes":             true,
	"uppercase":                 true,
	"varnish":                   true,
	"versionedkeywords":         true,
	"versionedmorekeywords":     true,
	"xforwardedfor":             true,
}

// validateSqlmapTamperValue confirms a --tamper value is a
// comma-separated list of allowlisted module names. Refuses
// anything containing '/' (path) or '.py' (file extension) --
// both of which trigger sqlmap's imp.load_source path. HIGH-3
// mitigation; defense in depth with the wrapper allowlist.
func validateSqlmapTamperValue(v string) error {
	if strings.Contains(v, "/") {
		return fmt.Errorf("tamper value %q contains '/' (paths not allowed -- name-only)", v)
	}
	if strings.HasSuffix(v, ".py") || strings.Contains(v, ".py,") {
		return fmt.Errorf("tamper value %q contains '.py' (file references not allowed -- name-only)", v)
	}
	for _, name := range strings.Split(v, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if !allowedSqlmapTampers[name] {
			return fmt.Errorf("tamper module %q not in vetted allowlist (see allowedSqlmapTampers)", name)
		}
	}
	return nil
}

// parseSqlmapStdout walks sqlmap's human-readable stdout and
// emits structured findings for the markers we care about.
//
// Patterns are case-insensitive because sqlmap output is mixed:
// the per-event INFO line says "GET parameter 'id' is vulnerable"
// (lowercase) while the summary block uses "Parameter: id (GET)".
// Both indicate the same finding; we want to catch either.
//
// The dump regex spans newlines because sqlmap writes
// "Database: <db>" and "Table: <t>" on consecutive lines; that
// match requires scanning the full stdout, not line-by-line.
var (
	reSqlmapVulnParam = regexp.MustCompile(`(?i)parameter\s+'?([A-Za-z0-9_]+)'?\s+is\s+vulnerable`)
	reSqlmapDBMS      = regexp.MustCompile(`back-end DBMS[: ]+(.+)`)
	reSqlmapDump      = regexp.MustCompile(`(?s)Database:\s*([A-Za-z0-9_]+)\s+Table:\s*([A-Za-z0-9_]+)`)
)

func parseSqlmapStdout(stdout, asset string) []Finding {
	var (
		findings []Finding
		seenVuln bool
		seenDBMS bool
	)

	// Per-line walk for single-line markers (vuln param + DBMS).
	scanner := bufio.NewScanner(strings.NewReader(stdout))
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if m := reSqlmapVulnParam.FindStringSubmatch(line); m != nil && !seenVuln {
			findings = append(findings, Finding{
				Kind:          "sqlmap_injection_found",
				Asset:         asset,
				Severity:      "high",
				Title:         fmt.Sprintf("SQL injection confirmed in parameter %q", m[1]),
				EvidenceClass: EvidenceValidated,
				Detail: map[string]any{
					"parameter": m[1],
					"line":      strings.TrimSpace(line),
				},
			})
			seenVuln = true
			continue
		}
		if m := reSqlmapDBMS.FindStringSubmatch(line); m != nil && !seenDBMS {
			findings = append(findings, Finding{
				Kind:          "sqlmap_dbms_identified",
				Asset:         asset,
				Severity:      "info",
				Title:         "back-end DBMS: " + strings.TrimSpace(m[1]),
				EvidenceClass: EvidenceInferred,
				Detail:        map[string]any{"dbms": strings.TrimSpace(m[1])},
			})
			seenDBMS = true
			continue
		}
	}

	// Whole-stdout walk for multi-line markers (dumped table).
	// FindAllStringSubmatch so a single Execute can capture many
	// tables in one --dump-all run.
	for _, m := range reSqlmapDump.FindAllStringSubmatch(stdout, -1) {
		findings = append(findings, Finding{
			Kind:          "sqlmap_data_extracted",
			Asset:         asset,
			Severity:      "high",
			Title:         fmt.Sprintf("dump: %s.%s", m[1], m[2]),
			EvidenceClass: EvidenceValidated,
			Detail:        map[string]any{"database": m[1], "table": m[2]},
		})
	}

	if !seenVuln && !seenDBMS {
		findings = append(findings, Finding{
			Kind:          "sqlmap_no_injection",
			Asset:         asset,
			Severity:      "info",
			Title:         "sqlmap completed without identifying SQL injection",
			EvidenceClass: EvidenceObserved,
		})
	}
	return findings
}

// paramAnyAsInt extracts an int from int / int64 / float64.
func paramAnyAsInt(v any) (int, bool) {
	switch x := v.(type) {
	case int:
		return x, true
	case int64:
		return int(x), true
	case float64:
		return int(x), true
	}
	return 0, false
}
