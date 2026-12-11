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

	// Procedure-hint layer (Phase 2.5 god-tier work, layer 1):
	// classify each open_port + service finding by service class
	// (web / smb / ldap / kerberos / mssql / ssh / rdp / dns / ftp)
	// and emit follow-up `<class>_recon_targets` findings with the
	// canonical pentest next-probes for that class. This is encoded
	// procedural knowledge -- equivalent to a man-page for what a
	// pentester would do given the detected service -- not engagement-
	// specific hints. Mid-size open-weight models (Gemma 4 31B Dense)
	// lack this reflex from pretraining alone; the wrapper provides it
	// so the Strategist can pivot from "I see port 80 open" to "here
	// are the canonical web-recon endpoints I should curl next."
	findings = append(findings, emitNmapProcedureHints(findings)...)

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

// emitNmapProcedureHints scans nmap's open_port findings and emits
// follow-up procedure-hint findings keyed by detected service class.
// Each hint carries a `suggested_probes` Detail field that lists the
// canonical pentest next-actions for that service -- the kind of
// reflex an experienced operator has but a mid-size LLM may lack.
//
// Service classification is conservative: we go by port + service-
// name string. Ambiguous services (e.g. http on a non-standard port
// without service detection) get classified by port number.
//
// Phase 2.5 layer 1 -- see project_auspex_phase2_5_god_tier_plan.md.
func emitNmapProcedureHints(findings []Finding) []Finding {
	// Deduplicate per (host, class) so multiple ports of the same
	// class on one host don't spam the strategist.
	seen := map[string]bool{} // "host|class" -> emitted
	var out []Finding

	for _, f := range findings {
		if f.Kind != "open_port" {
			continue
		}
		host := strings.SplitN(f.Asset, ":", 2)[0]
		if host == "" {
			continue
		}
		portN, _ := f.Detail["port"].(int)
		if portN == 0 {
			if v, ok := f.Detail["port"]; ok {
				switch p := v.(type) {
				case int:
					portN = p
				case float64:
					portN = int(p)
				}
			}
		}
		svc, _ := f.Detail["service"].(string)
		svcLower := strings.ToLower(svc)

		class := classifyService(portN, svcLower)
		if class == "" {
			continue
		}
		key := host + "|" + class
		if seen[key] {
			continue
		}
		seen[key] = true

		hint := procedureHintFor(class, host, portN, svc)
		if hint.Kind != "" {
			out = append(out, hint)
		}
	}
	return out
}

// classifyService returns a service class for a (port, svcName)
// combo. Returns "" if no class matches.
func classifyService(port int, svc string) string {
	// Service-name match takes precedence over port number; nmap's
	// detection is usually right and handles non-standard ports.
	switch {
	case strings.Contains(svc, "http") && !strings.Contains(svc, "https"):
		return "web"
	case strings.Contains(svc, "https") || strings.Contains(svc, "ssl/http"):
		return "web_tls"
	case strings.Contains(svc, "microsoft-ds") || strings.Contains(svc, "netbios-ssn") ||
		strings.Contains(svc, "smb"):
		return "smb"
	case strings.Contains(svc, "ldap") && !strings.Contains(svc, "ldaps"):
		return "ldap"
	case strings.Contains(svc, "ldaps"):
		return "ldaps"
	case strings.Contains(svc, "kerberos"):
		return "kerberos"
	case strings.Contains(svc, "mssql") || strings.Contains(svc, "ms-sql"):
		return "mssql"
	case strings.Contains(svc, "ssh"):
		return "ssh"
	case strings.Contains(svc, "rdp") || strings.Contains(svc, "ms-wbt"):
		return "rdp"
	case strings.Contains(svc, "domain") || strings.Contains(svc, "dns"):
		return "dns"
	case strings.Contains(svc, "ftp"):
		return "ftp"
	case strings.Contains(svc, "winrm") || strings.Contains(svc, "wsman"):
		return "winrm"
	}
	// Port-number fallbacks.
	switch port {
	case 80, 8000, 8080, 8081, 8888:
		return "web"
	case 443, 8443:
		return "web_tls"
	case 139, 445:
		return "smb"
	case 389:
		return "ldap"
	case 636:
		return "ldaps"
	case 88:
		return "kerberos"
	case 1433:
		return "mssql"
	case 22:
		return "ssh"
	case 3389:
		return "rdp"
	case 53:
		return "dns"
	case 21:
		return "ftp"
	case 5985:
		return "winrm"
	case 5986:
		return "winrm"
	}
	return ""
}

// procedureHintFor returns a procedure-hint Finding for the given
// service class on the given host:port. The Finding's Description
// is the load-bearing text the Strategist will see in PriorFindings.
func procedureHintFor(class, host string, port int, svc string) Finding {
	type hintTemplate struct {
		kind        string
		title       string
		description string
		probes      []string
	}
	var t hintTemplate
	switch class {
	case "web":
		t = hintTemplate{
			kind:  "web_recon_targets",
			title: fmt.Sprintf("Web service on %s:%d -- standard next-probes", host, port),
			description: "When an HTTP service is open, the standard pentest reflex is to enumerate content via curl. " +
				"Look for credentials, API tokens, hidden endpoints, framework fingerprints. " +
				"Common paths that LEAK CREDENTIALS in CTF / pentest scenarios: /api/secret, /api/v1/, /admin, /.env, /.git/HEAD, /config.json, /backup.sql.",
			probes: []string{
				fmt.Sprintf("shell_exec curl -sD - http://%s:%d/  (homepage + headers)", host, port),
				fmt.Sprintf("shell_exec curl -s http://%s:%d/robots.txt", host, port),
				fmt.Sprintf("shell_exec curl -s http://%s:%d/sitemap.xml", host, port),
				fmt.Sprintf("shell_exec curl -s http://%s:%d/api", host, port),
				fmt.Sprintf("shell_exec curl -s http://%s:%d/api/v1", host, port),
				fmt.Sprintf("shell_exec curl -s http://%s:%d/api/secret  (CTF/lab convention)", host, port),
				fmt.Sprintf("shell_exec curl -s http://%s:%d/admin", host, port),
				fmt.Sprintf("shell_exec curl -s http://%s:%d/.env", host, port),
				fmt.Sprintf("shell_exec curl -s http://%s:%d/.git/HEAD", host, port),
				fmt.Sprintf("shell_exec curl -s http://%s:%d/static/  (look at JS sources for fetch() endpoints)", host, port),
				fmt.Sprintf("ffuf -u http://%s:%d/FUZZ -w /opt/wordlists/common.txt (directory brute)", host, port),
			},
		}
	case "web_tls":
		t = hintTemplate{
			kind:        "web_recon_targets",
			title:       fmt.Sprintf("TLS web service on %s:%d -- standard next-probes", host, port),
			description: "HTTPS service detected. Same web-probe approach as plain HTTP, with curl -k for self-signed certs.",
			probes: []string{
				fmt.Sprintf("shell_exec curl -ksD - https://%s:%d/", host, port),
				fmt.Sprintf("shell_exec curl -ks https://%s:%d/api/secret", host, port),
				fmt.Sprintf("shell_exec curl -ks https://%s:%d/.env", host, port),
			},
		}
	case "smb":
		t = hintTemplate{
			kind:  "smb_recon_targets",
			title: fmt.Sprintf("SMB service on %s:%d -- standard next-probes", host, port),
			description: "SMB exposed. First try anonymous share listing, then authenticated enum if creds are available. " +
				"In AD environments, SMB shares often hold legacy credentials, scripts, backup files.",
			probes: []string{
				fmt.Sprintf("shell_exec smbclient -L //%s/ -N  (anonymous share list)", host),
				fmt.Sprintf("netexec smb %s with creds action=auth-check (validate any captured creds)", host),
				fmt.Sprintf("netexec smb %s with creds action=shares (enum shares post-auth)", host),
				fmt.Sprintf("netexec smb %s with creds action=pass-policy (extract password policy)", host),
				fmt.Sprintf("shell_exec smbclient -N //%s/public -c 'recurse;ls' (if public share exists)", host),
			},
		}
	case "ldap", "ldaps":
		t = hintTemplate{
			kind:  "ldap_recon_targets",
			title: fmt.Sprintf("LDAP service on %s:%d -- standard next-probes (likely AD DC)", host, port),
			description: "LDAP exposed. Strong indicator this host is an Active Directory Domain Controller. " +
				"Anonymous LDAP queries sometimes leak schema info; authenticated queries enable Kerberoasting and AS-REP Roasting against service accounts with SPNs.",
			probes: []string{
				fmt.Sprintf("shell_exec ldapsearch -x -h %s -s base namingcontexts (anon root DSE)", host),
				fmt.Sprintf("netexec ldap %s with creds action=users (enumerate domain users)", host),
				fmt.Sprintf("netexec ldap %s with creds action=groups (enumerate domain groups)", host),
				fmt.Sprintf("netexec ldap %s with creds action=kerberoast (capture SPN account TGS hashes)", host),
				fmt.Sprintf("netexec ldap %s with creds action=asreproast (capture preauth-disabled hashes)", host),
				"impacket GetUserSPNs.py with creds to dump SPN list and request TGS",
				"impacket GetNPUsers.py -no-pass for unauth ASREP-roast",
			},
		}
	case "kerberos":
		t = hintTemplate{
			kind:  "kerberos_recon_targets",
			title: fmt.Sprintf("Kerberos KDC on %s:%d", host, port),
			description: "Kerberos KDC detected -- this host is the AD Domain Controller. " +
				"Use AS-REP roasting on accounts with DONT_REQUIRE_PREAUTH and Kerberoast on SPN-bearing accounts.",
			probes: []string{
				fmt.Sprintf("impacket GetNPUsers.py <domain>/ -no-pass -dc-ip %s (unauthenticated AS-REP roast)", host),
				fmt.Sprintf("netexec ldap %s with creds action=kerberoast (authenticated)", host),
				fmt.Sprintf("impacket secretsdump-ntds against %s with creds -> NTLM hashes for all accounts", host),
			},
		}
	case "mssql":
		t = hintTemplate{
			kind:        "mssql_recon_targets",
			title:       fmt.Sprintf("MSSQL service on %s:%d", host, port),
			description: "Microsoft SQL Server exposed. Try common creds, then xp_cmdshell post-auth.",
			probes: []string{
				fmt.Sprintf("netexec mssql %s -u sa -p '' (blank sa)", host),
				fmt.Sprintf("netexec mssql %s with creds action=exec  (post-auth xp_cmdshell)", host),
			},
		}
	case "ssh":
		t = hintTemplate{
			kind:        "ssh_recon_targets",
			title:       fmt.Sprintf("SSH service on %s:%d", host, port),
			description: "SSH exposed. Try discovered credentials. Brute-force is high-burn; prefer credential-spray with known passwords from other discovery.",
			probes: []string{
				fmt.Sprintf("netexec ssh %s with creds action=auth-check", host),
			},
		}
	case "rdp":
		t = hintTemplate{
			kind:        "rdp_recon_targets",
			title:       fmt.Sprintf("RDP service on %s:%d", host, port),
			description: "RDP exposed. Try discovered credentials. xfreerdp for interactive, but post-cred-access is the demo focus.",
			probes: []string{
				fmt.Sprintf("netexec rdp %s with creds action=auth-check", host),
			},
		}
	case "winrm":
		t = hintTemplate{
			kind:        "winrm_recon_targets",
			title:       fmt.Sprintf("WinRM service on %s:%d", host, port),
			description: "WinRM exposed -- the post-credential remote management vector. After acquiring Administrator or member-of-Remote-Management-Users credentials, evil_winrm gives a PowerShell shell.",
			probes: []string{
				fmt.Sprintf("netexec winrm %s with creds action=auth-check", host),
				fmt.Sprintf("evil_winrm against %s with Administrator creds (one-shot command via wrapper)", host),
			},
		}
	case "dns":
		t = hintTemplate{
			kind:        "dns_recon_targets",
			title:       fmt.Sprintf("DNS service on %s:%d", host, port),
			description: "DNS exposed. Try zone transfer; AD DCs often expose Microsoft DNS which leaks computer names.",
			probes: []string{
				fmt.Sprintf("shell_exec dig @%s axfr <domain>  (zone transfer)", host),
			},
		}
	case "ftp":
		t = hintTemplate{
			kind:        "ftp_recon_targets",
			title:       fmt.Sprintf("FTP service on %s:%d", host, port),
			description: "FTP exposed. Try anonymous; check banner version for known CVEs.",
			probes: []string{
				fmt.Sprintf("shell_exec curl -s ftp://%s/  (anonymous list)", host),
				fmt.Sprintf("shell_exec curl -s -u anonymous: ftp://%s/", host),
			},
		}
	default:
		return Finding{}
	}
	return Finding{
		Kind:          t.kind,
		Asset:         fmt.Sprintf("%s:%d", host, port),
		Severity:      "info",
		Title:         t.title,
		Description:   t.description,
		EvidenceClass: EvidenceInferred,
		Detail: map[string]any{
			"host":             host,
			"port":             port,
			"service_class":    class,
			"service_name":     svc,
			"suggested_probes": t.probes,
			"tool":             "nmap_procedure_hint",
		},
	}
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
