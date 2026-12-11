package wrapper

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// PortScanWrapper performs TCP connect-scan against the target.
//
// "Connect-scan" = full TCP handshake (SYN + SYN-ACK + ACK) + immediate
// close; not stealth SYN-only. Standard pure-Go technique using
// net.DialTimeout. T1 risk tier (light active recon: low-volume, common
// ports only, conservative timeouts).
//
// Default port set is the recon-baseline: well-known TCP services
// (FTP, SSH, Telnet, SMTP, DNS, HTTP, POP3, IMAP, HTTPS, SMB, MySQL,
// PostgreSQL, MSSQL, RDP, VNC, common web alternates). Operators
// override with `params.ports` for engagement-specific lists.
type PortScanWrapper struct{}

// Name returns the wrapper identifier.
func (PortScanWrapper) Name() string { return "tcp_portscan" }

// Description returns a short summary.
func (PortScanWrapper) Description() string {
	return "TCP connect-scan against well-known ports (pure Go, no system deps)"
}

// RiskTier declares this as light active recon.
func (PortScanWrapper) RiskTier() string { return "T1" }

// Category declares this as recon_active.
func (PortScanWrapper) Category() string { return "recon_active" }

// BurnClass declares this as low-burn (conservative profile).
func (PortScanWrapper) BurnClass() string { return "low" }

// SideEffectsDeclared returns the side-effect categories.
//
// TCP connect-scan generates target traffic and likely produces
// firewall log entries on the target side. No persistent state.
func (PortScanWrapper) SideEffectsDeclared() []string {
	return []string{"target_traffic", "logged_in_target_firewall"}
}

// Validate ensures Target is non-empty and any port override is valid.
func (PortScanWrapper) Validate(inv Invocation) error {
	if inv.Target == "" {
		return fmt.Errorf("tcp_portscan: target required")
	}
	if v, ok := inv.Params["ports"]; ok {
		if _, err := normalizePorts(v); err != nil {
			return fmt.Errorf("tcp_portscan: %w", err)
		}
	}
	if v, ok := inv.Params["timeout_ms"]; ok {
		if _, err := paramToInt(v); err != nil {
			return fmt.Errorf("tcp_portscan: timeout_ms: %w", err)
		}
	}
	if v, ok := inv.Params["concurrency"]; ok {
		n, err := paramToInt(v)
		if err != nil {
			return fmt.Errorf("tcp_portscan: concurrency: %w", err)
		}
		if n < 1 || n > 256 {
			return fmt.Errorf("tcp_portscan: concurrency must be 1..256, got %d", n)
		}
	}
	return nil
}

// defaultPorts is the recon-baseline TCP port list.
//
// Ordered by approximate frequency in real environments; scanner returns
// findings sorted by port number for stable output.
var defaultPorts = []int{
	21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
	465, 587, 993, 995, 1433, 1521, 1723, 2049, 3306, 3389,
	5432, 5900, 5985, 5986, 6379, 8000, 8080, 8443, 8888, 9090,
	9200, 9418, 11211, 27017,
}

// Execute scans the target and produces per-port findings.
func (w PortScanWrapper) Execute(ctx context.Context, inv Invocation) (*Output, error) {
	if err := w.Validate(inv); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	start := time.Now().UTC().Truncate(time.Microsecond)

	// Resolve params
	ports := defaultPorts
	if v, ok := inv.Params["ports"]; ok {
		p, err := normalizePorts(v)
		if err != nil {
			return nil, err
		}
		ports = p
	}
	timeout := 2 * time.Second
	if v, ok := inv.Params["timeout_ms"]; ok {
		ms, _ := paramToInt(v)
		if ms > 0 {
			timeout = time.Duration(ms) * time.Millisecond
		}
	}
	concurrency := 16
	if v, ok := inv.Params["concurrency"]; ok {
		n, _ := paramToInt(v)
		if n > 0 {
			concurrency = n
		}
	}

	// Resolve target → host (strip URL scheme/path if present)
	host := normalizeTargetHost(inv.Target)

	// Concurrent scan with bounded worker pool
	results := scanPorts(ctx, host, ports, timeout, concurrency)

	// Build findings — only ports observed open generate findings;
	// closed/filtered ports are summary stats. Federal-customer
	// reports want signal, not noise.
	var findings []Finding
	openCount, closedCount, filteredCount := 0, 0, 0
	for _, r := range results {
		switch r.state {
		case "open":
			openCount++
			findings = append(findings, Finding{
				Kind:     "open_port",
				Asset:    fmt.Sprintf("%s:%d", host, r.port),
				Severity: "info",
				Title:    fmt.Sprintf("TCP/%d open (%s)", r.port, serviceName(r.port)),
				Detail: map[string]any{
					"port":       r.port,
					"protocol":   "tcp",
					"service":    serviceName(r.port),
					"latency_ms": r.latencyMS,
				},
			})
		case "closed":
			closedCount++
		case "filtered":
			filteredCount++
		}
	}

	// Optional summary finding when scan was substantive
	if len(ports) >= 4 {
		findings = append(findings, Finding{
			Kind:     "scan_summary",
			Asset:    host,
			Severity: "info",
			Title: fmt.Sprintf("TCP scan: %d open / %d closed / %d filtered (of %d)",
				openCount, closedCount, filteredCount, len(ports)),
			Detail: map[string]any{
				"open":     openCount,
				"closed":   closedCount,
				"filtered": filteredCount,
				"total":    len(ports),
			},
		})
	}

	// Write evidence files if dir provided
	if inv.EvidenceDir != "" {
		if err := mkdirAll(inv.EvidenceDir, 0o750); err != nil {
			return nil, fmt.Errorf("mkdir evidence: %w", err)
		}
		findingsBytes, err := yaml.Marshal(findings)
		if err != nil {
			return nil, fmt.Errorf("marshal findings: %w", err)
		}
		if err := writeFile(filepath.Join(inv.EvidenceDir, "findings.yaml"), findingsBytes, 0o640); err != nil {
			return nil, err
		}
		if err := writeFile(filepath.Join(inv.EvidenceDir, "stdout.log"),
			[]byte(buildPortscanStdout(host, results)), 0o640); err != nil {
			return nil, err
		}
		if err := writeFile(filepath.Join(inv.EvidenceDir, "stderr.log"), []byte{}, 0o640); err != nil {
			return nil, err
		}
	}

	end := time.Now().UTC().Truncate(time.Microsecond)
	return &Output{
		ExitCode:    0,
		Duration:    end.Sub(start),
		StartedAt:   start,
		CompletedAt: end,
		Findings:    findings,
		SideEffects: []string{"target_traffic", "logged_in_target_firewall"},
	}, nil
}

// --- scanning ---

type portResult struct {
	port      int
	state     string // open | closed | filtered
	latencyMS int64
}

func scanPorts(ctx context.Context, host string, ports []int, timeout time.Duration, concurrency int) []portResult {
	results := make([]portResult, len(ports))
	indexByPort := map[int]int{}
	for i, p := range ports {
		indexByPort[p] = i
	}

	jobs := make(chan int, len(ports))
	var wg sync.WaitGroup

	worker := func() {
		defer wg.Done()
		for port := range jobs {
			select {
			case <-ctx.Done():
				results[indexByPort[port]] = portResult{port: port, state: "filtered"}
				continue
			default:
			}
			results[indexByPort[port]] = scanOne(ctx, host, port, timeout)
		}
	}

	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go worker()
	}
	for _, p := range ports {
		jobs <- p
	}
	close(jobs)
	wg.Wait()

	// Sort by port number for deterministic output
	sort.Slice(results, func(i, j int) bool { return results[i].port < results[j].port })
	return results
}

func scanOne(ctx context.Context, host string, port int, timeout time.Duration) portResult {
	start := time.Now()
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	latencyMS := time.Since(start).Milliseconds()

	if err == nil {
		_ = conn.Close()
		return portResult{port: port, state: "open", latencyMS: latencyMS}
	}

	// Distinguish "connection refused" (closed) from "timeout" (filtered).
	// Many systems return ECONNREFUSED quickly; firewalls drop silently.
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "refused"):
		return portResult{port: port, state: "closed", latencyMS: latencyMS}
	case strings.Contains(msg, "timeout"), strings.Contains(msg, "i/o timeout"):
		return portResult{port: port, state: "filtered", latencyMS: latencyMS}
	default:
		return portResult{port: port, state: "filtered", latencyMS: latencyMS}
	}
}

// --- helpers ---

// normalizeTargetHost strips URL scheme/path/port from a target.
//
// Examples:
//
//	"10.0.0.1"               -> "10.0.0.1"
//	"https://acme.example/x" -> "acme.example"
//	"acme.example:443"       -> "acme.example"
func normalizeTargetHost(t string) string {
	t = strings.TrimSpace(t)
	if i := strings.Index(t, "://"); i >= 0 {
		t = t[i+3:]
	}
	if i := strings.IndexByte(t, '/'); i >= 0 {
		t = t[:i]
	}
	if h, _, err := net.SplitHostPort(t); err == nil {
		t = h
	}
	return t
}

// normalizePorts accepts an int slice, []any (from YAML/JSON unmarshal),
// or comma-separated string and returns a sorted unique []int.
func normalizePorts(v any) ([]int, error) {
	out := map[int]bool{}
	add := func(n int) error {
		if n < 1 || n > 65535 {
			return fmt.Errorf("port %d out of range 1..65535", n)
		}
		out[n] = true
		return nil
	}

	switch x := v.(type) {
	case []int:
		for _, n := range x {
			if err := add(n); err != nil {
				return nil, err
			}
		}
	case []any:
		for _, e := range x {
			n, err := paramToInt(e)
			if err != nil {
				return nil, err
			}
			if err := add(n); err != nil {
				return nil, err
			}
		}
	case string:
		for _, p := range strings.Split(x, ",") {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			n, err := strconv.Atoi(p)
			if err != nil {
				return nil, fmt.Errorf("port %q not numeric", p)
			}
			if err := add(n); err != nil {
				return nil, err
			}
		}
	default:
		return nil, fmt.Errorf("ports: expected int slice or comma-separated string, got %T", v)
	}

	ports := make([]int, 0, len(out))
	for p := range out {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	if len(ports) == 0 {
		return nil, fmt.Errorf("no valid ports provided")
	}
	return ports, nil
}

func paramToInt(v any) (int, error) {
	switch n := v.(type) {
	case int:
		return n, nil
	case int64:
		return int(n), nil
	case float64:
		return int(n), nil
	case string:
		return strconv.Atoi(n)
	default:
		return 0, fmt.Errorf("not numeric: %T", v)
	}
}

// serviceName returns the IANA-registered service name for a port (best-effort,
// not authoritative; for cosmetic display only).
func serviceName(port int) string {
	known := map[int]string{
		21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
		80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc",
		139: "netbios-ssn", 143: "imap", 443: "https", 445: "smb",
		465: "smtps", 587: "submission", 993: "imaps", 995: "pop3s",
		1433: "mssql", 1521: "oracle", 1723: "pptp", 2049: "nfs",
		3306: "mysql", 3389: "rdp", 5432: "postgres", 5900: "vnc",
		5985: "winrm", 5986: "winrm-tls", 6379: "redis",
		8000: "http-alt", 8080: "http-alt", 8443: "https-alt",
		8888: "http-alt", 9090: "http-alt", 9200: "elasticsearch",
		9418: "git", 11211: "memcached", 27017: "mongo",
	}
	if s, ok := known[port]; ok {
		return s
	}
	return ""
}

func buildPortscanStdout(host string, results []portResult) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "tcp_portscan against %s\n----\n", host)
	for _, r := range results {
		if r.state == "open" {
			fmt.Fprintf(&sb, "%5d/tcp open      %s (%dms)\n", r.port, serviceName(r.port), r.latencyMS)
		}
	}
	open, closed, filtered := 0, 0, 0
	for _, r := range results {
		switch r.state {
		case "open":
			open++
		case "closed":
			closed++
		case "filtered":
			filtered++
		}
	}
	fmt.Fprintf(&sb, "----\n%d open, %d closed, %d filtered (of %d total)\n",
		open, closed, filtered, len(results))
	return sb.String()
}
