package wrapper

import (
	"context"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// listenLocal opens a TCP listener on loopback and returns its port.
// Caller must Close the listener when done.
func listenLocal(t *testing.T) (net.Listener, int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().(*net.TCPAddr)
	return l, addr.Port
}

func TestPortScan_DescriptorFields(t *testing.T) {
	w := PortScanWrapper{}
	if w.Name() != "tcp_portscan" {
		t.Errorf("Name: %s", w.Name())
	}
	if w.RiskTier() != "T1" {
		t.Errorf("RiskTier: %s", w.RiskTier())
	}
	if w.Category() != "recon_active" {
		t.Errorf("Category: %s", w.Category())
	}
	if len(w.SideEffectsDeclared()) == 0 {
		t.Error("SideEffectsDeclared empty")
	}
}

func TestPortScan_Validate(t *testing.T) {
	w := PortScanWrapper{}
	if err := w.Validate(Invocation{Target: ""}); err == nil {
		t.Error("expected error on empty target")
	}
	if err := w.Validate(Invocation{Target: "10.0.0.1"}); err != nil {
		t.Errorf("validate basic: %v", err)
	}
	// Bad ports
	if err := w.Validate(Invocation{
		Target: "x",
		Params: map[string]any{"ports": "99999"},
	}); err == nil {
		t.Error("expected error on out-of-range port")
	}
	// Bad concurrency
	if err := w.Validate(Invocation{
		Target: "x",
		Params: map[string]any{"concurrency": 999},
	}); err == nil {
		t.Error("expected error on concurrency out of range")
	}
}

func TestPortScan_OpenPortFound(t *testing.T) {
	l, port := listenLocal(t)
	defer l.Close() //nolint:errcheck

	// Accept goroutine so connections complete
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	w := PortScanWrapper{}
	out, err := w.Execute(context.Background(), Invocation{
		Target: "127.0.0.1",
		Params: map[string]any{
			"ports":      strconv.Itoa(port),
			"timeout_ms": 1000,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	foundOpen := false
	for _, f := range out.Findings {
		if f.Kind == "open_port" {
			foundOpen = true
			if !strings.Contains(f.Asset, strconv.Itoa(port)) {
				t.Errorf("open_port asset missing port: %s", f.Asset)
			}
		}
	}
	if !foundOpen {
		t.Errorf("expected open_port finding for listener on %d; got findings=%v", port, out.Findings)
	}
}

func TestPortScan_ClosedPortNotInFindings(t *testing.T) {
	// Pick a likely-closed high port (no listener)
	l, port := listenLocal(t)
	_ = l.Close()
	// No accept goroutine — port is now closed

	w := PortScanWrapper{}
	out, err := w.Execute(context.Background(), Invocation{
		Target: "127.0.0.1",
		Params: map[string]any{
			"ports":      strconv.Itoa(port),
			"timeout_ms": 500,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, f := range out.Findings {
		if f.Kind == "open_port" && strings.Contains(f.Asset, strconv.Itoa(port)) {
			t.Errorf("closed port should not produce open_port finding; got %v", f)
		}
	}
}

func TestPortScan_ContextCancellation(t *testing.T) {
	w := PortScanWrapper{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // pre-cancel

	_, err := w.Execute(ctx, Invocation{Target: "127.0.0.1"})
	if err == nil {
		t.Error("expected context error on pre-cancelled context")
	}
}

func TestPortScan_TimeoutSpentBeforeAllPorts(t *testing.T) {
	// Use a non-routable address so all ports filter; verify the
	// scan completes within 2x the per-port timeout × ceiling
	// (concurrency floors the wall time).
	w := PortScanWrapper{}
	start := time.Now()
	out, err := w.Execute(context.Background(), Invocation{
		Target: "240.0.0.1", // RFC 6890 reserved; should not respond
		Params: map[string]any{
			"ports":       "1,2,3,4",
			"timeout_ms":  100,
			"concurrency": 4,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)

	// With concurrency=4 and timeout=100ms, total should be ~100ms not 400ms.
	if elapsed > 2*time.Second {
		t.Errorf("scan took too long: %v (concurrency not honored?)", elapsed)
	}
	// Summary finding present
	hasSummary := false
	for _, f := range out.Findings {
		if f.Kind == "scan_summary" {
			hasSummary = true
		}
	}
	if !hasSummary {
		t.Error("expected scan_summary finding when scan covers >= 4 ports")
	}
}

func TestPortScan_NormalizeTargetHost(t *testing.T) {
	cases := map[string]string{
		"10.0.0.1":              "10.0.0.1",
		"https://acme.example/": "acme.example",
		"acme.example:443":      "acme.example",
		"  acme.example  ":      "acme.example",
		"http://10.0.0.1:8080":  "10.0.0.1",
	}
	for in, want := range cases {
		if got := normalizeTargetHost(in); got != want {
			t.Errorf("normalizeTargetHost(%q): got %q, want %q", in, got, want)
		}
	}
}

func TestPortScan_NormalizePorts(t *testing.T) {
	// Comma-separated string
	got, err := normalizePorts("80,443,22")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0] != 22 || got[1] != 80 || got[2] != 443 {
		t.Errorf("normalize string: got %v", got)
	}

	// Int slice
	got, err = normalizePorts([]int{443, 80})
	if err != nil {
		t.Fatal(err)
	}
	if got[0] != 80 || got[1] != 443 {
		t.Errorf("normalize ints: got %v", got)
	}

	// []any (yaml/json shape)
	got, err = normalizePorts([]any{80, 443.0, "8080"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Errorf("normalize mixed: got %v", got)
	}

	// Out of range
	if _, err := normalizePorts("99999"); err == nil {
		t.Error("expected error on out-of-range port")
	}

	// Invalid
	if _, err := normalizePorts("abc"); err == nil {
		t.Error("expected error on non-numeric port")
	}

	// Empty
	if _, err := normalizePorts(""); err == nil {
		t.Error("expected error on empty port list")
	}
}

func TestPortScan_EvidenceWritten(t *testing.T) {
	l, port := listenLocal(t)
	defer l.Close() //nolint:errcheck
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	dir := t.TempDir()
	w := PortScanWrapper{}
	_, err := w.Execute(context.Background(), Invocation{
		Target:      "127.0.0.1",
		EvidenceDir: dir,
		Params: map[string]any{
			"ports":      strconv.Itoa(port),
			"timeout_ms": 1000,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"findings.yaml", "stdout.log", "stderr.log"} {
		if _, err := readFile(filepath.Join(dir, name)); err != nil {
			t.Errorf("missing evidence file %s: %v", name, err)
		}
	}
}

func TestPortScan_ServiceName(t *testing.T) {
	cases := map[int]string{
		22: "ssh", 80: "http", 443: "https", 3389: "rdp", 99999: "",
	}
	for port, want := range cases {
		if got := serviceName(port); got != want {
			t.Errorf("serviceName(%d): got %q, want %q", port, got, want)
		}
	}
}

// readFile is a small test helper to avoid importing os in every test.
func readFile(path string) ([]byte, error) {
	return readFileImpl(path)
}
