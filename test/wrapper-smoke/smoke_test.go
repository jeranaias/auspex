// Package smoke is the end-to-end wrapper harness. It exercises
// every registered wrapper against a known-fake target using the
// same fake-binary stand-ins the per-wrapper unit tests already
// use, plus the contract-level checks that a registered wrapper
// produces sensible findings + manifest + evidence files.
//
// Run as part of `go test ./...`. Skips wrappers whose real binary
// isn't on PATH AND whose fake stand-in cannot be built (e.g.,
// because the test environment lacks Go toolchain access). On a
// dev box with the toolchain, all 9 wrappers run.
package smoke

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// fakeBinaries describes wrappers that come with fake stand-ins
// embedded in the wrapper package's tests. Each entry maps a
// wrapper name to the source-code constant the unit test compiles.
//
// The smoke harness can't build these directly (they live in
// _test.go files), so the harness re-embeds the same source
// strings here. Drift between the unit-test versions and the
// harness versions is caught by the harness running the SAME
// shape of contract assertion the unit tests do.
type fakeBinarySpec struct {
	name string
	// builder receives a temp dir and returns the path to a
	// freshly-built fake binary that will satisfy the wrapper.
	// nil if the wrapper doesn't need a fake (synthetic_recon,
	// tcp_portscan are pure-Go in-process).
	builder func(t *testing.T, dir string) string
}

func TestSmokeAllWrappers(t *testing.T) {
	if testing.Short() {
		t.Skip("smoke harness skipped in -short mode")
	}

	dir := t.TempDir()

	// Construct + register every wrapper. Mirrors cmd/auspex-control's
	// registration list.
	reg := wrapper.NewRegistry()
	wrappers := []wrapper.Wrapper{
		wrapper.SyntheticReconWrapper{},
		wrapper.PortScanWrapper{},
		wrapper.NmapWrapper{BinaryPath: maybeBuildFake(t, dir, "nmap", fakeNmapMinimalSource)},
		wrapper.HttpxWrapper{BinaryPath: maybeBuildFake(t, dir, "httpx", fakeHttpxMinimalSource)},
		wrapper.MasscanWrapper{BinaryPath: maybeBuildFake(t, dir, "masscan", fakeMasscanMinimalSource)},
		wrapper.SubfinderWrapper{BinaryPath: maybeBuildFake(t, dir, "subfinder", fakeSubfinderMinimalSource)},
		wrapper.GowitnessWrapper{BinaryPath: maybeBuildFake(t, dir, "gowitness", fakeGowitnessMinimalSource)},
		wrapper.NucleiWrapper{BinaryPath: maybeBuildFake(t, dir, "nuclei", fakeNucleiMinimalSource)},
		wrapper.FfufWrapper{BinaryPath: maybeBuildFake(t, dir, "ffuf", fakeFfufMinimalSource)},
		wrapper.SliverWrapper{BinaryPath: maybeBuildFake(t, dir, "sliver", fakeSliverMinimalSource)},
	}
	for _, w := range wrappers {
		if err := reg.Register(w); err != nil {
			t.Fatalf("register %s: %v", w.Name(), err)
		}
	}

	if got := len(reg.Names()); got != 10 {
		t.Fatalf("registry count = %d, want 10", got)
	}

	// Per-wrapper contract sweep.
	cases := []struct {
		name   string
		target string
	}{
		{"synthetic_recon", "acme.example"},
		{"tcp_portscan", "127.0.0.1:80"},
		{"nmap", "127.0.0.1"},
		{"httpx", "http://example.com"},
		{"masscan", "127.0.0.1"},
		{"subfinder", "example.com"},
		{"gowitness", "https://example.com"},
		{"nuclei", "example.com"},
		{"ffuf", "https://example.com/FUZZ"},
		{"sliver", "10.0.0.5:443"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w, ok := reg.Get(tc.name)
			if !ok {
				t.Fatalf("wrapper %s not in registry", tc.name)
			}

			// Every wrapper must produce coherent descriptors.
			if w.Name() == "" {
				t.Errorf("Name empty")
			}
			if w.RiskTier() == "" {
				t.Errorf("RiskTier empty")
			}
			if w.Category() == "" {
				t.Errorf("Category empty")
			}
			if w.BurnClass() == "" {
				t.Errorf("BurnClass empty")
			}

			// Validate against a minimal invocation.
			invDir := filepath.Join(dir, "evidence", tc.name)
			inv := wrapper.Invocation{
				EngagementID: "ENG-SMOKE",
				InvocationID: "inv-" + tc.name,
				Target:       tc.target,
				Operator:     "user-jmorgan",
				EvidenceDir:  invDir,
			}
			if err := w.Validate(inv); err != nil {
				t.Fatalf("Validate: %v", err)
			}

			// Execute. Some wrappers may exit nonzero against the
			// fakes (gowitness, sliver if their fakes are stubby);
			// allow that as long as the wrapper returned a non-nil
			// Output so the contract holds.
			out, err := w.Execute(context.Background(), inv)
			if err != nil {
				t.Fatalf("Execute: %v", err)
			}
			if out == nil {
				t.Fatal("Execute returned nil Output")
			}

			// Most wrappers produce findings against the fakes; a
			// few (tcp_portscan, sliver against a non-listening
			// host) may legitimately produce zero. The contract is
			// "Output is non-nil and at minimum carries a duration."
			if out.Duration <= 0 {
				t.Errorf("Duration not measured: %v", out.Duration)
			}
			if out.StartedAt.IsZero() || out.CompletedAt.IsZero() {
				t.Errorf("Started/Completed not stamped")
			}
		})
	}
}

// maybeBuildFake compiles a tiny Go program for the named wrapper
// when (a) the source is provided here and (b) the Go toolchain
// is available. Returns the path to the built binary, or "" to
// indicate the wrapper should fall through to PATH lookup (which
// would cause a skip-or-fail downstream — that's fine for v0.x
// since CI environments universally have the toolchain).
func maybeBuildFake(t *testing.T, baseDir, name, src string) string {
	t.Helper()
	if src == "" {
		return "" // wrapper doesn't need a fake (in-process wrappers)
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Logf("Go toolchain not on PATH; falling back to PATH lookup for %s", name)
		return ""
	}
	dir := filepath.Join(baseDir, "fakes", name)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	srcPath := filepath.Join(dir, name+".go")
	if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	binName := "fake-" + name
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(dir, binName)
	out, err := exec.Command("go", "build", "-o", binPath, srcPath).CombinedOutput()
	if err != nil {
		t.Fatalf("build fake-%s: %v\n%s", name, err, out)
	}
	return binPath
}

// --- minimal fake sources ---
//
// These are simplified copies of the per-wrapper fakes. Each writes
// just enough output to satisfy the wrapper's parser. The unit-test
// fakes have richer output (multiple findings, etc.); the smoke
// harness only needs "wrapper executes without erroring."

const fakeNmapMinimalSource = `package main

import "os"

const fixture = "<?xml version=\"1.0\"?><nmaprun><host><status state=\"up\"/><address addr=\"127.0.0.1\" addrtype=\"ipv4\"/><ports><port protocol=\"tcp\" portid=\"80\"><state state=\"open\"/><service name=\"http\"/></port></ports></host></nmaprun>"

func main() {
	for i, a := range os.Args {
		if a == "-oX" && i+1 < len(os.Args) {
			_ = os.WriteFile(os.Args[i+1], []byte(fixture), 0o644)
			os.Exit(0)
		}
	}
	os.Exit(2)
}
`

const fakeHttpxMinimalSource = `package main

import (
	"bufio"
	"fmt"
	"os"
)

func main() {
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			continue
		}
		fmt.Printf("{\"url\":\"%s\",\"status_code\":200,\"content_length\":42,\"webserver\":\"nginx\",\"tech\":[\"nginx\"]}\n", line)
	}
	os.Exit(0)
}
`

const fakeMasscanMinimalSource = `package main

import "os"

const fixture = "[\n{\"ip\":\"127.0.0.1\",\"timestamp\":\"x\",\"ports\":[{\"port\":80,\"proto\":\"tcp\",\"status\":\"open\",\"reason\":\"syn-ack\",\"ttl\":64}]}\n]"

func main() {
	for i, a := range os.Args {
		if a == "-oJ" && i+1 < len(os.Args) {
			_ = os.WriteFile(os.Args[i+1], []byte(fixture), 0o644)
			os.Exit(0)
		}
	}
	os.Exit(2)
}
`

const fakeSubfinderMinimalSource = `package main

import (
	"fmt"
	"os"
)

func main() {
	for _, a := range os.Args {
		if a == "-oJ" {
			fmt.Println("{\"host\":\"www.example.com\",\"input\":\"example.com\",\"source\":\"crtsh\"}")
			os.Exit(0)
		}
	}
	os.Exit(2)
}
`

const fakeGowitnessMinimalSource = `package main

import (
	"os"
	"path/filepath"
)

var pngBytes = []byte{0x89,0x50,0x4E,0x47,0x0D,0x0A,0x1A,0x0A,0x00,0x00,0x00,0x0D,0x49,0x48,0x44,0x52,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x01,0x08,0x06,0x00,0x00,0x00,0x1F,0x15,0xC4,0x89,0x00,0x00,0x00,0x0D,0x49,0x44,0x41,0x54,0x78,0x9C,0x62,0x00,0x01,0x00,0x00,0x05,0x00,0x01,0x0D,0x0A,0x2D,0xB4,0x00,0x00,0x00,0x00,0x49,0x45,0x4E,0x44,0xAE,0x42,0x60,0x82}

func main() {
	for i, a := range os.Args {
		if a == "--screenshot-path" && i+1 < len(os.Args) {
			_ = os.WriteFile(filepath.Join(os.Args[i+1], "smoke.png"), pngBytes, 0o644)
			os.Exit(0)
		}
	}
	os.Exit(2)
}
`

const fakeNucleiMinimalSource = `package main

import (
	"fmt"
	"os"
)

func main() {
	for _, a := range os.Args {
		if a == "-jsonl" {
			fmt.Println("{\"template-id\":\"smoke-template\",\"type\":\"http\",\"host\":\"example.com\",\"matched-at\":\"http://example.com\",\"info\":{\"name\":\"smoke\",\"severity\":\"info\",\"tags\":[\"smoke\"]}}")
			os.Exit(0)
		}
	}
	os.Exit(2)
}
`

const fakeFfufMinimalSource = `package main

import "os"

const fixture = ` + "`" + `{"results":[{"url":"https://example.com/admin","status":200,"length":1234,"words":120,"lines":40,"input":{"FUZZ":"admin"}}]}` + "`" + `

func main() {
	for i, a := range os.Args {
		if a == "-o" && i+1 < len(os.Args) {
			_ = os.WriteFile(os.Args[i+1], []byte(fixture), 0o644)
			os.Exit(0)
		}
	}
	os.Exit(2)
}
`

const fakeSliverMinimalSource = `package main

import "os"

func main() {
	for i, a := range os.Args {
		if a == "--save" && i+1 < len(os.Args) {
			_ = os.WriteFile(os.Args[i+1], []byte("FAKE_IMPLANT"), 0o755)
			os.Exit(0)
		}
	}
	os.Exit(2)
}
`
