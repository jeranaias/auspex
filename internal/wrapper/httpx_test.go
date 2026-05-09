package wrapper

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func buildFakeHttpx(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "fakehttpx.go")
	if err := os.WriteFile(src, []byte(fakeHttpxSource), 0o600); err != nil {
		t.Fatal(err)
	}
	binName := "fakehttpx"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	bin := filepath.Join(dir, binName)
	out, err := exec.Command("go", "build", "-o", bin, src).CombinedOutput()
	if err != nil {
		t.Fatalf("build fakehttpx: %v\n%s", err, out)
	}
	return bin
}

func TestHttpx_DescriptorFields(t *testing.T) {
	w := HttpxWrapper{}
	if w.Name() != "httpx" {
		t.Errorf("Name: %s", w.Name())
	}
	if w.RiskTier() != "T1" {
		t.Errorf("RiskTier: %s", w.RiskTier())
	}
	if w.Category() != "recon_active" {
		t.Errorf("Category: %s", w.Category())
	}
}

func TestHttpx_Validate_TargetRequired(t *testing.T) {
	if err := (HttpxWrapper{}).Validate(Invocation{Target: ""}); err == nil {
		t.Error("expected error on empty target")
	}
}

func TestHttpx_Validate_AllowlistEnforced(t *testing.T) {
	for _, tc := range []struct {
		args      string
		shouldErr bool
	}{
		{"-status-code -title", false},
		{"-tech-detect -follow-redirects", false},
		{"-fuzz", true},                  // not in allowlist
		{"-bb-stored-xss-probe", true},   // synthetic bad flag
	} {
		err := (HttpxWrapper{}).Validate(Invocation{
			Target: "https://acme.example",
			Params: map[string]any{"args": tc.args},
		})
		if tc.shouldErr && err == nil {
			t.Errorf("args %q: expected rejection", tc.args)
		}
		if !tc.shouldErr && err != nil {
			t.Errorf("args %q: unexpected error: %v", tc.args, err)
		}
	}
}

func TestHttpx_ParseJSONL(t *testing.T) {
	jsonl := []byte(`{"url":"https://acme.example","input":"acme.example","host":"93.184.216.34","port":"443","scheme":"https","status_code":200,"content_length":1256,"title":"Acme Corp","webserver":"nginx/1.24.0","tech":["Nginx","Cloudflare"],"method":"GET"}
{"url":"https://api.acme.example","input":"api.acme.example","host":"93.184.216.34","port":"443","scheme":"https","status_code":404,"content_length":345,"title":"Not Found","webserver":"nginx","method":"GET"}
`)
	findings, err := parseHttpxJSONL(jsonl)
	if err != nil {
		t.Fatal(err)
	}

	httpResp := 0
	techDet := 0
	for _, f := range findings {
		switch f.Kind {
		case "http_response":
			httpResp++
		case "tech_detection":
			techDet++
		}
	}
	if httpResp != 2 {
		t.Errorf("expected 2 http_response findings, got %d", httpResp)
	}
	if techDet != 1 {
		t.Errorf("expected 1 tech_detection finding (only the row with tech[]), got %d", techDet)
	}
}

func TestHttpx_ParseJSONL_Empty(t *testing.T) {
	if _, err := parseHttpxJSONL(nil); err == nil {
		t.Error("expected error on empty input")
	}
}

func TestHttpx_ParseJSONL_MalformedTolerated(t *testing.T) {
	// Mix of valid + malformed lines: parser should yield findings for
	// the valid rows. Malformed-only input should return error.
	mixed := []byte(`{"url":"https://acme.example","status_code":200,"title":"OK"}
this is not json
{"url":"https://api.acme.example","status_code":401,"title":"Unauthorized"}
`)
	findings, err := parseHttpxJSONL(mixed)
	if err != nil {
		t.Fatalf("mixed parse should succeed when at least one row is valid: %v", err)
	}
	if len(findings) < 2 {
		t.Errorf("expected at least 2 valid findings from mixed input, got %d", len(findings))
	}

	allBad := []byte("not json\nstill not json\n")
	if _, err := parseHttpxJSONL(allBad); err == nil {
		t.Error("expected error when no rows parse")
	}
}

func TestHttpx_BinaryNotFoundFailsCleanly(t *testing.T) {
	w := HttpxWrapper{BinaryPath: filepath.Join(t.TempDir(), "no-such-httpx")}
	_, err := w.Execute(context.Background(), Invocation{Target: "https://acme.example"})
	if err == nil {
		t.Error("expected error when binary does not exist")
	}
}

func TestHttpx_ExecuteWithFakeBinary(t *testing.T) {
	bin := buildFakeHttpx(t)
	dir := t.TempDir()

	w := HttpxWrapper{BinaryPath: bin}
	out, err := w.Execute(context.Background(), Invocation{
		Target:      "https://acme.example",
		EvidenceDir: dir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.ExitCode != 0 {
		t.Errorf("exit code: %d", out.ExitCode)
	}

	httpResp := 0
	for _, f := range out.Findings {
		if f.Kind == "http_response" {
			httpResp++
		}
	}
	if httpResp == 0 {
		t.Error("expected at least one http_response finding")
	}

	for _, name := range []string{"httpx.jsonl", "stdout.log", "findings.yaml"} {
		path := filepath.Join(dir, name)
		if info, err := os.Stat(path); err != nil || info.Size() == 0 {
			if err != nil {
				t.Errorf("missing evidence file %s: %v", name, err)
			} else if name != "stderr.log" {
				t.Errorf("evidence file %s is empty", name)
			}
		}
	}
}

func TestHttpx_SeverityForStatus(t *testing.T) {
	cases := map[int]string{
		200: "info", 301: "info", 404: "info", 500: "low", 503: "low", 0: "info",
	}
	for code, want := range cases {
		if got := severityForStatus(code); got != want {
			t.Errorf("severityForStatus(%d): got %q want %q", code, got, want)
		}
	}
}

func TestHttpx_OrDash(t *testing.T) {
	if orDash("") != "—" {
		t.Errorf("orDash empty: %q", orDash(""))
	}
	if orDash("hello") != "hello" {
		t.Errorf("orDash hello: %q", orDash("hello"))
	}
	_ = strings.HasPrefix // keep strings imported (used elsewhere via fakeHttpxSource)
}

const fakeHttpxSource = `package main

import (
	"bufio"
	"fmt"
	"os"
)

const sample = ` + "`" + `{"url":"https://acme.example","input":"acme.example","host":"93.184.216.34","port":"443","scheme":"https","status_code":200,"content_length":1256,"title":"Acme Corp","webserver":"nginx/1.24.0","tech":["Nginx"],"method":"GET"}` + "`" + `

func main() {
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			continue
		}
		fmt.Println(sample)
	}
	os.Exit(0)
}
`
