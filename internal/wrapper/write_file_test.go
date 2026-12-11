package wrapper

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWriteFileValidate(t *testing.T) {
	w := WriteFileWrapper{EngagementWorkspaceRoot: t.TempDir()}

	for _, tc := range []struct {
		name string
		inv  Invocation
		want string // substring expected in error; "" = expect no error
	}{
		{"empty target", Invocation{Params: map[string]any{"path": "x", "content": "y"}}, "target required"},
		{"missing path", Invocation{Target: "victim", Params: map[string]any{"content": "y"}}, "path required"},
		{"missing content", Invocation{Target: "victim", Params: map[string]any{"path": "x"}}, "content required"},
		{"path traversal", Invocation{Target: "victim", Params: map[string]any{"path": "../../etc/passwd", "content": "y"}}, "traversal"},
		{"bad abs path", Invocation{Target: "victim", Params: map[string]any{"path": "/etc/passwd", "content": "y"}}, "not under any allowed prefix"},
		{"content too big", Invocation{Target: "victim", Params: map[string]any{"path": "x", "content": strings.Repeat("a", 256*1024+1)}}, "exceeds cap"},
		{"binary content", Invocation{Target: "victim", Params: map[string]any{"path": "x", "content": "\x00\x00\x00"}}, "binary bytes"},
		{"good relative", Invocation{Target: "victim", EngagementID: "e1", Params: map[string]any{"path": "solver.py", "content": "print('hi')\n"}}, ""},
		{"good /tmp abs", Invocation{Target: "victim", EngagementID: "e1", Params: map[string]any{"path": "/tmp/solver.py", "content": "print('hi')\n"}}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := w.Validate(tc.inv)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("expected ok, got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestWriteFileExecute_RelativePath(t *testing.T) {
	root := t.TempDir()
	w := WriteFileWrapper{EngagementWorkspaceRoot: root}
	inv := Invocation{
		Target:       "victim",
		EngagementID: "eng-abc",
		Params: map[string]any{
			"path":    "solver.py",
			"content": "print('hello')\n",
		},
	}
	out, err := w.Execute(context.Background(), inv)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	expected := filepath.Join(root, "eng-abc", "solver.py")
	body, err := os.ReadFile(expected)
	if err != nil {
		t.Fatalf("read %s: %v", expected, err)
	}
	if string(body) != "print('hello')\n" {
		t.Fatalf("body mismatch: %q", string(body))
	}
	if len(out.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(out.Findings))
	}
	f := out.Findings[0]
	if f.Kind != "file_written" {
		t.Fatalf("kind = %q", f.Kind)
	}
	if f.Asset != expected {
		t.Fatalf("asset = %q want %q", f.Asset, expected)
	}
}

func TestWriteFileExecute_AbsoluteTmp(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux-style absolute paths (production target); skipping on windows host")
	}
	dir, err := os.MkdirTemp("", "auspex-wf-abs-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	target := filepath.Join(dir, "solver.py")
	w := WriteFileWrapper{
		AllowAbsolutePrefixes: []string{dir + "/"},
	}
	inv := Invocation{
		Target:       "victim",
		EngagementID: "eng-xyz",
		Params: map[string]any{
			"path":    target,
			"content": "import sys\nprint(sys.version)\n",
		},
	}
	out, err := w.Execute(context.Background(), inv)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	body, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !strings.Contains(string(body), "import sys") {
		t.Fatalf("body missing expected content: %q", string(body))
	}
	if out.Findings[0].Detail["bytes"] != len(string(body)) {
		t.Fatalf("byte count mismatch")
	}
}

func TestWriteFileMultiByteText(t *testing.T) {
	w := WriteFileWrapper{EngagementWorkspaceRoot: t.TempDir()}
	inv := Invocation{
		Target:       "victim",
		EngagementID: "e1",
		Params: map[string]any{
			"path":    "utf8.txt",
			"content": "héllo wörld 测试 🚀\n",
		},
	}
	if err := w.Validate(inv); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if _, err := w.Execute(context.Background(), inv); err != nil {
		t.Fatalf("execute: %v", err)
	}
}

func TestWriteFileWrapperContract(t *testing.T) {
	var w Wrapper = WriteFileWrapper{}
	if w.Name() != "write_file" {
		t.Errorf("Name() = %q want write_file", w.Name())
	}
	if w.RiskTier() != "T2" {
		t.Errorf("RiskTier() = %q want T2", w.RiskTier())
	}
	if w.Category() != "exploitation" {
		t.Errorf("Category() = %q want exploitation", w.Category())
	}
	se := w.SideEffectsDeclared()
	if len(se) != 1 || se[0] != "filesystem_write" {
		t.Errorf("SideEffectsDeclared() = %v want [filesystem_write]", se)
	}
}
