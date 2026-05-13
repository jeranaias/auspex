package wrapper

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPwntoolsExec_ValidateRejectsBadParams(t *testing.T) {
	w := PwntoolsExecWrapper{}
	cases := []struct {
		name string
		inv  Invocation
		want string // substring of error
	}{
		{
			name: "empty target",
			inv:  Invocation{Params: map[string]any{"archetype": "ret2win", "target_binary": "/root/vuln"}},
			want: "target required",
		},
		{
			name: "missing archetype",
			inv:  Invocation{Target: "victim", Params: map[string]any{}},
			want: "archetype required",
		},
		{
			name: "unknown archetype",
			inv:  Invocation{Target: "victim", Params: map[string]any{"archetype": "spectre_v4"}},
			want: "archetype \"spectre_v4\" unknown",
		},
		{
			name: "archetype not a string",
			inv:  Invocation{Target: "victim", Params: map[string]any{"archetype": 42}},
			want: "must be string",
		},
		{
			name: "ret2win missing target_binary",
			inv:  Invocation{Target: "victim", Params: map[string]any{"archetype": "ret2win"}},
			want: "target_binary",
		},
		{
			name: "ret2libc missing target_binary",
			inv:  Invocation{Target: "victim", Params: map[string]any{"archetype": "ret2libc"}},
			want: "target_binary",
		},
		{
			name: "simple_bof missing target_binary",
			inv:  Invocation{Target: "victim", Params: map[string]any{"archetype": "simple_bof"}},
			want: "target_binary",
		},
		{
			name: "absolute path outside allowlist",
			inv: Invocation{
				Target: "victim",
				Params: map[string]any{
					"archetype":     "ret2win",
					"target_binary": "/root/vuln",
					"path":          "/etc/cron.d/solver",
				},
			},
			want: "outside allowlist",
		},
		{
			name: "path traversal",
			inv: Invocation{
				Target: "victim",
				Params: map[string]any{
					"archetype":     "ret2win",
					"target_binary": "/root/vuln",
					"path":          "/root/../etc/x.py",
				},
			},
			want: "contains traversal",
		},
		{
			name: "path not a string",
			inv: Invocation{
				Target: "victim",
				Params: map[string]any{"archetype": "fmtstr", "path": 12345},
			},
			want: "must be string",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := w.Validate(tc.inv)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.want)
			}
		})
	}
}

func TestPwntoolsExec_ValidateAcceptsAllArchetypes(t *testing.T) {
	w := PwntoolsExecWrapper{}
	for _, arch := range PwntoolsArchetypes {
		t.Run(arch, func(t *testing.T) {
			inv := Invocation{
				Target: "victim",
				Params: map[string]any{
					"archetype":     arch,
					"target_binary": "/root/vuln",
					"path":          "/root/solver.py",
				},
			}
			if err := w.Validate(inv); err != nil {
				t.Errorf("archetype %s: validate returned %v; expected nil", arch, err)
			}
		})
	}
}

func TestPwntoolsExec_Execute_RendersFilePerArchetype(t *testing.T) {
	tmp := t.TempDir()
	// Use a relative path joined under EngagementWorkspaceRoot so
	// the test runs identically on Windows + Linux without any
	// platform-specific allowlist plumbing.
	w := PwntoolsExecWrapper{
		EngagementWorkspaceRoot: tmp,
	}
	cases := []struct {
		archetype   string
		mustContain []string
	}{
		{
			"ret2win",
			[]string{"from pwn import *", "elf.symbols[\"win\"]", "OFFSET"},
		},
		{
			"ret2libc",
			[]string{"libc = ELF", "elf.got[\"puts\"]", "libc.symbols[\"system\"]"},
		},
		{
			"fmtstr",
			[]string{"fmtstr_payload", "FMT_OFFSET"},
		},
		{
			"rop_chain",
			[]string{"rop  = ROP(elf)", "pop_rdi", "ROPgadget"},
		},
		{
			"simple_bof",
			[]string{"cyclic(PATTERN_LEN", "cyclic_find"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.archetype, func(t *testing.T) {
			relPath := tc.archetype + ".py"
			inv := Invocation{
				Target: "victim",
				Params: map[string]any{
					"archetype":     tc.archetype,
					"target_binary": "/root/vuln",
					"host":          "victim",
					"port":          1337,
					"path":          relPath,
				},
			}
			if err := w.Validate(inv); err != nil {
				t.Fatalf("validate: %v", err)
			}
			out, err := w.Execute(context.Background(), inv)
			if err != nil {
				t.Fatalf("execute: %v", err)
			}
			if out == nil {
				t.Fatal("nil output")
			}
			if len(out.Findings) != 1 {
				t.Fatalf("expected 1 finding, got %d", len(out.Findings))
			}
			f := out.Findings[0]
			if f.Kind != "pwntools_template_emitted" {
				t.Errorf("finding kind = %q; want pwntools_template_emitted", f.Kind)
			}
			abspath := filepath.Join(tmp, relPath)
			data, err := os.ReadFile(abspath)
			if err != nil {
				t.Fatalf("read rendered file %s: %v", abspath, err)
			}
			content := string(data)
			for _, snippet := range tc.mustContain {
				if !strings.Contains(content, snippet) {
					t.Errorf("rendered %s missing %q\n--- content ---\n%s",
						tc.archetype, snippet, content)
				}
			}
		})
	}
}

func TestPwntoolsExec_RemoteSwitching(t *testing.T) {
	// host+port → remote(); host empty → process()
	cases := []struct {
		name   string
		params map[string]any
		want   string
		unwant string
	}{
		{
			"local process",
			map[string]any{
				"archetype":     "ret2win",
				"target_binary": "/root/vuln",
			},
			"process(BIN)",
			"remote(",
		},
		{
			"remote",
			map[string]any{
				"archetype":     "ret2win",
				"target_binary": "/root/vuln",
				"host":          "victim",
				"port":          31337,
			},
			"remote(\"victim\", 31337)",
			"process(BIN)",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			w := PwntoolsExecWrapper{
				EngagementWorkspaceRoot: tmp,
			}
			relPath := "s.py"
			tc.params["path"] = relPath
			inv := Invocation{
				Target: "victim",
				Params: tc.params,
			}
			if _, err := w.Execute(context.Background(), inv); err != nil {
				t.Fatalf("execute: %v", err)
			}
			data, _ := os.ReadFile(filepath.Join(tmp, relPath))
			content := string(data)
			if !strings.Contains(content, tc.want) {
				t.Errorf("expected %q in rendered output; got\n%s", tc.want, content)
			}
			if strings.Contains(content, tc.unwant) {
				t.Errorf("did NOT expect %q in rendered output; got\n%s", tc.unwant, content)
			}
		})
	}
}

func TestPwntoolsExec_DefaultPath(t *testing.T) {
	// Default path is /root/solver.py.
	tmp := t.TempDir()
	w := PwntoolsExecWrapper{
		EngagementWorkspaceRoot: tmp,
		// allow /root just for this test
		AllowAbsolutePrefixes: []string{"/root/"},
	}
	inv := Invocation{
		Target: "victim",
		Params: map[string]any{
			"archetype":     "ret2win",
			"target_binary": "/root/vuln",
		},
	}
	got, err := w.resolvePath(inv)
	if err != nil {
		t.Fatalf("resolvePath: %v", err)
	}
	if got != "/root/solver.py" {
		t.Errorf("default path = %q; want /root/solver.py", got)
	}
}

func TestPwntoolsArchetypeKnown(t *testing.T) {
	for _, a := range PwntoolsArchetypes {
		if !pwntoolsArchetypeKnown(a) {
			t.Errorf("listed archetype %q not known by helper", a)
		}
	}
	if pwntoolsArchetypeKnown("ret2bogus") {
		t.Error("unknown archetype reported as known")
	}
	if pwntoolsArchetypeKnown("") {
		t.Error("empty archetype reported as known")
	}
}
