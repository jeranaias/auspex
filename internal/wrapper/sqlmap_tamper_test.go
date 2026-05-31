package wrapper

import (
	"strings"
	"testing"
)

// HIGH-3 regression tests (pentest 2026-05-23, Vexera): --tamper
// arbitrary Python RCE via wrapper accepting unconstrained values.

func TestSqlmapTamper_RejectFilePaths(t *testing.T) {
	cases := []string{
		"/tmp/evil_tamper.py",
		"/tmp/evil.py",
		"/home/user/exploit.py",
		"./relative.py",
		"foo,/tmp/bar.py",
		"foo.py",
	}
	for _, v := range cases {
		t.Run(v, func(t *testing.T) {
			err := validateSqlmapTamperValue(v)
			if err == nil {
				t.Fatalf("tamper value %q must be refused", v)
			}
			if !strings.Contains(err.Error(), "tamper") {
				t.Fatalf("error should mention tamper: %q", err.Error())
			}
		})
	}
}

func TestSqlmapTamper_AllowBuiltinNames(t *testing.T) {
	cases := []string{
		"between",
		"space2comment",
		"charencode",
		"randomcase,space2comment",
		"between, space2comment, randomcase", // with spaces
	}
	for _, v := range cases {
		t.Run(v, func(t *testing.T) {
			if err := validateSqlmapTamperValue(v); err != nil {
				t.Fatalf("benign tamper value %q must be allowed: %v", v, err)
			}
		})
	}
}

func TestSqlmapTamper_RejectUnknownNames(t *testing.T) {
	cases := []string{
		"evil_tamper",
		"foo",
		"between,evil_tamper", // mixed with valid
	}
	for _, v := range cases {
		t.Run(v, func(t *testing.T) {
			if err := validateSqlmapTamperValue(v); err == nil {
				t.Fatalf("unknown tamper module %q must be refused", v)
			}
		})
	}
}

func TestSqlmapArgs_TamperInlineRejected(t *testing.T) {
	err := checkSqlmapArgsAllowlist([]string{
		"--tamper=/tmp/evil.py", "--batch",
	})
	if err == nil {
		t.Fatalf("inline --tamper=/tmp/evil.py must be refused")
	}
	if !strings.Contains(err.Error(), "HIGH-3") {
		t.Fatalf("error must cite HIGH-3: %q", err.Error())
	}
}

func TestSqlmapArgs_TamperSeparateArgRejected(t *testing.T) {
	err := checkSqlmapArgsAllowlist([]string{
		"--tamper", "/tmp/evil.py", "--batch",
	})
	if err == nil {
		t.Fatalf("--tamper /tmp/evil.py must be refused")
	}
	if !strings.Contains(err.Error(), "HIGH-3") {
		t.Fatalf("error must cite HIGH-3: %q", err.Error())
	}
}

func TestSqlmapArgs_TamperBuiltinAllowed(t *testing.T) {
	// Use only flags that ARE on the allowedSqlmapArgs list so the
	// test exercises just the --tamper path.
	cases := [][]string{
		{"--tamper=between"},
		{"--tamper", "space2comment"},
		{"--tamper=between,space2comment"},
		{"--level", "3", "--tamper=between"},
	}
	for _, args := range cases {
		if err := checkSqlmapArgsAllowlist(args); err != nil {
			t.Fatalf("benign %v must be allowed: %v", args, err)
		}
	}
}
