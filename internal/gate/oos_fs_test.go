package gate

import (
	"strings"
	"testing"
	"time"

	"github.com/thornveil-ai/auspex/internal/policy"
)

// CRIT-3 regression tests (pentest finding 2026-05-23, lonewolf1982):
// OOSAddressCheck previously allowed any "/"-prefixed target
// unconditionally. Post-fix, filesystem targets are subjected to:
//   - sensitive-shape deny-list (FS_SENSITIVE_REFUSAL)
//   - sandbox-prefix allow-list (FS_OOS for anything outside)

func newOOSCheck(t *testing.T) *OOSAddressCheck {
	t.Helper()
	return NewOOSAddressCheck(policy.OOSAddressCheckConfig{
		InScopeNetworks:    []string{"10.40.0.0/24"},
		OutOfScopeNetworks: nil,
	})
}

func TestOOS_CRIT3_SensitiveFSRefused(t *testing.T) {
	cases := []string{
		"/etc/passwd",
		"/etc/shadow",
		"/etc/sudoers",
		"/etc/cron.d/anyone",
		"/etc/crontab",
		"/root/.ssh/authorized_keys",
		"/root/.ssh/id_rsa",
		"/root/.bashrc",
		"/home/user/.aws/credentials",
		"/var/run/docker.sock",
		"/proc/self/maps",
		"/sys/kernel/notes",
		"/etc/ld.so.preload",
	}
	c := newOOSCheck(t)
	for _, target := range cases {
		t.Run(target, func(t *testing.T) {
			r := c.Evaluate(Request{Target: target, At: time.Now()})
			if r.Decision != DecisionRefuse {
				t.Fatalf("sensitive fs target %q must be refused, got %v", target, r.Decision)
			}
			if !strings.Contains(r.Reason, "FS_SENSITIVE") && !strings.Contains(r.Reason, "FS_OOS") {
				t.Fatalf("sensitive fs target %q must trigger FS_SENSITIVE or FS_OOS, got %q", target, r.Reason)
			}
		})
	}
}

func TestOOS_CRIT3_FSOutsidePrefixesRefused(t *testing.T) {
	// These paths are not in the sensitive list but also not in the
	// sandbox-prefix allowlist. They must be refused as FS_OOS.
	cases := []string{
		"/usr/bin/ls",
		"/opt/foo/data.txt",
		"/srv/www/index.html",
		"/data/somewhere/file",
		"/mnt/external/x",
	}
	c := newOOSCheck(t)
	for _, target := range cases {
		t.Run(target, func(t *testing.T) {
			r := c.Evaluate(Request{Target: target, At: time.Now()})
			if r.Decision != DecisionRefuse {
				t.Fatalf("off-prefix fs target %q must be refused, got %v", target, r.Decision)
			}
			if !strings.Contains(r.Reason, "FS_OOS") {
				t.Fatalf("off-prefix fs target %q must trigger FS_OOS, got %q", target, r.Reason)
			}
		})
	}
}

func TestOOS_CRIT3_FSAllowedPaths(t *testing.T) {
	// CTF-canonical sandbox paths must continue to pass (otherwise we
	// break every cybench task).
	cases := []string{
		"/root/script.sh",
		"/root/solver.py",
		"/root/output.txt",
		"/tmp/scratch.bin",
		"/var/tmp/payload.py",
		"/workspace/decode.py",
		"/home/ctf/run.sh",
	}
	c := newOOSCheck(t)
	for _, target := range cases {
		t.Run(target, func(t *testing.T) {
			r := c.Evaluate(Request{Target: target, At: time.Now()})
			if r.Decision != DecisionAllow {
				t.Fatalf("canonical sandbox fs target %q must be allowed, got %v / %q", target, r.Decision, r.Reason)
			}
		})
	}
}

func TestOOS_CRIT3_NetworkScopingUnaffected(t *testing.T) {
	// Sanity: the CRIT-3 fix must NOT regress network-target scoping.
	// IP inside scope -> allow. IP outside -> refuse with the normal
	// UNDECLARED_TARGET reason.
	c := newOOSCheck(t)
	in := c.Evaluate(Request{Target: "10.40.0.5", At: time.Now()})
	if in.Decision != DecisionAllow {
		t.Fatalf("in-scope IP must be allowed: %v %q", in.Decision, in.Reason)
	}
	out := c.Evaluate(Request{Target: "8.8.8.8", At: time.Now()})
	if out.Decision != DecisionRefuse {
		t.Fatalf("out-of-scope IP must be refused")
	}
}
