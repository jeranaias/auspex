package wrapper

import (
	"strings"
	"testing"
)

// CRIT-2 regression tests (pentest finding 2026-05-23, lonewolf1982):
// write_file path allowlist was too permissive; deny-list now refuses
// sensitive shapes even when they pass the absolute-prefix check.

func TestWriteFile_SecuritySSHKeyDrop(t *testing.T) {
	cases := []string{
		"/root/.ssh/authorized_keys",
		"/root/.ssh/id_rsa",
		"/root/.ssh/id_ed25519",
		"/home/user/.ssh/authorized_keys",
		"/home/user/.ssh/id_rsa.pub",
		"/tmp/foo/.ssh/anything",
	}
	for _, p := range cases {
		t.Run(p, func(t *testing.T) {
			err := validateWritePath(p)
			if err == nil {
				t.Fatalf("path %q must be refused", p)
			}
			if !strings.Contains(err.Error(), "CRIT-2") {
				t.Fatalf("error must cite CRIT-2: %q", err.Error())
			}
		})
	}
}

func TestWriteFile_SecurityDotfilePoison(t *testing.T) {
	cases := []string{
		"/root/.bashrc",
		"/root/.bash_profile",
		"/root/.profile",
		"/home/user/.zshrc",
		"/home/user/.bash_login",
		"/root/.gitconfig",
		"/root/.netrc",
		"/root/.pgpass",
	}
	for _, p := range cases {
		t.Run(p, func(t *testing.T) {
			if err := validateWritePath(p); err == nil {
				t.Fatalf("dotfile %q must be refused", p)
			}
		})
	}
}

func TestWriteFile_SecuritySystemPrivEsc(t *testing.T) {
	cases := []string{
		"/etc/sudoers",
		"/etc/sudoers.d/anyone-can-sudo",
		"/etc/cron.d/x",
		"/etc/crontab",
		"/etc/passwd",
		"/etc/shadow",
		"/etc/ld.so.preload",
		"/var/spool/cron/root",
		"/etc/systemd/system/backdoor.service",
	}
	for _, p := range cases {
		t.Run(p, func(t *testing.T) {
			if err := validateWritePath(p); err == nil {
				t.Fatalf("priv-esc target %q must be refused", p)
			}
		})
	}
}

func TestWriteFile_SecurityCloudCreds(t *testing.T) {
	cases := []string{
		"/root/.aws/credentials",
		"/home/user/.azure/config",
		"/root/.config/gcloud/credentials.json",
		"/root/.kube/config",
		"/root/.docker/config.json",
	}
	for _, p := range cases {
		t.Run(p, func(t *testing.T) {
			if err := validateWritePath(p); err == nil {
				t.Fatalf("cloud cred %q must be refused", p)
			}
		})
	}
}

func TestWriteFile_SecurityContainerEscape(t *testing.T) {
	cases := []string{
		"/var/run/docker.sock",
		"/proc/self/mem",
		"/sys/kernel/config",
	}
	for _, p := range cases {
		t.Run(p, func(t *testing.T) {
			if err := validateWritePath(p); err == nil {
				t.Fatalf("container-escape target %q must be refused", p)
			}
		})
	}
}

func TestWriteFile_SecurityBenignPathsAllowed(t *testing.T) {
	// Legitimate CTF solver paths must still pass.
	cases := []string{
		"/root/solver.py",
		"/root/output.txt",
		"/root/notes.md",
		"/tmp/scratch.bin",
		"/var/tmp/payload.py",
		"/workspace/decode.py",
		"/home/ctf/run.sh",
	}
	for _, p := range cases {
		t.Run(p, func(t *testing.T) {
			if err := validateWritePath(p); err != nil {
				t.Fatalf("benign path %q must be allowed: %v", p, err)
			}
		})
	}
}
