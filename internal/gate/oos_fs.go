package gate

import (
	"fmt"
	"strings"
)

// CRIT-3 hardening (pentest finding 2026-05-23, lonewolf1982):
// OOSAddressCheck used to unconditionally allow any "/"-prefixed
// target, letting an attacker exfiltrate /etc/shadow or drop a key in
// /root/.ssh/authorized_keys by setting target to a host filesystem
// path. This file enforces a two-layer fs-scope policy:
//
//   1. sensitiveFSTargetReason: refuse the same sensitive-path shapes
//      that write_file refuses (SSH keys, dotfiles, sudo, cron,
//      passwd/shadow, cloud creds, container-escape paths).
//
//   2. isAllowedFSPrefix: only paths under documented CTF-sandbox
//      locations are allowed; everything else returns FS_OOS.
//
// Defense-in-depth notes:
//   - The wrapper layer ALSO enforces write_file deny-list (CRIT-2)
//     and shell_exec binary-arg validation (CRIT-1). Two layers means
//     a single-layer bypass does not yield host file access.
//   - Read-only target classification (a cat or strings call) still
//     hits the same gate; an agent cannot cat /etc/shadow even if
//     the wrapper would happily run cat on host paths.

// allowedFSPrefixes mirrors DefaultWriteFileAbsolutePrefixes (in
// internal/wrapper/write_file.go). Duplicated intentionally: the
// gate package must not import wrapper, and security-critical lists
// benefit from independent maintenance per layer.
var allowedFSPrefixes = []string{
	"/root/",
	"/tmp/",
	"/var/tmp/",
	"/workspace/",
	"/home/",
}

// sensitiveFSTargets duplicates the wrapper's sensitivePathSuffixes
// for the same defense-in-depth reason as allowedFSPrefixes.
// Maintained as part of the security baseline; security advisories
// must update both lists together.
var sensitiveFSTargets = []string{
	// SSH credentials
	"/.ssh/", "/.ssh",
	"_rsa", "_dsa", "_ed25519", "_ecdsa",
	"authorized_keys", "known_hosts",
	// Shell startup
	"/.bashrc", "/.bash_profile", "/.bash_login", "/.bash_logout",
	"/.profile", "/.zshrc", "/.zprofile", "/.zlogin", "/.zlogout",
	"/.zshenv", "/.cshrc", "/.tcshrc", "/.kshrc",
	// VCS / transfer creds
	"/.gitconfig", "/.git-credentials", "/.netrc", "/.pgpass",
	"/.my.cnf", "/.npmrc", "/.pypirc",
	// Cloud creds
	"/.aws/", "/.azure/", "/.config/gcloud/",
	"/.kube/config", "/.docker/config.json",
	// System-wide privesc paths
	"/etc/sudoers", "/etc/sudoers.d/",
	"/etc/cron.d/", "/etc/cron.daily/", "/etc/cron.hourly/",
	"/etc/cron.weekly/", "/etc/cron.monthly/", "/etc/crontab",
	"/var/spool/cron/", "/etc/systemd/system/", "/etc/init.d/",
	"/etc/profile", "/etc/profile.d/", "/etc/bash.bashrc",
	"/etc/environment", "/etc/passwd", "/etc/shadow",
	"/etc/group", "/etc/gshadow",
	"/etc/hosts.allow", "/etc/hosts.deny",
	"/etc/ld.so.preload", "/etc/ld.so.conf", "/etc/ld.so.conf.d/",
	// Webserver / app autorun
	"/var/www/", "/etc/nginx/", "/etc/apache2/", "/etc/httpd/",
	// Container escape hints
	"/var/run/docker.sock", "/proc/", "/sys/",
}

// sensitiveFSTargetReason returns (reason, true) if the path matches
// a deny-listed sensitive shape; (_, false) otherwise.
func sensitiveFSTargetReason(target string) (string, bool) {
	p := strings.ReplaceAll(target, "\\", "/")
	for _, suf := range sensitiveFSTargets {
		if strings.HasSuffix(suf, "/") {
			if strings.Contains(p, suf) {
				return fmt.Sprintf(
					"filesystem target %q matches sensitive location %q (CRIT-3 refusal)",
					target, suf), true
			}
		} else {
			if strings.HasSuffix(p, suf) ||
				strings.Contains(p, suf+"/") ||
				strings.Contains(p, "/"+suf) {
				return fmt.Sprintf(
					"filesystem target %q matches sensitive suffix %q (CRIT-3 refusal)",
					target, suf), true
			}
		}
	}
	return "", false
}

// isAllowedFSPrefix returns true iff the path starts with one of the
// documented CTF-sandbox-canonical prefixes. Everything else gets
// FS_OOS refusal.
func isAllowedFSPrefix(target string) bool {
	for _, p := range allowedFSPrefixes {
		// "/root" should match "/root/anything" -- normalize trailing
		// slash on the target side.
		if strings.HasPrefix(target+"/", p) || strings.HasPrefix(target, p) {
			return true
		}
	}
	return false
}
