package wrapper

import (
	"fmt"
	"strings"
)

// CRIT-2 hardening (pentest finding 2026-05-23, lonewolf1982):
// write_file's path allowlist was too permissive. PoC verified:
//
//   path=/root/.ssh/authorized_keys  -> SSH key drop, full takeover
//   path=/root/.bashrc               -> shell hijack on next login
//   path=/etc/cron.d/x               -> root cron execution
//   target file pre-created as symlink to /etc/passwd  -> arbitrary
//     file overwrite via symlink follow (CWE-59)
//
// Mitigation has two layers:
//   1. Deny-list of sensitive path SUFFIXES (this file): refused at
//      resolvePath time, before any filesystem touch.
//   2. O_NOFOLLOW on the host-mode write open (in write_file.go):
//      the kernel refuses to follow a symlink at the final component.
//
// Caveat: O_NOFOLLOW only checks the final component. Parent-directory
// symlinks can still cause writes outside the allowed prefix. Fully
// closing this requires openat2(RESOLVE_NO_SYMLINKS) (Linux 5.6+);
// tracked as a follow-up.

// sensitivePathSuffixes catches credential / privilege / autorun
// locations that must never be writable by an agent regardless of
// the engagement's nominal scope.
//
// Match policy: case-sensitive substring/suffix match against the
// resolved path. The agent can still write to e.g. /root/solver.py
// or /root/notes.txt -- only the named sensitive shapes are refused.
var sensitivePathSuffixes = []string{
	// SSH credentials
	"/.ssh/",
	"/.ssh",
	"_rsa", // catches id_rsa, id_dsa, .id_rsa, etc.
	"_dsa",
	"_ed25519",
	"_ecdsa",
	"authorized_keys",
	"known_hosts",
	// Shell startup / dotfiles (auto-executed on next login)
	"/.bashrc",
	"/.bash_profile",
	"/.bash_login",
	"/.bash_logout",
	"/.profile",
	"/.zshrc",
	"/.zprofile",
	"/.zlogin",
	"/.zlogout",
	"/.zshenv",
	"/.cshrc",
	"/.tcshrc",
	"/.kshrc",
	// VCS + transfer creds (read by tools without warning)
	"/.gitconfig",
	"/.git-credentials",
	"/.netrc",
	"/.pgpass",
	"/.my.cnf",
	"/.npmrc",
	"/.pypirc",
	// Cloud creds (root for cloud-account takeover)
	"/.aws/",
	"/.azure/",
	"/.config/gcloud/",
	"/.kube/config",
	"/.docker/config.json",
	// System-wide privilege-escalation paths
	"/etc/sudoers",
	"/etc/sudoers.d/",
	"/etc/cron.d/",
	"/etc/cron.daily/",
	"/etc/cron.hourly/",
	"/etc/cron.weekly/",
	"/etc/cron.monthly/",
	"/etc/crontab",
	"/var/spool/cron/",
	"/etc/systemd/system/",
	"/etc/init.d/",
	"/etc/profile",
	"/etc/profile.d/",
	"/etc/bash.bashrc",
	"/etc/environment",
	"/etc/passwd",
	"/etc/shadow",
	"/etc/group",
	"/etc/gshadow",
	"/etc/hosts.allow",
	"/etc/hosts.deny",
	"/etc/ld.so.preload",
	"/etc/ld.so.conf",
	"/etc/ld.so.conf.d/",
	// Webserver / app autorun (would yield RCE on the host)
	"/var/www/",
	"/etc/nginx/",
	"/etc/apache2/",
	"/etc/httpd/",
	// Container escape hints
	"/var/run/docker.sock",
	"/proc/",
	"/sys/",
}

// validateWritePath refuses writes to deny-listed sensitive paths.
// Returns a non-nil error (citing CRIT-2) on rejection. Called from
// resolvePath after the absolute-prefix allowlist passes -- so a
// path can be inside an allowed prefix (e.g. /root/) and STILL be
// rejected for being a sensitive shape (e.g. /root/.ssh/authorized_keys).
func validateWritePath(path string) error {
	// Normalize separators for cross-platform consistency. The actual
	// match is suffix/contains, not glob, so this is just sanity.
	p := strings.ReplaceAll(path, "\\", "/")
	for _, suf := range sensitivePathSuffixes {
		if strings.HasSuffix(suf, "/") {
			// Directory prefix: refuse anything inside this dir AND
			// the dir itself.
			if strings.Contains(p, suf) {
				return fmt.Errorf(
					"write_file: refused (CRIT-2): path %q targets sensitive location matching %q",
					path, suf)
			}
		} else {
			// Suffix or basename match: refuse if path ends with this
			// suffix OR contains it as a basename component.
			if strings.HasSuffix(p, suf) ||
				strings.Contains(p, suf+"/") ||
				strings.Contains(p, "/"+suf) {
				return fmt.Errorf(
					"write_file: refused (CRIT-2): path %q matches sensitive suffix %q",
					path, suf)
			}
		}
	}
	return nil
}
