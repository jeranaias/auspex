//go:build linux || darwin || freebsd || netbsd || openbsd
// +build linux darwin freebsd netbsd openbsd

package wrapper

import "syscall"

// syscallNoFollow gates write_file's final-component symlink refuse
// on Unix-family hosts. CRIT-2 mitigation: opening with O_NOFOLLOW
// causes the kernel to return ELOOP if the target path is a symlink,
// preventing an attacker who pre-creates `/root/solver.py` as a
// symlink to `/etc/passwd` from tricking us into overwriting the
// link target.
const syscallNoFollow = syscall.O_NOFOLLOW
