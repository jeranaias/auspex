//go:build windows
// +build windows

package wrapper

// syscallNoFollow on Windows is a no-op: Windows does not have a
// general symlink-follow semantic at the openfile API level the
// same way POSIX does. The production deployment runs on Linux;
// this stub keeps cross-platform `go build` green for development
// machines without changing host-mode security semantics on prod.
const syscallNoFollow = 0
