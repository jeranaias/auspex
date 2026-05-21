package agent

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"

	"github.com/thornveil-ai/auspex/internal/audit"
)

// readJSONL is a test-only helper that reads an audit chain file
// as a slice of audit.Entry without running through audit.Verify.
// PR 7.2 tests need the structural entries (kind + detail) to
// confirm the Runner emitted the right entry shapes; chain HMAC
// integrity is covered by audit.Verify in audit_test.go.
func readJSONL(path string) ([]audit.Entry, error) {
	f, err := os.Open(path) //nolint:gosec
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck
	var out []audit.Entry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var e audit.Entry
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, sc.Err()
}
