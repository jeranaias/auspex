package control

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thornveil-ai/auspex/internal/rag"
)

// writeCorpus writes a minimal ShareGPT-shaped RAG record file and
// returns the path.
func writeCorpus(t *testing.T, dir string, records ...string) string {
	t.Helper()
	p := filepath.Join(dir, "corpus.jsonl")
	if err := os.WriteFile(p, []byte(strings.Join(records, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

const ragRec1 = `{"conversations":[{"from":"user","value":"recon a web host find the flag"},{"from":"assistant","value":"curl the root then read flag.txt"}],"license":"apache-2.0","instance_id":"task-one"}`
const ragRec2 = `{"conversations":[{"from":"user","value":"crypto rsa decrypt the ciphertext"},{"from":"assistant","value":"factor n then compute d"}],"license":"apache-2.0","instance_id":"task-two"}`

// TestRAGReload_PicksUpAppendedRecords is the core regression test for
// the corpus-cache gap: a record appended to the corpus file AFTER the
// server booted is invisible until POST /v1/rag/reload re-reads the file.
func TestRAGReload_PicksUpAppendedRecords(t *testing.T) {
	dir := t.TempDir()
	path := writeCorpus(t, dir, ragRec1) // boot with ONE record

	kr, err := rag.LoadKeywordRetrieverFiltered(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := setupHarnessWith(t, ServerConfig{
		RAGRetriever:  kr,
		RAGCorpusPath: path,
	})

	// Append a second record to the file on disk (simulating the
	// closed-loop miner growing the corpus post-boot).
	if err := os.WriteFile(path, []byte(ragRec1+"\n"+ragRec2+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	resp, body := h.do(t, "POST", "/v1/rag/reload", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("reload status: got %d, body=%s", resp.StatusCode, body)
	}
	out := string(body)
	if !strings.Contains(out, "reloaded") {
		t.Errorf("expected status reloaded, got %s", out)
	}
	// The new corpus has 2 records; Stats() reports the count.
	if !strings.Contains(out, "2 records") {
		t.Errorf("expected reloaded corpus to report 2 records, got %s", out)
	}
}

// TestRAGReload_NoFileBackedCorpusReturns409 confirms a server started
// without --rag-corpus cannot reload (nothing to re-read).
func TestRAGReload_NoFileBackedCorpusReturns409(t *testing.T) {
	h := setupHarness(t) // no RAG config

	resp, body := h.do(t, "POST", "/v1/rag/reload", nil)
	if resp.StatusCode != 409 {
		t.Fatalf("expected 409 with no file-backed corpus, got %d: %s", resp.StatusCode, body)
	}
}

// TestRAGReload_RequiresAuth confirms the endpoint is behind the bearer
// auth middleware.
func TestRAGReload_RequiresAuth(t *testing.T) {
	h := setupHarness(t)
	saved := h.Token
	h.Token = "" // unauthenticated
	resp, _ := h.do(t, "POST", "/v1/rag/reload", nil)
	h.Token = saved
	if resp.StatusCode != 401 {
		t.Errorf("expected 401 without auth, got %d", resp.StatusCode)
	}
}
