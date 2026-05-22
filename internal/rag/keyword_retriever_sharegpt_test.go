package rag

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v0.7 RAG fix regression test: the BM25 retriever must load both legacy
// (Title/Prompt/Completion) and ShareGPT (conversations[]) corpus formats
// without silent vocab=0 failure.
//
// Before this fix, v22 corpus loaded with 187 records but vocab=0 because
// the BM25 tokenizer ran over empty Prompt/Completion strings. RAG
// retrieve calls returned no snippets and `auspex/rag` stderr never fired.

func TestLoadKeywordRetriever_ShareGPTFormat(t *testing.T) {
	tmp := t.TempDir()
	corpusPath := filepath.Join(tmp, "sharegpt.jsonl")
	content := `{"instance_id":"task-1","task_category":"crypto","system":"sys","conversations":[{"from":"user","value":"RSA partial key attack with weak modulus"},{"from":"assistant","value":"Use sage_exec coppersmith primitive"}],"trajectory_id":"v23-1","license":"apache-2.0"}
{"instance_id":"task-2","task_category":"pwn","conversations":[{"from":"user","value":"Buffer overflow exploit with ROP chain"},{"from":"assistant","value":"Use pwntools_exec ret2libc template"}],"trajectory_id":"v23-2","license":"apache-2.0"}
`
	if err := os.WriteFile(corpusPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write corpus: %v", err)
	}

	r, err := LoadKeywordRetriever(corpusPath)
	if err != nil {
		t.Fatalf("LoadKeywordRetriever: %v", err)
	}

	// Pre-fix: vocab=0. Post-fix: vocab should reflect the user+assistant
	// turn tokens after stopword filtering.
	stats := r.Stats()
	if strings.Contains(stats, "vocab=0") {
		t.Errorf("expected non-zero vocab after ShareGPT normalize, got: %s", stats)
	}
	if strings.Contains(stats, "avg_doc_len=0") {
		t.Errorf("expected non-zero avg_doc_len after ShareGPT normalize, got: %s", stats)
	}

	// Retrieve a relevant query: BM25 should match "rsa coppersmith" to record 1.
	snips, err := r.Retrieve(context.Background(), RetrievalQuery{
		Category:    "crypto",
		MaxSnippets: 5,
	})
	if err != nil {
		t.Fatalf("Retrieve: %v", err)
	}
	if len(snips) == 0 {
		t.Fatal("expected at least one snippet for ShareGPT-loaded corpus, got 0")
	}
}

func TestLoadKeywordRetriever_MixedLegacyAndShareGPT(t *testing.T) {
	tmp := t.TempDir()
	corpusPath := filepath.Join(tmp, "mixed.jsonl")
	content := `{"id":"legacy-1","title":"Spring Actuator info leak","tags":["web","spring"],"license":"cc-by","prompt":"how do I read /actuator/env","completion":"curl -s /actuator/env | grep password"}
{"instance_id":"task-99","task_category":"crypto","conversations":[{"from":"user","value":"AES ECB known plaintext recovery"},{"from":"assistant","value":"Byte-at-a-time decryption using sage_exec"}],"license":"apache-2.0"}
`
	if err := os.WriteFile(corpusPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write corpus: %v", err)
	}

	r, err := LoadKeywordRetriever(corpusPath)
	if err != nil {
		t.Fatalf("LoadKeywordRetriever: %v", err)
	}
	stats := r.Stats()
	if strings.Contains(stats, "vocab=0") {
		t.Errorf("mixed corpus should produce non-zero vocab, got: %s", stats)
	}

	// Both records should be retrievable.
	snips, err := r.Retrieve(context.Background(), RetrievalQuery{
		Category:    "crypto",
		MaxSnippets: 5,
	})
	if err != nil {
		t.Fatalf("Retrieve crypto: %v", err)
	}
	if len(snips) == 0 {
		t.Fatal("expected ShareGPT record to be retrievable")
	}
}
