package control

import (
	"encoding/json"
	"net/http"

	"github.com/thornveil-ai/auspex/internal/rag"
)

// currentRAGRetriever returns the live retriever under the read lock so
// in-flight planning reads a consistent pointer even while a concurrent
// POST /v1/rag/reload swaps it.
func (s *Server) currentRAGRetriever() rag.Retriever {
	s.ragMu.RLock()
	defer s.ragMu.RUnlock()
	return s.ragRetriever
}

// RAGReloadResponse is the JSON body of POST /v1/rag/reload.
type RAGReloadResponse struct {
	Status string `json:"status"`
	Path   string `json:"path"`
	Stats  string `json:"stats,omitempty"`
}

// handleRAGReload re-reads the RAG corpus file from disk and hot-swaps
// the retriever, closing the corpus-cache gap: records appended to the
// corpus after process boot were previously never indexed by the
// running control plane (the retriever loaded once at startup). This
// endpoint lets the operator pick up a grown corpus — e.g. after the
// closed-loop miner appends freshly-captured trajectories — without a
// process restart that would drop in-flight engagements.
//
// Returns 409 when the corpus was not loaded from a file (no path to
// re-read), 500 on load error (the prior retriever is kept — a failed
// reload never leaves the server with a nil/partial corpus), 200 with
// the new corpus stats on success.
func (s *Server) handleRAGReload(w http.ResponseWriter, _ *http.Request) {
	s.ragMu.RLock()
	path := s.ragCorpusPath
	exclude := s.ragExclude
	s.ragMu.RUnlock()

	if path == "" {
		http.Error(w, "no file-backed RAG corpus to reload (server started without --rag-corpus)", http.StatusConflict)
		return
	}

	// Load OUTSIDE the write lock so a slow disk read does not block
	// in-flight planning reads; only the pointer swap holds the lock.
	kr, err := rag.LoadKeywordRetrieverFiltered(path, exclude)
	if err != nil {
		s.logger.Printf("rag reload: load %q: %v", path, err)
		http.Error(w, "rag reload failed (prior corpus retained): "+err.Error(), http.StatusInternalServerError)
		return
	}

	s.ragMu.Lock()
	s.ragRetriever = kr
	s.ragMu.Unlock()

	stats := kr.Stats()
	s.logger.Printf("rag reload: swapped corpus from %q (%s)", path, stats)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(RAGReloadResponse{
		Status: "reloaded",
		Path:   path,
		Stats:  stats,
	})
}
