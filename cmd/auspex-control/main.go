// Command auspex-control runs the auspex HTTP control plane.
//
// Listens on a configurable address and serves the v1 REST API
// described in internal/control/types.go.
//
// Usage:
//
//	auspex-control serve \
//	    --listen :8080 \
//	    --store engagements.db \
//	    --audit chain.jsonl \
//	    --audit-key audit.hex \
//	    --operator-pubkey op.pub.pem \
//	    --approver-keys approvers/ \
//	    --auth-tokens tokens.txt
package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jeranaias/auspex/internal/audit"
	"github.com/jeranaias/auspex/internal/cleanup"
	"github.com/jeranaias/auspex/internal/control"
	"github.com/jeranaias/auspex/internal/engagement"
	"github.com/jeranaias/auspex/internal/policy"
	"github.com/jeranaias/auspex/internal/wrapper"
)

// Version is set at link time.
var Version = "v0.1.0-dev"

func main() {
	if err := newRootCmd().Execute(); err != nil {
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:          "auspex-control",
		Short:        "Auspex HTTP control plane",
		SilenceUsage: true,
		Version:      Version,
	}
	root.AddCommand(newServeCmd())
	return root
}

func newServeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Run the control plane HTTP server",
	}
	listen := cmd.Flags().String("listen", ":8080", "Listen address (host:port)")
	storePath := cmd.Flags().String("store", "engagements.db", "SQLite engagement store path")
	auditPath := cmd.Flags().String("audit", "chain.jsonl", "Audit chain path")
	auditKeyPath := cmd.Flags().String("audit-key", "", "Audit chain HMAC key (hex file)")
	operatorPubPath := cmd.Flags().String("operator-pubkey", "",
		"Operator public key (PKIX PEM) for verifying engagement.signet.yaml signatures")
	approverDir := cmd.Flags().String("approver-keys", "",
		"Directory of approver public keys (named <approver-id>.pub.pem)")
	tokensPath := cmd.Flags().String("auth-tokens", "",
		"File mapping bearer tokens to operator IDs (one 'token=identity' per line)")
	tlsCert := cmd.Flags().String("tls-cert", "", "Optional TLS certificate path")
	tlsKey := cmd.Flags().String("tls-key", "", "Optional TLS private key path")
	evidenceRoot := cmd.Flags().String("evidence-root", "evidence",
		"Parent directory for per-engagement evidence bundles")

	_ = cmd.MarkFlagRequired("audit-key")
	_ = cmd.MarkFlagRequired("operator-pubkey")
	_ = cmd.MarkFlagRequired("auth-tokens")

	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		auditKey, err := readHexKey(*auditKeyPath)
		if err != nil {
			return fmt.Errorf("audit key: %w", err)
		}

		operatorPub, err := policy.LoadPublicKey(*operatorPubPath)
		if err != nil {
			return fmt.Errorf("operator pubkey: %w", err)
		}

		approverKeys, err := loadApproverKeys(*approverDir)
		if err != nil {
			return fmt.Errorf("approver keys: %w", err)
		}

		authTokens, err := loadAuthTokens(*tokensPath)
		if err != nil {
			return fmt.Errorf("auth tokens: %w", err)
		}

		auditWriter, err := audit.NewWriter(*auditPath, auditKey)
		if err != nil {
			return fmt.Errorf("audit writer: %w", err)
		}
		defer auditWriter.Close()

		store, err := engagement.OpenSQLite(*storePath, auditWriter)
		if err != nil {
			return fmt.Errorf("engagement store: %w", err)
		}
		defer store.Close() //nolint:errcheck

		// Open cleanup store on the same SQLite file (tables namespaced).
		cleanupStore, err := cleanup.OpenSQLite(*storePath)
		if err != nil {
			return fmt.Errorf("cleanup store: %w", err)
		}
		defer cleanupStore.Close() //nolint:errcheck
		store.SetCleanupStore(cleanupStore)

		// Register wrappers
		registry := wrapper.NewRegistry()
		_ = registry.Register(wrapper.SyntheticReconWrapper{})
		_ = registry.Register(wrapper.PortScanWrapper{})
		_ = registry.Register(wrapper.NmapWrapper{})
		_ = registry.Register(wrapper.HttpxWrapper{})

		srv, err := control.New(control.ServerConfig{
			EngagementStore: store,
			AuditWriter:     auditWriter,
			OperatorPub:     operatorPub,
			ApproverKeys:    approverKeys,
			AuthTokens:      authTokens,
			WrapperRegistry: registry,
			EvidenceRoot:    *evidenceRoot,
			CleanupStore:    cleanupStore,
			AuditChainPath:  *auditPath,
			AuditChainKey:   auditKey,
			Logger:          log.New(os.Stderr, "auspex-control ", log.LstdFlags),
		})
		if err != nil {
			return fmt.Errorf("server: %w", err)
		}

		s := &http.Server{
			Addr:              *listen,
			Handler:           srv.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
		}

		fmt.Fprintf(cmd.OutOrStdout(),
			"auspex-control %s listening on %s\n  store: %s\n  audit: %s\n  operator pubkey: %s\n  approvers: %d\n  auth tokens: %d\n",
			Version, *listen, *storePath, *auditPath, *operatorPubPath,
			len(approverKeys), len(authTokens))

		if *tlsCert != "" && *tlsKey != "" {
			return s.ListenAndServeTLS(*tlsCert, *tlsKey)
		}
		return s.ListenAndServe()
	}
	return cmd
}

// --- helpers ---

func readHexKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return nil, err
	}
	return hex.DecodeString(strings.TrimSpace(string(data)))
}

// loadApproverKeys reads .pub.pem files from a directory; the basename
// (sans suffix) becomes the approver identifier.
func loadApproverKeys(dir string) (map[string]ed25519.PublicKey, error) {
	out := map[string]ed25519.PublicKey{}
	if dir == "" {
		return out, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".pub.pem") {
			continue
		}
		id := strings.TrimSuffix(name, ".pub.pem")
		pub, err := policy.LoadPublicKey(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("load %s: %w", name, err)
		}
		out[id] = pub
	}
	return out, nil
}

// loadAuthTokens reads a file with lines "token=identity"; comments (#) ignored.
func loadAuthTokens(path string) (map[string]string, error) {
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			return nil, fmt.Errorf("malformed line %q (expected token=identity)", line)
		}
		token := strings.TrimSpace(line[:eq])
		identity := strings.TrimSpace(line[eq+1:])
		if token == "" || identity == "" {
			return nil, fmt.Errorf("malformed line %q", line)
		}
		out[token] = identity
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no tokens found in %s", path)
	}
	return out, nil
}
