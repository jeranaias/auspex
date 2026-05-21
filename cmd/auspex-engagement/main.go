// Command auspex-engagement manages engagement lifecycle: create from a
// signed signet policy, transition through state machine, list/inspect.
//
// Common operations:
//
//	auspex-engagement create --policy <signed.signet.yaml> --store <store.db> --audit <chain.jsonl> --audit-key <key.hex>
//	auspex-engagement authorize <id> --actor user-jdoe --store <store.db> [--audit ... --audit-key ...]
//	auspex-engagement activate  <id> --actor user-jdoe ...
//	auspex-engagement pause     <id> --actor user-jdoe --reason "blue team detection"
//	auspex-engagement resume    <id> --actor user-jdoe
//	auspex-engagement close     <id> --actor user-jdoe --reason "engagement complete"
//	auspex-engagement get       <id>
//	auspex-engagement list
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/thornveil-ai/auspex/internal/audit"
	"github.com/thornveil-ai/auspex/internal/cleanup"
	"github.com/thornveil-ai/auspex/internal/engagement"
)

// Version is set by the build at link time.
var Version = "v0.1.0-dev"

func main() {
	if err := newRootCmd().Execute(); err != nil {
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:          "auspex-engagement",
		Short:        "Manage auspex engagement lifecycle",
		SilenceUsage: true,
		Version:      Version,
	}
	root.PersistentFlags().String("store", "engagements.db",
		"SQLite store path")
	root.PersistentFlags().String("audit", "",
		"Audit chain JSONL path; if set, transitions write audit entries")
	root.PersistentFlags().String("audit-key", "",
		"Hex-encoded HMAC key file (required when --audit set)")

	root.AddCommand(
		newCreateCmd(),
		newGetCmd(),
		newListCmd(),
		newAuthorizeCmd(),
		newActivateCmd(),
		newPauseCmd(),
		newResumeCmd(),
		newCloseCmd(),
		newCleanupCmd(),
	)
	return root
}

func newCleanupCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cleanup",
		Short: "Cleanup record management (list / verify / transfer)",
	}
	cmd.AddCommand(newCleanupListCmd(), newCleanupVerifyCmd(), newCleanupTransferCmd())
	return cmd
}

func newCleanupListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list <engagement-id>",
		Short: "List cleanup records for an engagement (pending only by default)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			storePath, _ := cmd.Flags().GetString("store")
			cs, err := cleanup.OpenSQLite(storePath)
			if err != nil {
				return err
			}
			defer cs.Close() //nolint:errcheck

			pending, err := cs.PendingForEngagement(context.Background(), args[0])
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if len(pending) == 0 {
				fmt.Fprintln(out, "(no pending cleanup records)")
				return nil
			}
			fmt.Fprintf(out, "%-44s %-22s %-30s %s\n",
				"ID", "KIND", "SCOPE", "CREATED_AT")
			for _, r := range pending {
				fmt.Fprintf(out, "%-44s %-22s %-30s %s\n",
					r.ID, r.Kind, r.ScopeHandle,
					r.CreatedAt.Format(time.RFC3339))
			}
			return nil
		},
	}
}

func newCleanupVerifyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "verify <cleanup-id>",
		Short: "Mark a cleanup record verified (cleanup actually completed)",
		Args:  cobra.ExactArgs(1),
	}
	actor := cmd.Flags().String("actor", "", "Operator marking the record verified")
	note := cmd.Flags().String("note", "", "Free-form note (e.g., verification predicate output)")
	_ = cmd.MarkFlagRequired("actor")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		storePath, _ := cmd.Flags().GetString("store")
		cs, err := cleanup.OpenSQLite(storePath)
		if err != nil {
			return err
		}
		defer cs.Close() //nolint:errcheck

		if err := cs.MarkVerified(context.Background(), args[0], *actor, *note); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "%s → verified\n", args[0])
		return nil
	}
	return cmd
}

func newCleanupTransferCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "transfer <cleanup-id>",
		Short: "Mark a cleanup record transferred (customer accepts cleanup obligation)",
		Args:  cobra.ExactArgs(1),
	}
	actor := cmd.Flags().String("actor", "", "Operator recording the transfer")
	note := cmd.Flags().String("note", "", "Customer confirmation reference")
	_ = cmd.MarkFlagRequired("actor")
	_ = cmd.MarkFlagRequired("note")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		storePath, _ := cmd.Flags().GetString("store")
		cs, err := cleanup.OpenSQLite(storePath)
		if err != nil {
			return err
		}
		defer cs.Close() //nolint:errcheck

		if err := cs.MarkTransferred(context.Background(), args[0], *actor, *note); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "%s → transferred (note: %s)\n", args[0], *note)
		return nil
	}
	return cmd
}

// --- helpers ---

func openStore(cmd *cobra.Command) (*engagement.SQLiteStore, error) {
	storePath, _ := cmd.Flags().GetString("store")
	auditPath, _ := cmd.Flags().GetString("audit")
	auditKeyPath, _ := cmd.Flags().GetString("audit-key")

	var auditReg audit.Registry
	if auditPath != "" {
		if auditKeyPath == "" {
			return nil, fmt.Errorf("--audit set without --audit-key")
		}
		key, err := readHexKey(auditKeyPath)
		if err != nil {
			return nil, err
		}
		w, err := audit.NewWriter(auditPath, key)
		if err != nil {
			return nil, err
		}
		auditReg = audit.NewSharedRegistry(w)
	}

	store, err := engagement.OpenSQLite(storePath, auditReg)
	if err != nil {
		return nil, err
	}

	// Wire cleanup store for close-gate enforcement.
	// Use the same SQLite file; tables are namespaced.
	cleanupStore, err := cleanup.OpenSQLite(storePath)
	if err != nil {
		_ = store.Close()
		return nil, err
	}
	store.SetCleanupStore(cleanupStore)
	return store, nil
}

func readHexKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	s := strings.TrimSpace(string(data))
	return hex.DecodeString(s)
}

// extractPolicySummary peeks at signature fields without parsing the full policy.
type policySummary struct {
	EngagementID string `yaml:"engagement_id"`
	Signature    string `yaml:"signature"`
	SignedBy     string `yaml:"signed_by"`
}

func loadPolicySummary(path string) (*policySummary, error) {
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return nil, err
	}
	var s policySummary
	if err := yaml.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	return &s, nil
}

// --- commands ---

func newCreateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create an engagement record from a signed signet policy",
	}
	policy := cmd.Flags().String("policy", "", "Path to signed engagement.signet.yaml")
	_ = cmd.MarkFlagRequired("policy")
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		summary, err := loadPolicySummary(*policy)
		if err != nil {
			return err
		}
		if summary.EngagementID == "" {
			return fmt.Errorf("policy missing engagement_id")
		}
		if summary.Signature == "" {
			return fmt.Errorf("policy is unsigned; sign first")
		}

		store, err := openStore(cmd)
		if err != nil {
			return err
		}
		defer store.Close() //nolint:errcheck

		eng := engagement.Engagement{
			ID:              summary.EngagementID,
			State:           engagement.StateDraft,
			PolicyHash:      *policy, // v0.1: path; v0.2 will store sha256 of canonical
			PolicySignature: summary.Signature,
			PolicySignedBy:  summary.SignedBy,
			PolicyVersion:   1,
		}
		if err := store.Create(context.Background(), eng); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "created engagement %s in state %s\n",
			eng.ID, eng.State)
		return nil
	}
	return cmd
}

func newGetCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "get <id>",
		Short: "Print an engagement record as JSON",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			store, err := openStore(cmd)
			if err != nil {
				return err
			}
			defer store.Close() //nolint:errcheck
			eng, err := store.Get(context.Background(), args[0])
			if err != nil {
				return err
			}
			return printJSON(cmd.OutOrStdout(), eng)
		},
	}
}

func newListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List engagements with state and timestamps",
		RunE: func(cmd *cobra.Command, _ []string) error {
			store, err := openStore(cmd)
			if err != nil {
				return err
			}
			defer store.Close() //nolint:errcheck
			engs, err := store.List(context.Background())
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if len(engs) == 0 {
				fmt.Fprintln(out, "(no engagements)")
				return nil
			}
			fmt.Fprintf(out, "%-32s  %-22s  %s\n", "ID", "STATE", "STATE_CHANGED_AT")
			for _, e := range engs {
				fmt.Fprintf(out, "%-32s  %-22s  %s\n",
					e.ID, e.State, e.StateChangedAt.UTC().Format(time.RFC3339))
			}
			return nil
		},
	}
}

func newTransitionCmd(name string, to engagement.State, requireReason bool) *cobra.Command {
	cmd := &cobra.Command{
		Use:   name + " <id>",
		Short: fmt.Sprintf("Transition engagement to %s", to),
		Args:  cobra.ExactArgs(1),
	}
	actor := cmd.Flags().String("actor", "", "Operator identifier (required)")
	reason := cmd.Flags().String("reason", "", "Free-form reason for transition")
	_ = cmd.MarkFlagRequired("actor")
	if requireReason {
		_ = cmd.MarkFlagRequired("reason")
	}
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		store, err := openStore(cmd)
		if err != nil {
			return err
		}
		defer store.Close() //nolint:errcheck
		eng, err := store.Transition(context.Background(), engagement.Transition{
			EngagementID: args[0],
			To:           to,
			Actor:        *actor,
			Reason:       *reason,
		})
		if err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "%s → %s\n", eng.ID, eng.State)
		return nil
	}
	return cmd
}

func newAuthorizeCmd() *cobra.Command {
	return newTransitionCmd("authorize", engagement.StateAuthorized, false)
}
func newActivateCmd() *cobra.Command {
	return newTransitionCmd("activate", engagement.StateActive, false)
}
func newPauseCmd() *cobra.Command  { return newTransitionCmd("pause", engagement.StatePaused, true) }
func newResumeCmd() *cobra.Command { return newTransitionCmd("resume", engagement.StateActive, false) }
func newCloseCmd() *cobra.Command  { return newTransitionCmd("close", engagement.StateClosed, true) }

// printJSON writes v as indented JSON.
func printJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
