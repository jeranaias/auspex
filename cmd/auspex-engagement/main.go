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

	"github.com/jeranaias/auspex/internal/audit"
	"github.com/jeranaias/auspex/internal/engagement"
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
	)
	return root
}

// --- helpers ---

func openStore(cmd *cobra.Command) (*engagement.SQLiteStore, error) {
	storePath, _ := cmd.Flags().GetString("store")
	auditPath, _ := cmd.Flags().GetString("audit")
	auditKeyPath, _ := cmd.Flags().GetString("audit-key")

	var auditWriter *audit.Writer
	if auditPath != "" {
		if auditKeyPath == "" {
			return nil, fmt.Errorf("--audit set without --audit-key")
		}
		key, err := readHexKey(auditKeyPath)
		if err != nil {
			return nil, err
		}
		auditWriter, err = audit.NewWriter(auditPath, key)
		if err != nil {
			return nil, err
		}
	}

	store, err := engagement.OpenSQLite(storePath, auditWriter)
	if err != nil {
		return nil, err
	}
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

func newAuthorizeCmd() *cobra.Command { return newTransitionCmd("authorize", engagement.StateAuthorized, false) }
func newActivateCmd() *cobra.Command  { return newTransitionCmd("activate", engagement.StateActive, false) }
func newPauseCmd() *cobra.Command     { return newTransitionCmd("pause", engagement.StatePaused, true) }
func newResumeCmd() *cobra.Command    { return newTransitionCmd("resume", engagement.StateActive, false) }
func newCloseCmd() *cobra.Command     { return newTransitionCmd("close", engagement.StateClosed, true) }

// printJSON writes v as indented JSON.
func printJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
