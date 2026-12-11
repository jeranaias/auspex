package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/spf13/cobra"

	"github.com/thornveil-ai/auspex/internal/audit"
)

// newMigrateCmd implements migrate-shared-to-per-engagement.
//
// The shared-chain era of auspex (PR 1.1 retired it) put every
// engagement's audit entries on one HMAC-chained JSONL file under one
// shared key. This command takes such a file and produces the
// per-engagement layout that v0.2 expects:
//
//	<root>/<id>/chain.jsonl    one chain per engagement
//	<key-dir>/<id>.hex          one fresh HMAC key per engagement
//
// Migration steps in order:
//
//  1. Verify the source chain end-to-end with the supplied old key.
//     A migration that proceeds against a tampered or broken chain
//     would launder the tamper into the new chains, so we refuse on
//     any verify failure.
//
//  2. Stream entries; bucket by engagement_id. Entries with no
//     engagement_id are reported and skipped (they predate the per-
//     engagement scoping and have no destination chain).
//
//  3. Per bucket: open a Writer via the new DiskRegistry, write a
//     migration_summary entry as the genesis of the new chain
//     (recording source path, source sequence range, old key
//     fingerprint), then append every source entry. Each appended
//     entry preserves Kind, Timestamp, EngagementID, Stage, Check,
//     Outcome, Classification, AmendmentID, and Detail. The chain
//     metadata (Sequence, PrevHMAC, ThisHMAC) is regenerated under
//     the new key. The original source sequence is preserved in the
//     entry's Detail under "_migrated_from_sequence" for traceability.
func newMigrateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "migrate-shared-to-per-engagement <old-chain.jsonl>",
		Short: "Split a shared audit chain into per-engagement chains",
		Long: `Convert a single-shared-chain JSONL into the per-engagement layout used
by auspex v0.2 (one chain per engagement, one HMAC key per engagement).

The source chain is verified end-to-end before any output is written; if
verification fails, the new layout is not created and the source is left
untouched.

Each per-engagement chain receives a freshly generated HMAC key and a
migration_summary genesis entry naming the source chain and the source-
sequence range covered. Original entries follow with their substantive
fields preserved; only Sequence/PrevHMAC/ThisHMAC are regenerated under
the new key.

This command is idempotent only at the level of skipping engagements
whose target chain.jsonl already contains entries; if you need to re-run
it, remove the new --root tree first.`,
		Args: cobra.ExactArgs(1),
	}
	keyPath := cmd.Flags().String("key", "", "Hex-encoded HMAC key for the source chain")
	root := cmd.Flags().String("root", "", "Per-engagement chain root (target)")
	keyDir := cmd.Flags().String("key-dir", "", "Per-engagement HMAC key directory (target)")
	dryRun := cmd.Flags().Bool("dry-run", false,
		"Verify and bucket without writing the new layout. Useful for "+
			"smoke-testing a migration before committing.")
	_ = cmd.MarkFlagRequired("key")
	_ = cmd.MarkFlagRequired("root")
	_ = cmd.MarkFlagRequired("key-dir")

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		sourcePath := args[0]
		out := cmd.OutOrStdout()

		// 1. Verify source.
		oldKey, err := readHMACKey(*keyPath)
		if err != nil {
			return fmt.Errorf("read source key: %w", err)
		}
		fmt.Fprintf(out, "Source chain: %s\n", sourcePath)
		res, err := audit.Verify(sourcePath, oldKey)
		if err != nil {
			return fmt.Errorf("verify source: %w", err)
		}
		if !res.Valid {
			if res.FirstFailure != nil {
				return fmt.Errorf("refusing migration: source chain invalid at "+
					"sequence %d: %v (%s)", res.FirstFailure.Sequence,
					res.FirstFailure.Reason, res.FirstFailure.Detail)
			}
			return fmt.Errorf("refusing migration: source chain invalid")
		}
		fmt.Fprintf(out, "  rows:       %d\n", res.EntryCount)
		fmt.Fprintf(out, "  hmac_chain: VALID\n\n")

		// 2. Stream + bucket. We hold all entries in memory because the
		//    realistic upper bound is "what fit in a single shared chain"
		//    — orders of magnitude smaller than the heap of any host that
		//    ran the chain in the first place.
		buckets, err := bucketEntries(sourcePath)
		if err != nil {
			return err
		}

		bucketIDs := make([]string, 0, len(buckets))
		for id := range buckets {
			bucketIDs = append(bucketIDs, id)
		}
		sort.Strings(bucketIDs)

		fmt.Fprintf(out, "Engagement buckets: %d\n", len(bucketIDs))
		for _, id := range bucketIDs {
			es := buckets[id]
			fmt.Fprintf(out, "  %-32s %d entries (source seq %d..%d)\n",
				id, len(es), es[0].Sequence, es[len(es)-1].Sequence)
		}
		if missing := buckets[""]; len(missing) > 0 {
			fmt.Fprintf(cmd.OutOrStderr(),
				"warning: %d entries had no engagement_id and will be skipped\n",
				len(missing))
		}
		fmt.Fprintln(out)

		if *dryRun {
			fmt.Fprintln(out, "Dry run: no files written.")
			return nil
		}

		// 3. Write per-engagement chains.
		reg, err := audit.NewDiskRegistry(*root, *keyDir)
		if err != nil {
			return fmt.Errorf("create target registry: %w", err)
		}
		defer reg.Close()

		oldKeyFingerprint := keyFingerprint(oldKey)
		now := time.Now().UTC().Truncate(time.Microsecond)

		for _, id := range bucketIDs {
			if id == "" {
				continue
			}
			if err := migrateBucket(reg, id, sourcePath, oldKeyFingerprint, now,
				buckets[id]); err != nil {
				return fmt.Errorf("migrate %s: %w", id, err)
			}
			fmt.Fprintf(out, "  ✓ %s → %s/%s/chain.jsonl (%d entries)\n",
				id, *root, id, len(buckets[id]))
		}
		fmt.Fprintln(out, "\nMigration complete.")
		return nil
	}
	return cmd
}

// bucketEntries reads the source chain and groups entries by
// engagement_id. The bucket order preserves source-chain order (which
// is what an investigator wants — chronological per engagement).
func bucketEntries(path string) (map[string][]audit.Entry, error) {
	f, err := os.Open(path) //nolint:gosec
	if err != nil {
		return nil, fmt.Errorf("open source: %w", err)
	}
	defer f.Close() //nolint:errcheck

	buckets := map[string][]audit.Entry{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var e audit.Entry
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, fmt.Errorf("parse entry: %w", err)
		}
		buckets[e.EngagementID] = append(buckets[e.EngagementID], e)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return buckets, nil
}

// migrateBucket appends a migration_summary genesis entry followed by
// the source entries' substantive fields onto the new per-engagement
// chain. The target chain MUST be empty (no prior entries); a non-empty
// target is rejected so an operator running this twice doesn't quietly
// duplicate everything.
func migrateBucket(reg *audit.DiskRegistry, engagementID, sourcePath,
	oldKeyFingerprint string, now time.Time, entries []audit.Entry) error {

	w, err := reg.For(engagementID)
	if err != nil {
		return err
	}
	if w.Sequence() != 1 {
		return fmt.Errorf(
			"refusing to migrate into non-empty chain (next seq=%d); "+
				"remove the existing chain first",
			w.Sequence())
	}

	// Genesis: record provenance so the new chain is self-describing.
	first := entries[0].Sequence
	last := entries[len(entries)-1].Sequence
	if _, err := w.Append(audit.Entry{
		Timestamp:    now,
		EngagementID: engagementID,
		Kind:         audit.KindStateTransition, // closest existing kind for "self-describing migration record"
		Stage:        audit.StageRecord,
		Outcome:      audit.OutcomeRecord,
		Detail: map[string]any{
			"_migration_summary": map[string]any{
				"source_path":            sourcePath,
				"source_sequence_first":  first,
				"source_sequence_last":   last,
				"source_entry_count":     len(entries),
				"source_key_fingerprint": oldKeyFingerprint,
			},
		},
	}); err != nil {
		return fmt.Errorf("write migration_summary: %w", err)
	}

	// Substantive fields preserved; chain-link fields regenerated.
	for _, e := range entries {
		newEntry := audit.Entry{
			Timestamp:           e.Timestamp,
			EngagementID:        e.EngagementID,
			Kind:                e.Kind,
			Stage:               e.Stage,
			Check:               e.Check,
			Outcome:             e.Outcome,
			Classification:      e.Classification,
			PolicyVersionAtEval: e.PolicyVersionAtEval,
			AmendmentID:         e.AmendmentID,
			Detail:              cloneDetail(e.Detail, e.Sequence),
		}
		if _, err := w.Append(newEntry); err != nil {
			return fmt.Errorf("append (source seq %d): %w", e.Sequence, err)
		}
	}
	return nil
}

// cloneDetail copies the source entry's Detail map and stamps the
// original sequence under "_migrated_from_sequence" so every migrated
// entry is traceable back to its row in the source.
func cloneDetail(src map[string]any, sourceSeq uint64) map[string]any {
	out := make(map[string]any, len(src)+1)
	for k, v := range src {
		out[k] = v
	}
	out["_migrated_from_sequence"] = sourceSeq
	return out
}

// keyFingerprint returns a short, non-reversible identifier of an
// HMAC key for migration provenance. We avoid exposing the full key
// while still letting an investigator confirm "yes, this chain was
// migrated from a chain protected by THAT key".
func keyFingerprint(key []byte) string {
	h := audit.KeyFingerprint(key)
	return h
}
