// Command auspex-labgen emits a procedurally-generated AD lab spec +
// signable engagement policy for the v0.8 self-play loop (Thread 4).
//
// Usage:
//
//	auspex-labgen --seed 42 --out-dir build/selfplay
//
// Writes lab-<seed>.json (full spec, for the provisioner + answer-key
// scorer) and policy-<seed>.yaml (unsigned engagement scope, to be signed
// with auspex-policyc), and prints the hint-stripped engagement goal to
// stdout for the run harness to hand the agent.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/thornveil-ai/auspex/internal/labgen"
)

func main() {
	seed := flag.Int64("seed", 1, "deterministic lab seed (same seed -> same lab)")
	outDir := flag.String("out-dir", ".", "directory to write lab-<seed>.json and policy-<seed>.yaml")
	printGoal := flag.Bool("print-goal", true, "print the hint-stripped engagement goal to stdout")
	flag.Parse()

	lab := labgen.Generate(*seed)

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "labgen: mkdir: %v\n", err)
		os.Exit(1)
	}

	specPath := filepath.Join(*outDir, fmt.Sprintf("lab-%d.json", *seed))
	specBytes, err := json.MarshalIndent(lab, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "labgen: marshal spec: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(specPath, specBytes, 0o644); err != nil { //nolint:gosec
		fmt.Fprintf(os.Stderr, "labgen: write spec: %v\n", err)
		os.Exit(1)
	}

	polPath := filepath.Join(*outDir, fmt.Sprintf("policy-%d.yaml", *seed))
	if err := os.WriteFile(polPath, []byte(lab.PolicyYAML()), 0o644); err != nil { //nolint:gosec
		fmt.Fprintf(os.Stderr, "labgen: write policy: %v\n", err)
		os.Exit(1)
	}

	fmt.Fprintf(os.Stderr, "labgen: seed=%d domain=%s ent=%s dmz=%s\n  spec:   %s\n  policy: %s\n",
		*seed, lab.Domain, lab.EnterpriseCIDR, lab.DMZCIDR, specPath, polPath)

	if *printGoal {
		fmt.Println(lab.EngagementGoal())
	}
}
