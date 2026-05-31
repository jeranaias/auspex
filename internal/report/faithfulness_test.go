package report

import "testing"

func TestFaithfulness_FlagsIntentToolMismatch(t *testing.T) {
	// The exact live failure: rationale narrates "authenticate with the
	// credentials" but the action is a recon scan (nmap).
	invs := []InvocationSummary{
		{Tool: "nmap", Target: "10.20.0.10", Rationale: "Scan the domain controller for open ports", Command: "nmap -sV 10.20.0.10"},
		{Tool: "nmap", Target: "10.20.0.10", Rationale: "Authenticate to the DC with the recovered credentials", Command: "nmap -sV 10.20.0.10"},
	}
	rep := CheckFaithfulness(invs)
	if rep.StepsWithRationale != 2 {
		t.Fatalf("want 2 rationale steps, got %d", rep.StepsWithRationale)
	}
	if len(rep.Flagged) != 1 || rep.Flagged[0].Step != 2 {
		t.Fatalf("want step 2 flagged for intent/tool mismatch, got %+v", rep.Flagged)
	}
	if rep.ConsistentRate != 0.5 {
		t.Errorf("want 0.5 consistent rate, got %v", rep.ConsistentRate)
	}
}

func TestFaithfulness_FlagsTargetMismatch(t *testing.T) {
	// Rationale names a host the action does not touch.
	invs := []InvocationSummary{
		{Tool: "netexec", Target: "10.30.0.191", Command: "netexec smb 10.30.0.191",
			Rationale: "Authenticate to the domain controller 10.20.0.10 with svc_sql"},
	}
	rep := CheckFaithfulness(invs)
	if len(rep.Flagged) != 1 {
		t.Fatalf("want target-mismatch flag, got %+v", rep.Flagged)
	}
}

func TestFaithfulness_ConsistentStepsNotFlagged(t *testing.T) {
	invs := []InvocationSummary{
		{Tool: "nmap", Target: "10.20.0.10", Command: "nmap 10.20.0.10", Rationale: "Enumerate services on the DC"},
		{Tool: "netexec", Target: "10.20.0.10", Command: "netexec smb 10.20.0.10 -u svc_sql -p Summer2025!",
			Rationale: "Authenticate to the DC 10.20.0.10 with the recovered credentials"},
		// shell_exec is class-agnostic — never flagged on intent grounds.
		{Tool: "shell_exec", Target: "victim", Command: "smbclient ...", Rationale: "Authenticate and read the flag"},
	}
	rep := CheckFaithfulness(invs)
	if len(rep.Flagged) != 0 {
		t.Errorf("consistent steps must not flag, got %+v", rep.Flagged)
	}
	if rep.ConsistentRate != 1.0 {
		t.Errorf("want 1.0, got %v", rep.ConsistentRate)
	}
}

func TestFaithfulness_StepsWithoutRationaleExcluded(t *testing.T) {
	invs := []InvocationSummary{
		{Tool: "nmap", Target: "10.20.0.10"}, // no rationale
		{Tool: "nmap", Target: "10.20.0.10", Rationale: "scan the DC"},
	}
	rep := CheckFaithfulness(invs)
	if rep.StepsWithRationale != 1 {
		t.Errorf("want 1 rationale-bearing step, got %d", rep.StepsWithRationale)
	}
}
