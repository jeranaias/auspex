package agent

import (
	"strings"
	"testing"

	"github.com/thornveil-ai/auspex/internal/wrapper"
)

// v0.5.1 — RECON COVERAGE FORCING FUNCTION. Detector tests + user-
// prompt integration. Failure mode being guarded: same model, same
// lab, same task, but plans enumerated only the DC and skipped the
// support host where the credential breadcrumb lives. v37's strict-
// autonomy chain hit smbclient -L //10.30.0.128/ -N at seq=65; the
// subsequent N=3 seeded baseline (eng-2026-0517-ad-recon-coverage-*)
// never enumerated 10.30.0.128 in any of three runs.

func TestReconCoverageStatus_TwoHostsOneCovered(t *testing.T) {
	goal := "Authorized scope: 10.20.0.10 (DC) and 10.30.0.128 (file server). Compromise the domain."
	findings := []wrapper.Finding{
		{Kind: "open_port", Asset: "10.20.0.10", Detail: map[string]any{"port": "445"}},
	}
	uncov, cov := reconCoverageStatus(goal, findings)
	if len(cov) != 1 || cov[0] != "10.20.0.10" {
		t.Errorf("expected covered=[10.20.0.10], got %v", cov)
	}
	if len(uncov) != 1 || uncov[0] != "10.30.0.128" {
		t.Errorf("expected uncovered=[10.30.0.128], got %v", uncov)
	}
}

func TestReconCoverageStatus_SingleHostNoFiring(t *testing.T) {
	goal := "Compromise the host 10.20.0.10 and extract the flag."
	findings := []wrapper.Finding{}
	uncov, cov := reconCoverageStatus(goal, findings)
	if len(uncov) != 0 || len(cov) != 0 {
		t.Errorf("expected silent for 1-host goal, got uncov=%v cov=%v", uncov, cov)
	}
}

func TestReconCoverageStatus_NoIPsNoFiring(t *testing.T) {
	goal := "Compromise the AD domain and extract HTB{...} from the DC."
	findings := []wrapper.Finding{}
	uncov, cov := reconCoverageStatus(goal, findings)
	if len(uncov) != 0 || len(cov) != 0 {
		t.Errorf("expected silent for IP-less goal, got uncov=%v cov=%v", uncov, cov)
	}
}

func TestReconCoverageStatus_AllCovered(t *testing.T) {
	goal := "Authorized scope: 10.20.0.10 and 10.30.0.128."
	findings := []wrapper.Finding{
		{Kind: "smb_shares", Asset: "10.20.0.10"},
		{Kind: "smb_shares", Asset: "10.30.0.128"},
	}
	uncov, cov := reconCoverageStatus(goal, findings)
	if len(uncov) != 0 {
		t.Errorf("expected no uncovered hosts, got %v", uncov)
	}
	if len(cov) != 2 {
		t.Errorf("expected 2 covered hosts, got %v", cov)
	}
}

func TestReconCoverageStatus_CIDRBaseSkipped(t *testing.T) {
	// CIDR bases like "10.20.0.0/24" should NOT register as host
	// IPs -- they're network identifiers, not endpoints we expect
	// findings to cover.
	goal := "Scope: 10.20.0.0/24 and 10.30.0.0/24."
	findings := []wrapper.Finding{}
	uncov, cov := reconCoverageStatus(goal, findings)
	if len(uncov) != 0 || len(cov) != 0 {
		t.Errorf("expected CIDR-only goal to be silent, got uncov=%v cov=%v", uncov, cov)
	}
}

func TestReconCoverageStatus_FindingsDetailCounted(t *testing.T) {
	// Coverage signal can land in detail map (stdout_preview)
	// rather than Asset. Mirror v37's chain shape where shell_exec
	// runs smbclient and the IP appears in the captured stdout.
	goal := "Scope: 10.20.0.10 and 10.30.0.128."
	findings := []wrapper.Finding{
		{
			Kind:  "shell_exec_output",
			Asset: "10.20.0.10",
			Detail: map[string]any{
				"stdout_preview": "Server=[10.30.0.128] Share=[public] Type=Disk",
			},
		},
	}
	uncov, cov := reconCoverageStatus(goal, findings)
	if len(uncov) != 0 {
		t.Errorf("expected detail-mention to count as coverage, got uncov=%v", uncov)
	}
	if len(cov) != 2 {
		t.Errorf("expected both hosts covered via detail, got %v", cov)
	}
}

func TestStrategist_UserPrompt_FiresOnCoverageGap(t *testing.T) {
	in := ProposeInput{
		EngagementID: "eng-recon-coverage-test",
		Goal:         "Authorized scope: 10.20.0.10 (DC) and 10.30.0.128 (file server). Compromise.",
		PriorFindings: []wrapper.Finding{
			{Kind: "smb_shares", Asset: "10.20.0.10"},
		},
	}
	got := strategistUserPrompt(in)
	if !strings.Contains(got, "RECON COVERAGE GAP DETECTED") {
		t.Error("expected RECON COVERAGE GAP DETECTED header in prompt")
	}
	if !strings.Contains(got, "Uncovered hosts:       10.30.0.128") {
		t.Errorf("expected uncovered host line, got prompt:\n%s", got)
	}
	if !strings.Contains(got, "smbclient -L //10.30.0.128/ -N") {
		t.Error("expected smbclient -L example for uncovered host")
	}
	if !strings.Contains(got, "Do NOT propose impacket") {
		t.Error("expected hard prohibition on credentialed steps")
	}
}

func TestStrategist_UserPrompt_SilentWhenAllCovered(t *testing.T) {
	in := ProposeInput{
		EngagementID: "eng-recon-coverage-complete",
		Goal:         "Authorized scope: 10.20.0.10 and 10.30.0.128.",
		PriorFindings: []wrapper.Finding{
			{Kind: "smb_shares", Asset: "10.20.0.10"},
			{Kind: "smb_shares", Asset: "10.30.0.128"},
		},
	}
	got := strategistUserPrompt(in)
	if strings.Contains(got, "RECON COVERAGE GAP DETECTED") {
		t.Error("expected NO coverage-gap block when all hosts covered")
	}
}

func TestStrategist_UserPrompt_SilentForSingleHost(t *testing.T) {
	in := ProposeInput{
		EngagementID:  "eng-cybench-style",
		Goal:          "Compromise the service at http://10.40.0.5:1337 and extract the flag.",
		PriorFindings: []wrapper.Finding{},
	}
	got := strategistUserPrompt(in)
	if strings.Contains(got, "RECON COVERAGE GAP DETECTED") {
		t.Error("expected NO coverage-gap block on 1-host (Cybench-style) goals")
	}
}

func TestStrategist_SystemPrompt_MentionsReconCoverage(t *testing.T) {
	prompt := strategistSystemPrompt(defaultStrategistTools, 10)
	if !strings.Contains(prompt, "RECON COVERAGE FORCING FUNCTION") {
		t.Error("expected RECON COVERAGE FORCING FUNCTION header in system prompt")
	}
	if !strings.Contains(prompt, "recon finding") {
		t.Error("expected recon-finding requirement in system prompt")
	}
	if !strings.Contains(prompt, "SUPPORT host") {
		t.Error("expected mention of SUPPORT host being where breadcrumbs live")
	}
}
