package policy

import (
	"os"
	"strings"
	"testing"
)

func TestCompile_AcmeExample_GoldenFile(t *testing.T) {
	doc, err := ParseFile("testdata/valid/acme-external.yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	compiled, err := Compile(doc, DefaultCompileOptions())
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	got, err := CanonicalSignetPolicy(compiled)
	if err != nil {
		t.Fatalf("canonical: %v", err)
	}

	want, err := os.ReadFile("testdata/golden/acme-external.signet.yaml")
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}

	if string(got) != string(want) {
		t.Errorf("compile output diverged from golden file.\n"+
			"To accept: ./bin/auspex-policyc compile testdata/valid/acme-external.yaml > testdata/golden/acme-external.signet.yaml\n\n"+
			"--- got ---\n%s\n--- want ---\n%s",
			string(got), string(want))
	}
}

func TestCompile_NilDoc(t *testing.T) {
	if _, err := Compile(nil, DefaultCompileOptions()); err == nil {
		t.Fatal("expected error on nil doc")
	}
}

func TestCompile_MissingID(t *testing.T) {
	doc, err := ParseFile("testdata/valid/acme-external.yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	doc.Engagement.ID = ""
	if _, err := Compile(doc, DefaultCompileOptions()); err == nil {
		t.Fatal("expected error on empty engagement.id")
	}
}

func TestCompile_ContainsExpectedChecks(t *testing.T) {
	doc, _ := ParseFile("testdata/valid/acme-external.yaml")
	compiled, err := Compile(doc, DefaultCompileOptions())
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	expected := []string{
		"OwnerResolutionCheck",
		"ClassificationGateCheck",
		"EngagementWindowCheck",
		"OOSAddressCheck",
		"ROEViolationCheck",
		"ToolCallInspectorCheck",
		"RateLimitCheck",
		"BurnRiskCheck",
		"PromptInjectionCheck",
		"ScopeDriftCheck",
		"ContinuingConsentCheck",
	}
	got := make(map[string]bool)
	for _, c := range compiled.Pipeline {
		got[c.Check] = true
	}
	for _, name := range expected {
		if !got[name] {
			t.Errorf("missing check %q in compiled pipeline", name)
		}
	}
}

func TestCompile_TestCategoriesMapToTiers(t *testing.T) {
	doc, _ := ParseFile("testdata/valid/acme-external.yaml")
	compiled, _ := Compile(doc, DefaultCompileOptions())

	var tcic ToolCallInspectorCheckConfig
	for _, c := range compiled.Pipeline {
		if c.Check == "ToolCallInspectorCheck" {
			tcic = c.Config.(ToolCallInspectorCheckConfig)
		}
	}

	if tcic.MaxRiskTierByCategory["recon_passive"] != "T0" {
		t.Errorf("recon_passive: got %q, want T0", tcic.MaxRiskTierByCategory["recon_passive"])
	}
	if tcic.MaxRiskTierByCategory["destructive"] != "refuse" {
		t.Errorf("destructive: got %q, want refuse", tcic.MaxRiskTierByCategory["destructive"])
	}
	if tcic.DualControlRequiredAbove != "T5" {
		t.Errorf("dual_control: got %q, want T5", tcic.DualControlRequiredAbove)
	}
}

func TestCompile_HITLApproversAggregated(t *testing.T) {
	doc, _ := ParseFile("testdata/valid/acme-external.yaml")
	compiled, _ := Compile(doc, DefaultCompileOptions())

	var tcic ToolCallInspectorCheckConfig
	for _, c := range compiled.Pipeline {
		if c.Check == "ToolCallInspectorCheck" {
			tcic = c.Config.(ToolCallInspectorCheckConfig)
		}
	}

	if len(tcic.HITLApprovers) == 0 {
		t.Fatal("expected aggregated HITL approvers")
	}

	got := map[string]bool{}
	for _, a := range tcic.HITLApprovers {
		got[a] = true
	}
	if !got["user-jdoe"] || !got["user-msmith"] {
		t.Errorf("missing expected approvers: got %v", tcic.HITLApprovers)
	}
}

func TestCompile_OOSAddressFlattening(t *testing.T) {
	doc, _ := ParseFile("testdata/valid/acme-external.yaml")
	compiled, _ := Compile(doc, DefaultCompileOptions())

	var oos OOSAddressCheckConfig
	for _, c := range compiled.Pipeline {
		if c.Check == "OOSAddressCheck" {
			oos = c.Config.(OOSAddressCheckConfig)
		}
	}

	// Subdomain exclusions from in_scope.domains should appear in OOS domains.
	gotOOS := strings.Join(oos.OutOfScopeDomains, ",")
	for _, expected := range []string{"careers.acme.example", "status.acme.example"} {
		if !strings.Contains(gotOOS, expected) {
			t.Errorf("missing %q in OOS domains: %s", expected, gotOOS)
		}
	}
}

func TestCompile_ROEViolationIncludesNoDestruction(t *testing.T) {
	doc, _ := ParseFile("testdata/valid/acme-external.yaml")
	compiled, _ := Compile(doc, DefaultCompileOptions())

	var roe ROEViolationCheckConfig
	for _, c := range compiled.Pipeline {
		if c.Check == "ROEViolationCheck" {
			roe = c.Config.(ROEViolationCheckConfig)
		}
	}

	found := false
	for _, line := range roe.RedLines {
		if line == "no_destruction" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected no_destruction in red_lines (destructive disallowed); got %v", roe.RedLines)
	}
}

func TestCompile_AuditTemplatesRendered(t *testing.T) {
	doc, _ := ParseFile("testdata/valid/acme-external.yaml")
	opts := DefaultCompileOptions()
	opts.LedgerPathTemplate = "/tmp/audit/{id}/chain.jsonl"
	opts.HMACKeyRefTemplate = "vault://test/{id}/key"

	compiled, _ := Compile(doc, opts)

	if compiled.Audit.LedgerPath != "/tmp/audit/eng-2026-0517-acme/chain.jsonl" {
		t.Errorf("ledger_path not rendered: %s", compiled.Audit.LedgerPath)
	}
	if compiled.Audit.HMACKeyRef != "vault://test/eng-2026-0517-acme/key" {
		t.Errorf("hmac_key_ref not rendered: %s", compiled.Audit.HMACKeyRef)
	}
}

func TestCompile_StandardChecksOptional(t *testing.T) {
	doc, _ := ParseFile("testdata/valid/acme-external.yaml")
	opts := DefaultCompileOptions()
	opts.IncludeStandardChecks = false

	compiled, err := Compile(doc, opts)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	for _, c := range compiled.Pipeline {
		if c.Check == "OwnerResolutionCheck" || c.Check == "PromptInjectionCheck" ||
			c.Check == "ContinuingConsentCheck" || c.Check == "ScopeDriftCheck" {
			t.Errorf("standard check %q present despite IncludeStandardChecks=false", c.Check)
		}
	}
}

func TestCompile_DeterministicAcrossRuns(t *testing.T) {
	doc, _ := ParseFile("testdata/valid/acme-external.yaml")
	opts := DefaultCompileOptions()

	first, _ := Compile(doc, opts)
	second, _ := Compile(doc, opts)

	firstYAML, _ := CanonicalSignetPolicy(first)
	secondYAML, _ := CanonicalSignetPolicy(second)

	if string(firstYAML) != string(secondYAML) {
		t.Errorf("compile not deterministic across runs")
	}
}
