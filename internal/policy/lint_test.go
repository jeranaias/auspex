package policy

import (
	"testing"
)

func TestLint_ValidExample(t *testing.T) {
	doc, err := ParseFile("testdata/valid/acme-external.yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	issues := Lint(doc)
	// Valid example may emit warnings (e.g., scope overlap due to OOS 10/8 within in-scope behavior)
	// but must not emit errors.
	if issues.HasErrors() {
		for _, i := range issues {
			if i.Severity == LintError {
				t.Errorf("unexpected lint error: %s", i.Error())
			}
		}
	}
}

func TestLint_EffectiveEndBeforeStart(t *testing.T) {
	doc, err := ParseFile("testdata/invalid/effective-end-before-start.yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	issues := Lint(doc)
	if !issues.HasErrors() {
		t.Fatal("expected lint error for end-before-start")
	}
	if !lintHasField(issues, "authorization.effective_end") {
		t.Errorf("expected effective_end error, got: %v", issues)
	}
}

func TestLint_DataClassExceedsEngagement(t *testing.T) {
	doc, err := ParseFile("testdata/invalid/data-class-exceeds.yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	issues := Lint(doc)
	if !issues.HasErrors() {
		t.Fatal("expected lint error for data class > engagement class")
	}
	if !lintHasField(issues, "classification.customer_data_classification") {
		t.Errorf("expected data_classification error, got: %v", issues)
	}
}

func TestLint_SharedCloudOnClassified(t *testing.T) {
	doc, err := ParseFile("testdata/invalid/shared-cloud-classified.yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	issues := Lint(doc)
	if !issues.HasErrors() {
		t.Fatal("expected lint error for shared cloud on classified")
	}
	if !lintHasField(issues, "classification.permissible_inference_tiers") {
		t.Errorf("expected inference tier error, got: %v", issues)
	}
}

func TestLint_NoRedLines(t *testing.T) {
	doc, err := ParseFile("testdata/valid/acme-external.yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	doc.RedLines = nil
	issues := Lint(doc)
	if !issues.HasWarnings() {
		t.Fatal("expected warning for missing red_lines")
	}
}

func TestLint_RetentionBeforeEnd(t *testing.T) {
	doc, err := ParseFile("testdata/valid/acme-external.yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	// Force retention to be before engagement end
	doc.Reproducibility.RetainEvidenceUntil = doc.Authorization.EffectiveEnd.Add(-1)
	issues := Lint(doc)
	if !lintHasField(issues, "reproducibility.retain_evidence_until") {
		t.Errorf("expected retention warning, got: %v", issues)
	}
}

func TestLint_BlackoutOutsideWindow(t *testing.T) {
	doc, err := ParseFile("testdata/valid/acme-external.yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	// Push the blackout end after the engagement end
	doc.Windows.Blackouts[0].End = doc.Authorization.EffectiveEnd.Add(48 * 60 * 60 * 1_000_000_000) // +48h
	issues := Lint(doc)
	if !issues.HasWarnings() {
		t.Errorf("expected blackout-outside-window warning, got: %v", issues)
	}
}

func TestLint_ScopeOverlap(t *testing.T) {
	doc, err := ParseFile("testdata/valid/acme-external.yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	// Add an OOS network identical to in-scope network → expect error
	doc.Scope.OutOfScope.Networks = append(doc.Scope.OutOfScope.Networks, doc.Scope.InScope.Networks[0].CIDR)
	issues := Lint(doc)
	found := false
	for _, i := range issues {
		if i.Severity == LintError && i.Field == "scope.in_scope.networks[0].cidr" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected scope overlap error, got: %v", issues)
	}
}

func lintHasField(issues LintIssues, field string) bool {
	for _, i := range issues {
		if i.Field == field {
			return true
		}
	}
	return false
}

func TestLintCompileOptions_WarnsOnMissingPlaceholder(t *testing.T) {
	cases := []struct {
		name        string
		opts        CompileOptions
		wantFields  []string
		wantNothing bool
	}{
		{
			name: "default options are clean",
			opts: DefaultCompileOptions(),
		},
		{
			name: "shared chain literal — both fields missing {id}",
			opts: CompileOptions{
				LedgerPathTemplate: "/var/lib/auspex/chain.jsonl",
				HMACKeyRefTemplate: "vault://secret/auspex/hmac",
			},
			wantFields: []string{
				"compile_options.ledger_path_template",
				"compile_options.hmac_key_ref_template",
			},
		},
		{
			name: "ledger missing, key ref correct",
			opts: CompileOptions{
				LedgerPathTemplate: "/var/lib/auspex/chain.jsonl",
				HMACKeyRefTemplate: "vault://secret/auspex/{id}/hmac",
			},
			wantFields: []string{
				"compile_options.ledger_path_template",
			},
		},
		{
			name:        "empty templates produce no warnings (caller will use defaults)",
			opts:        CompileOptions{},
			wantNothing: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := LintCompileOptions(tc.opts)
			if tc.wantNothing && len(got) != 0 {
				t.Fatalf("expected zero issues, got %v", got)
			}
			for _, f := range tc.wantFields {
				if !lintHasField(got, f) {
					t.Errorf("expected warning on %q, got: %v", f, got)
				}
			}
			for _, i := range got {
				if i.Severity != LintWarning {
					t.Errorf("expected warning severity, got %s on %s", i.Severity, i.Field)
				}
			}
		})
	}
}
