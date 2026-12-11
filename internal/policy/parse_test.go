package policy

import (
	"strings"
	"testing"
)

func TestParseFile_Valid(t *testing.T) {
	doc, err := ParseFile("testdata/valid/acme-external.yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if doc.SchemaVersion != 1 {
		t.Errorf("schema_version: got %d, want 1", doc.SchemaVersion)
	}
	if doc.Engagement.ID != "eng-2026-0517-acme" {
		t.Errorf("engagement.id: got %q, want eng-2026-0517-acme", doc.Engagement.ID)
	}
	if doc.Engagement.EngagementClass != ClassExternalPentest {
		t.Errorf("engagement_class: got %q, want external_pentest", doc.Engagement.EngagementClass)
	}
	if len(doc.Scope.InScope.Networks) != 2 {
		t.Errorf("in_scope.networks: got %d, want 2", len(doc.Scope.InScope.Networks))
	}
	if doc.Authorization.AuthorizingOfficial.Email != "jdoe@acme.example" {
		t.Errorf("ao.email: got %q", doc.Authorization.AuthorizingOfficial.Email)
	}
	if !doc.Reproducibility.CustomerOwnsEvidence {
		t.Error("customer_owns_evidence: expected true")
	}
}

func TestParseBytes_StrictMode_RejectsUnknownFields(t *testing.T) {
	doc := []byte(`
schema_version: 1
engagement:
  id: eng-2026-0517-acme
  name: x
  customer: y
  engagement_class: external_pentest
  bogus_field: should_fail
authorization:
  sow_document: x
  sow_hash: sha256:abc
  auth_letter: x
  auth_letter_hash: sha256:def
  authorizing_official:
    name: a
    title: b
    email: c@d.example
  effective_start: 2026-05-20T08:00:00Z
  effective_end: 2026-05-30T08:00:00Z
scope:
  in_scope:
    networks: [{cidr: 10.0.0.0/24}]
test_categories:
  recon_passive: {allowed: true}
  recon_active: {allowed: false}
  vuln_scan: {allowed: false}
  exploitation: {allowed: false}
  post_exploitation: {allowed: false}
  destructive: {allowed: false}
windows:
  test_hours: {timezone: UTC, days: [Mon], hours: {start: "08:00", end: "20:00"}}
classification:
  engagement_classification: UNCLASS
  customer_data_classification: UNCLASS
  permissible_inference_tiers: [tier_c_shared]
rate_budgets: {total_packets_per_minute: 100, per_target_packets_per_minute: 10, concurrent_active_targets: 1}
opsec: {human_visible_alerts: true}
contacts:
  emergency: [{name: a, email: a@b.example, hours: 24x7}]
  primary_poc: {name: a, email: a@b.example}
reporting:
  format: [json]
reproducibility:
  retain_evidence_until: 2027-01-01T00:00:00Z
`)
	_, err := Parse(strings.NewReader(string(doc)))
	if err == nil {
		t.Fatal("expected error on unknown field, got nil")
	}
	if !strings.Contains(err.Error(), "bogus_field") {
		t.Errorf("error should mention bogus_field, got: %v", err)
	}
}

func TestParseBytes_EmptyDoc(t *testing.T) {
	_, err := Parse(strings.NewReader(""))
	if err == nil {
		t.Fatal("expected error on empty doc, got nil")
	}
}
