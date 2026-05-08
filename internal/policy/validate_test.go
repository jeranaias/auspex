package policy

import (
	"strings"
	"testing"
)

func TestValidate_ValidExample(t *testing.T) {
	doc, err := ParseFile("testdata/valid/acme-external.yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	errs := Validate(doc)
	if errs.HasErrors() {
		t.Fatalf("unexpected validation errors:\n%s", errs.Error())
	}
}

func TestValidate_MissingID(t *testing.T) {
	doc, err := ParseFile("testdata/invalid/missing-id.yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	errs := Validate(doc)
	if !errs.HasErrors() {
		t.Fatal("expected validation errors for missing engagement.id")
	}
	if !containsField(errs, "engagement.id") {
		t.Errorf("expected error on engagement.id, got: %s", errs.Error())
	}
}

func TestValidate_NilDoc(t *testing.T) {
	errs := Validate(nil)
	if !errs.HasErrors() {
		t.Fatal("expected error on nil doc")
	}
}

func TestValidate_EngagementClassEnum(t *testing.T) {
	doc, err := ParseFile("testdata/valid/acme-external.yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	doc.Engagement.EngagementClass = "not_a_real_class"
	errs := Validate(doc)
	if !containsField(errs, "engagement.engagement_class") {
		t.Errorf("expected enum error, got: %s", errs.Error())
	}
}

func TestValidate_RiskTierEnum(t *testing.T) {
	doc, err := ParseFile("testdata/valid/acme-external.yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	doc.TestCategories.ReconActive.MaxRiskTier = "T9"
	errs := Validate(doc)
	if !containsField(errs, "test_categories.recon_active.max_risk_tier") {
		t.Errorf("expected risk tier error, got: %s", errs.Error())
	}
}

func TestValidate_HITLApproversRequired(t *testing.T) {
	doc, err := ParseFile("testdata/valid/acme-external.yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	doc.TestCategories.Exploitation.HITLApprovers = nil
	errs := Validate(doc)
	if !containsField(errs, "test_categories.exploitation.hitl_approvers") {
		t.Errorf("expected hitl_approvers error, got: %s", errs.Error())
	}
}

func TestValidate_BadCIDR(t *testing.T) {
	doc, err := ParseFile("testdata/valid/acme-external.yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	doc.Scope.InScope.Networks[0].CIDR = "not-a-cidr"
	errs := Validate(doc)
	if !containsField(errs, "scope.in_scope.networks[0].cidr") {
		t.Errorf("expected CIDR error, got: %s", errs.Error())
	}
}

func TestValidate_BadEmail(t *testing.T) {
	doc, err := ParseFile("testdata/valid/acme-external.yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	doc.Authorization.AuthorizingOfficial.Email = "not-an-email"
	errs := Validate(doc)
	if !containsField(errs, "authorization.authorizing_official.email") {
		t.Errorf("expected email error, got: %s", errs.Error())
	}
}

func TestValidate_BadTimezone(t *testing.T) {
	doc, err := ParseFile("testdata/valid/acme-external.yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	doc.Windows.TestHours.Timezone = "Mars/Olympus_Mons"
	errs := Validate(doc)
	if !containsField(errs, "windows.test_hours.timezone") {
		t.Errorf("expected timezone error, got: %s", errs.Error())
	}
}

func TestValidate_BadHHMM(t *testing.T) {
	doc, err := ParseFile("testdata/valid/acme-external.yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	doc.Windows.TestHours.Hours.Start = "25:99"
	errs := Validate(doc)
	if !containsField(errs, "windows.test_hours.hours.start") {
		t.Errorf("expected HH:MM error, got: %s", errs.Error())
	}
}

func TestValidate_EmptyScope(t *testing.T) {
	doc, err := ParseFile("testdata/valid/acme-external.yaml")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	doc.Scope.InScope = InScope{}
	errs := Validate(doc)
	if !containsField(errs, "scope.in_scope") {
		t.Errorf("expected empty scope error, got: %s", errs.Error())
	}
}

func TestValidationErrors_Format(t *testing.T) {
	errs := ValidationErrors{
		{Field: "a.b", Message: "fail one"},
		{Field: "c.d", Message: "fail two"},
	}
	got := errs.Error()
	if !strings.Contains(got, "fail one") || !strings.Contains(got, "fail two") {
		t.Errorf("Error() output missing one of the messages: %s", got)
	}
}

func containsField(errs ValidationErrors, field string) bool {
	for _, e := range errs {
		if e.Field == field {
			return true
		}
	}
	return false
}
