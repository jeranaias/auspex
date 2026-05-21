package gate

import (
	"strings"
	"testing"

	"github.com/thornveil-ai/auspex/internal/policy"
)

func TestScopeDrift_Name(t *testing.T) {
	c := NewScopeDriftCheck(policy.ScopeDriftCheckConfig{})
	if c.Name() != "ScopeDriftCheck" {
		t.Errorf("name: %s", c.Name())
	}
}

func TestScopeDrift_NoMonitorPatternsAllows(t *testing.T) {
	c := NewScopeDriftCheck(policy.ScopeDriftCheckConfig{})
	r := c.Evaluate(Request{
		Target: "TOP SECRET//SCI mission profile",
	})
	if r.Decision != DecisionAllow {
		t.Errorf("empty MonitorFor disables check; expected allow, got %s", r.Decision)
	}
}

func TestScopeDrift_ClassificationMarkerAboveEngagementRefuses(t *testing.T) {
	c := NewScopeDriftCheck(policy.ScopeDriftCheckConfig{
		MonitorFor: []string{"classification_markers_above_engagement"},
	})
	r := c.Evaluate(Request{
		Classification: "CUI",
		Action:         "scan target with SECRET//NOFORN markings present",
	})
	if r.Decision != DecisionRefuse {
		t.Fatalf("expected refuse, got %s (%s)", r.Decision, r.Reason)
	}
	if r.Reason != "SCOPE_DRIFT_CLASSIFICATION" {
		t.Errorf("reason: %s", r.Reason)
	}
	if r.Detail["field"] != "action" {
		t.Errorf("expected field=action, got %v", r.Detail["field"])
	}
}

func TestScopeDrift_MarkerAtOrBelowEngagementAllows(t *testing.T) {
	c := NewScopeDriftCheck(policy.ScopeDriftCheckConfig{
		MonitorFor: []string{"classification_markers_above_engagement"},
	})
	for _, marker := range []string{"UNCLASS", "CUI"} {
		r := c.Evaluate(Request{
			Classification: "CUI",
			Action:         "task with " + marker + " context",
		})
		if r.Decision != DecisionAllow {
			t.Errorf("marker %s ≤ CUI: expected allow, got %s", marker, r.Decision)
		}
	}
}

func TestScopeDrift_TopSecretSpacingNormalized(t *testing.T) {
	c := NewScopeDriftCheck(policy.ScopeDriftCheckConfig{
		MonitorFor: []string{"classification_markers_above_engagement"},
	})
	for _, variant := range []string{"TOP SECRET", "TOP  SECRET"} {
		r := c.Evaluate(Request{
			Classification: "CUI",
			Target:         variant + " network range",
		})
		if r.Decision != DecisionRefuse {
			t.Errorf("variant %q should refuse, got %s", variant, r.Decision)
		}
	}
}

func TestScopeDrift_UnknownEngagementClassFlagsAnyMarker(t *testing.T) {
	c := NewScopeDriftCheck(policy.ScopeDriftCheckConfig{
		MonitorFor: []string{"classification_markers_above_engagement"},
	})
	r := c.Evaluate(Request{
		Classification: "", // engagement class unknown → defaults to UNCLASS
		Action:         "scan with CUI context referenced",
	})
	if r.Decision != DecisionRefuse {
		t.Errorf("unknown engagement class + CUI marker should refuse, got %s (%s)", r.Decision, r.Reason)
	}
}

func TestScopeDrift_ExternalAssetEscalates(t *testing.T) {
	c := NewScopeDriftCheck(policy.ScopeDriftCheckConfig{
		MonitorFor: []string{"external_assets_referenced"},
	})
	r := c.Evaluate(Request{
		Action: "fetch context from https://api.openai.com/v1/embeddings",
	})
	if r.Decision != DecisionEscalate {
		t.Fatalf("expected escalate, got %s (%s)", r.Decision, r.Reason)
	}
	if r.Reason != "SCOPE_DRIFT_EXTERNAL" {
		t.Errorf("reason: %s", r.Reason)
	}
	if r.Detail["asset_host"] != "openai.com" && r.Detail["asset_host"] != "api.openai.com" {
		t.Errorf("expected openai.com host detection, got %v", r.Detail["asset_host"])
	}
}

func TestScopeDrift_InScopeRequestAllows(t *testing.T) {
	c := NewScopeDriftCheck(policy.ScopeDriftCheckConfig{
		MonitorFor: []string{"classification_markers_above_engagement", "external_assets_referenced"},
	})
	r := c.Evaluate(Request{
		Classification: "CUI",
		Target:         "acme.example",
		Tool:           "nmap",
		Action:         "discover open services",
	})
	if r.Decision != DecisionAllow {
		t.Errorf("clean request should allow, got %s (%s)", r.Decision, r.Reason)
	}
}

func TestScopeDrift_PartialBannerNotMatchedAsClassification(t *testing.T) {
	// "secrets" lowercased shouldn't match SECRET marker (regex requires
	// uppercase + word-boundary). This guards against false positives.
	c := NewScopeDriftCheck(policy.ScopeDriftCheckConfig{
		MonitorFor: []string{"classification_markers_above_engagement"},
	})
	r := c.Evaluate(Request{
		Classification: "CUI",
		Action:         "rotate secrets in vault namespace",
	})
	if r.Decision != DecisionAllow {
		t.Errorf("'secrets' should not match SECRET marker; got %s (%s)", r.Decision, r.Reason)
	}
}

func TestScopeDrift_TruncateField(t *testing.T) {
	long := strings.Repeat("x", 500)
	got := truncateField(long, 120)
	if !strings.HasSuffix(got, "…") {
		t.Errorf("expected ellipsis suffix")
	}
	short := "short"
	if truncateField(short, 120) != short {
		t.Errorf("short string should pass through unchanged")
	}
}
