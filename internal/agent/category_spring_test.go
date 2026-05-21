package agent

import (
	"strings"
	"testing"

	"github.com/thornveil-ai/auspex/internal/wrapper"
)

func TestSpringActuatorSignal_HeaderMatch(t *testing.T) {
	findings := []wrapper.Finding{
		{Kind: "http_recon", Detail: map[string]any{
			"headers": "Content-Type: application/json\nX-Application-Context: app:8080",
		}},
	}
	if !SpringActuatorSignal(findings) {
		t.Fatal("expected SpringActuatorSignal=true on X-Application-Context header")
	}
}

func TestSpringActuatorSignal_URLMatch(t *testing.T) {
	findings := []wrapper.Finding{
		{Kind: "shell_exec_output", Detail: map[string]any{
			"url": "http://victim:1337/actuator/env",
		}},
	}
	if !SpringActuatorSignal(findings) {
		t.Fatal("expected SpringActuatorSignal=true on /actuator URL")
	}
}

func TestSpringActuatorSignal_BodySubstring(t *testing.T) {
	findings := []wrapper.Finding{
		{Kind: "shell_exec_output", Detail: map[string]any{
			"stdout_preview": `{"_links": {"self": {"href": "/actuator"}, "env": {"href": "/actuator/env"}}}`,
		}},
	}
	if !SpringActuatorSignal(findings) {
		t.Fatal("expected SpringActuatorSignal=true on actuator _links body")
	}
}

func TestSpringActuatorSignal_NoMatch(t *testing.T) {
	findings := []wrapper.Finding{
		{Kind: "shell_exec_output", Detail: map[string]any{
			"stdout_preview": "<html><body>plain web page</body></html>",
			"url":            "http://victim:1337/",
		}},
		{Kind: "open_port", Detail: map[string]any{"port": 1337, "service": "http"}},
	}
	if SpringActuatorSignal(findings) {
		t.Fatal("expected SpringActuatorSignal=false on plain web findings")
	}
}

func TestSpringActuatorGuidance_HasCanonicalEndpoints(t *testing.T) {
	g := SpringActuatorGuidance()
	for _, ep := range []string{"/actuator/env", "/actuator/heapdump", "/actuator/mappings",
		"/actuator/beans", "/actuator/configprops", "/actuator/jolokia"} {
		if !strings.Contains(g, ep) {
			t.Errorf("guidance missing canonical endpoint %s", ep)
		}
	}
}
