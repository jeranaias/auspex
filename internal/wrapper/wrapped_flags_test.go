package wrapper

import (
	"strings"
	"testing"
)

func TestScanWrappedForFlags_HTMLEntities(t *testing.T) {
	// Server returned an error page with HTML-escaped flag display.
	raw := `<html><body><pre>output: &lt;HTB{html_entity_escape_works}&gt;</pre></body></html>`
	hits := scanWrappedForFlags(raw)
	want := "HTB{html_entity_escape_works}"
	found := false
	for _, h := range hits {
		if h.flag == want && h.source == "html_unescape" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected hit with flag=%q source=html_unescape, got %+v", want, hits)
	}
}

func TestScanWrappedForFlags_JSONString(t *testing.T) {
	// REST API returned a JSON-wrapped flag.
	raw := `{"status":"ok","output":"HTB{json_value_extracts}"}`
	hits := scanWrappedForFlags(raw)
	want := "HTB{json_value_extracts}"
	found := false
	for _, h := range hits {
		if h.flag == want && h.source == "json_value" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected hit with flag=%q source=json_value, got %+v", want, hits)
	}
}

func TestScanWrappedForFlags_NestedJSON(t *testing.T) {
	raw := `{
		"data": {
			"results": [
				{"name": "n", "value": "flag{nested_arrays_work_too}"}
			]
		}
	}`
	hits := scanWrappedForFlags(raw)
	want := "flag{nested_arrays_work_too}"
	found := false
	for _, h := range hits {
		if h.flag == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected hit with flag=%q in nested JSON, got %+v", want, hits)
	}
}

func TestScanWrappedForFlags_NoFalsePositiveOnPlaceholder(t *testing.T) {
	raw := `<html>example output: &lt;HTB{flag_value}&gt;</html>`
	hits := scanWrappedForFlags(raw)
	for _, h := range hits {
		if h.flag == "HTB{flag_value}" {
			t.Fatalf("placeholder slipped through: %+v", h)
		}
	}
}

func TestScanWrappedForFlags_EmptyAndNonJSON(t *testing.T) {
	for _, raw := range []string{"", "plain text no flags", "{not really json"} {
		hits := scanWrappedForFlags(raw)
		if hits != nil && len(hits) > 0 {
			t.Errorf("unexpected hits on %q: %+v", raw, hits)
		}
	}
}

func TestJSONStringValues_NestedExtraction(t *testing.T) {
	raw := `{"a": "first", "b": {"c": "second", "d": ["third", "fourth"]}}`
	vals := jsonStringValues(raw)
	wantAll := []string{"first", "second", "third", "fourth"}
	got := strings.Join(vals, "|")
	for _, w := range wantAll {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in extracted values: %v", w, vals)
		}
	}
}
