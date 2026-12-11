package llm

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestJSONSchemaToGBNF_StringSchema(t *testing.T) {
	schema := json.RawMessage(`{"type": "string"}`)
	out, err := JSONSchemaToGBNF(schema)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"root ::= string",
		`string ::= "\"" ([^"\\] | "\\" .)* "\""`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q\n--- got ---\n%s", want, out)
		}
	}
}

func TestJSONSchemaToGBNF_PrimitiveTypes(t *testing.T) {
	cases := []struct {
		schema  string
		wantHas string
	}{
		{`{"type": "integer"}`, "integer ::="},
		{`{"type": "number"}`, "number ::="},
		{`{"type": "boolean"}`, `boolean ::= "true" | "false"`},
	}
	for _, tc := range cases {
		out, err := JSONSchemaToGBNF(json.RawMessage(tc.schema))
		if err != nil {
			t.Errorf("schema %s: %v", tc.schema, err)
			continue
		}
		if !strings.Contains(out, tc.wantHas) {
			t.Errorf("schema %s output missing %q\n--- got ---\n%s",
				tc.schema, tc.wantHas, out)
		}
	}
}

func TestJSONSchemaToGBNF_StrategistSchema(t *testing.T) {
	// The actual Strategist plan schema. Compiles?
	schema := json.RawMessage(`{
		"type": "object",
		"required": ["steps"],
		"properties": {
			"steps": {
				"type": "array",
				"items": {
					"type": "object",
					"required": ["step_id", "tool", "target", "action", "rationale"],
					"properties": {
						"step_id":   {"type": "string"},
						"tool":      {"type": "string"},
						"target":    {"type": "string"},
						"action":    {"type": "string"},
						"params":    {"type": "object"},
						"rationale": {"type": "string"}
					}
				}
			}
		}
	}`)
	out, err := JSONSchemaToGBNF(schema)
	if err != nil {
		t.Fatalf("Strategist schema: %v", err)
	}

	// Spot-check structural elements; the exact rule numbering is
	// implementation-dependent but the substantive content must
	// be present.
	for _, want := range []string{
		"root ::= object",
		"string ::=",
		"ws ::=",
		`"\"steps\""`,
		`"\"step_id\""`,
		`"\"rationale\""`,
		`"\"params\""`, // optional but still emitted
		"object_any",   // because params has no properties (free-form)
	} {
		if !strings.Contains(out, want) {
			t.Errorf("Strategist grammar missing %q\n--- got ---\n%s", want, out)
		}
	}
}

func TestJSONSchemaToGBNF_RejectsEmpty(t *testing.T) {
	_, err := JSONSchemaToGBNF(nil)
	if err == nil {
		t.Error("expected error on empty schema")
	}
}

func TestJSONSchemaToGBNF_RequiredAndOptionalProps(t *testing.T) {
	schema := json.RawMessage(`{
		"type": "object",
		"required": ["a"],
		"properties": {
			"a": {"type": "string"},
			"b": {"type": "string"}
		}
	}`)
	out, err := JSONSchemaToGBNF(schema)
	if err != nil {
		t.Fatal(err)
	}
	// `a` is required; `b` is optional. Required should appear in
	// the body without a `*` quantifier; optional should be inside
	// `(...)* ` repetition.
	if !strings.Contains(out, `"\"a\""`) {
		t.Errorf("required prop a not in output")
	}
	if !strings.Contains(out, `"\"b\""`) {
		t.Errorf("optional prop b not in output")
	}
	if !strings.Contains(out, "*") {
		t.Errorf("expected optional-prop repetition `*` somewhere\n--- got ---\n%s", out)
	}
}

func TestJSONSchemaToGBNF_FreeFormObject(t *testing.T) {
	schema := json.RawMessage(`{"type": "object"}`)
	out, err := JSONSchemaToGBNF(schema)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "object_any") {
		t.Errorf("free-form object should compile to object_any\n--- got ---\n%s", out)
	}
}

func TestJSONSchemaToGBNF_NestedArrayOfObjects(t *testing.T) {
	schema := json.RawMessage(`{
		"type": "array",
		"items": {
			"type": "object",
			"required": ["id"],
			"properties": {"id": {"type": "string"}}
		}
	}`)
	out, err := JSONSchemaToGBNF(schema)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"\"id\""`) {
		t.Errorf("nested object's id property missing\n--- got ---\n%s", out)
	}
}

func TestJSONSchemaToGBNF_RejectsUnsupportedType(t *testing.T) {
	schema := json.RawMessage(`{"type": "tuple"}`)
	_, err := JSONSchemaToGBNF(schema)
	if err == nil {
		t.Error("expected error on unsupported type")
	}
	if !strings.Contains(err.Error(), "unsupported") {
		t.Errorf("error should mention unsupported: %v", err)
	}
}
