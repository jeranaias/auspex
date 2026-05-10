package llm

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// JSONSchemaToGBNF compiles a JSON Schema into a GBNF (llama.cpp /
// vLLM Guided-Decoding) grammar suitable for constrained-decoding
// at inference time.
//
// Why this exists: rigrun's HTTPClient passes JSONSchema through
// to the rigrun routing layer, which handles constrained decoding
// internally. But auspex also needs to talk to vLLM endpoints
// directly (paired benchmarks against an open-weights model
// without rigrun in front), and OpenAI-compatible servers expect
// a grammar string under `extra_body.guided_grammar` rather than
// a JSON Schema. This compiler bridges that gap.
//
// Scope (deliberate):
//
//	supports:
//	  - object with required + properties
//	  - array with items
//	  - string, integer, number, boolean
//	  - additionalProperties: false (strict object closure)
//
//	does NOT support:
//	  - $ref / $defs / definitions
//	  - oneOf / anyOf / allOf
//	  - enum / const
//	  - format / pattern / minLength / maxLength / minimum / maximum
//	  - tuple-form arrays (items as array)
//
// Sufficient for the Strategist plan schema and most agent
// schemas we ship today. If a future schema needs richer features,
// extend the visitor; do not relax the safety properties.
//
// The output is valid GBNF as accepted by llama.cpp's
// `--grammar-file` and vLLM's `guided_grammar` body field.
//
// Reference: https://github.com/ggerganov/llama.cpp/blob/master/grammars/README.md
func JSONSchemaToGBNF(schema json.RawMessage) (string, error) {
	if len(schema) == 0 {
		return "", errors.New("grammar: empty schema")
	}
	var node schemaNode
	if err := json.Unmarshal(schema, &node); err != nil {
		return "", fmt.Errorf("grammar: parse schema: %w", err)
	}

	c := &compiler{rules: map[string]string{}}
	rootName, err := c.compile(&node)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	// root rule MUST come first by GBNF convention.
	fmt.Fprintf(&b, "root ::= %s\n", rootName)

	// Then primitives (deterministic order).
	primitives := []string{"string", "integer", "number", "boolean", "value", "object_any", "ws"}
	for _, name := range primitives {
		if rule, ok := c.rules[name]; ok {
			fmt.Fprintf(&b, "%s ::= %s\n", name, rule)
			delete(c.rules, name)
		}
	}

	// Then user-defined rules, sorted for stable output.
	keys := make([]string, 0, len(c.rules))
	for k := range c.rules {
		if k == rootName {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, "%s ::= %s\n", k, c.rules[k])
	}
	if rootName != "root" {
		// Already wrote `root ::= <rootName>`; rootName has its own
		// rule body to emit.
		if body, ok := c.rules[rootName]; ok {
			fmt.Fprintf(&b, "%s ::= %s\n", rootName, body)
		}
	}

	return b.String(), nil
}

type schemaNode struct {
	Type                 string                 `json:"type,omitempty"`
	Properties           map[string]*schemaNode `json:"properties,omitempty"`
	Required             []string               `json:"required,omitempty"`
	Items                *schemaNode            `json:"items,omitempty"`
	AdditionalProperties *bool                  `json:"additionalProperties,omitempty"`
}

type compiler struct {
	rules    map[string]string
	objCount int
	arrCount int
}

// compile emits rules for node and returns the rule name that
// matches the node. Primitive types use shared "string", "number",
// etc. rules; objects and arrays get fresh names.
func (c *compiler) compile(n *schemaNode) (string, error) {
	switch n.Type {
	case "string":
		c.ensureString()
		return "string", nil
	case "integer":
		c.ensureInteger()
		return "integer", nil
	case "number":
		c.ensureNumber()
		return "number", nil
	case "boolean":
		c.ensureBoolean()
		return "boolean", nil
	case "object":
		return c.compileObject(n)
	case "array":
		return c.compileArray(n)
	case "":
		// Schema with no type -- accept any value. Useful for
		// "params" fields with arbitrary content.
		c.ensureValueAny()
		return "value", nil
	}
	return "", fmt.Errorf("grammar: unsupported type %q", n.Type)
}

func (c *compiler) compileObject(n *schemaNode) (string, error) {
	if len(n.Properties) == 0 {
		// Free-form object.
		c.ensureObjectAny()
		return "object_any", nil
	}

	c.objCount++
	name := fmt.Sprintf("object%d", c.objCount)
	c.ensureWS()
	c.ensureString()

	// Build property rules.
	required := map[string]bool{}
	for _, r := range n.Required {
		required[r] = true
	}

	// Sort properties for deterministic output, but emit required
	// first in their declared order, then optional keys.
	var allProps []string
	for prop := range n.Properties {
		allProps = append(allProps, prop)
	}
	sort.Strings(allProps)

	var requiredProps, optionalProps []string
	for _, prop := range n.Required {
		if _, ok := n.Properties[prop]; ok {
			requiredProps = append(requiredProps, prop)
		}
	}
	for _, prop := range allProps {
		if !required[prop] {
			optionalProps = append(optionalProps, prop)
		}
	}

	// Emit a rule per property: propN ::= "\"key\"" ws ":" ws <type>
	propRuleNames := map[string]string{}
	for _, prop := range allProps {
		sub := n.Properties[prop]
		typeRule, err := c.compile(sub)
		if err != nil {
			return "", err
		}
		propRuleName := fmt.Sprintf("%s_%s", name, sanitizeIdent(prop))
		c.rules[propRuleName] = fmt.Sprintf(`"\"%s\"" ws ":" ws %s`, prop, typeRule)
		propRuleNames[prop] = propRuleName
	}

	// Compose: object body is required props in order, comma-
	// separated, followed by zero-or-more optional props in any
	// order.
	var bodyParts []string
	for i, p := range requiredProps {
		if i > 0 {
			bodyParts = append(bodyParts, `ws "," ws`)
		}
		bodyParts = append(bodyParts, propRuleNames[p])
	}
	body := strings.Join(bodyParts, " ")

	if len(optionalProps) > 0 {
		var optAlts []string
		for _, p := range optionalProps {
			optAlts = append(optAlts, propRuleNames[p])
		}
		optGroup := fmt.Sprintf(`(ws "," ws (%s))*`, strings.Join(optAlts, " | "))
		if body == "" {
			body = optGroup
		} else {
			body = body + " " + optGroup
		}
	}

	if body == "" {
		c.rules[name] = `"{" ws "}"`
	} else {
		c.rules[name] = fmt.Sprintf(`"{" ws %s ws "}"`, body)
	}
	return name, nil
}

func (c *compiler) compileArray(n *schemaNode) (string, error) {
	c.arrCount++
	name := fmt.Sprintf("array%d", c.arrCount)
	c.ensureWS()

	if n.Items == nil {
		// Free-form array.
		c.ensureValueAny()
		c.rules[name] = `"[" ws (value (ws "," ws value)*)? ws "]"`
		return name, nil
	}

	itemRule, err := c.compile(n.Items)
	if err != nil {
		return "", err
	}
	c.rules[name] = fmt.Sprintf(`"[" ws (%s (ws "," ws %s)*)? ws "]"`, itemRule, itemRule)
	return name, nil
}

func (c *compiler) ensureString() {
	c.rules["string"] = `"\"" ([^"\\] | "\\" .)* "\""`
}

func (c *compiler) ensureInteger() {
	c.rules["integer"] = `"-"? ([0-9] | [1-9] [0-9]+)`
}

func (c *compiler) ensureNumber() {
	c.rules["number"] = `"-"? ([0-9] | [1-9] [0-9]+) ("." [0-9]+)? ([eE] [-+]? [0-9]+)?`
}

func (c *compiler) ensureBoolean() {
	c.rules["boolean"] = `"true" | "false"`
}

func (c *compiler) ensureWS() {
	c.rules["ws"] = `[ \t\n\r]*`
}

// ensureValueAny defines a "value" rule that matches any JSON
// value. Used for free-form fields. Mutually recursive with
// ensureObjectAny via the value <-> object_any reference; we
// guard with idempotency checks so the recursion terminates.
func (c *compiler) ensureValueAny() {
	if _, ok := c.rules["value"]; ok {
		return
	}
	c.ensureString()
	c.ensureNumber()
	c.ensureBoolean()
	c.ensureWS()
	// Pre-emit "value" + "array_any" BEFORE recursing into
	// ensureObjectAny so the idempotency guard there breaks the
	// cycle.
	c.rules["value"] = `string | number | boolean | "null" | object_any | array_any`
	c.rules["array_any"] = `"[" ws (value (ws "," ws value)*)? ws "]"`
	c.ensureObjectAny()
}

// ensureObjectAny defines an "object_any" rule for free-form
// objects (no schema constraint on their keys/values). Mutually
// recursive with ensureValueAny; the idempotency guards on each
// side break the cycle.
func (c *compiler) ensureObjectAny() {
	if _, ok := c.rules["object_any"]; ok {
		return
	}
	c.ensureString()
	c.ensureWS()
	c.rules["object_any"] = `"{" ws (string ws ":" ws value (ws "," ws string ws ":" ws value)*)? ws "}"`
	c.ensureValueAny()
}

// sanitizeIdent makes a string safe to use as part of a GBNF
// identifier. GBNF allows [A-Za-z0-9_-]; we enforce that.
func sanitizeIdent(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			b.WriteRune(r)
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '_' || r == '-':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	return b.String()
}
