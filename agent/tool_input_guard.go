package agent

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// maxToolInputBytes bounds one model-emitted tool-call argument object. Real
// inputs (evidence text, request bodies, sequence steps) stay far below it; the
// cap stops a runaway generation from allocating an unbounded buffer before any
// handler sees it.
const maxToolInputBytes = 4 << 20

// validateToolInput is ARTEX's deterministic check of model output at the tool
// boundary. The SDK harness validates types recursively, but it reads "required"
// and "enum" only in their []any JSON form; ARTEX builds these lists as []string,
// so without this check a tool's advertised contract was not enforced at all.
//
// The rules are deliberately narrow: arguments must be one JSON object, stay
// under the size cap, carry every declared required property, and give a declared
// top-level string enum one of its listed values. Unknown properties stay
// tolerated, exactly as the SDK tolerates them.
func validateToolInput(t actool.CoreTool, raw json.RawMessage) error {
	if len(raw) > maxToolInputBytes {
		return fmt.Errorf("tool arguments are %d bytes, over the %d-byte limit; send the essential fields and keep large evidence in smaller pieces", len(raw), maxToolInputBytes)
	}
	schema := t.InputSchema()
	if schema == nil {
		return nil
	}
	var v any
	if len(raw) == 0 {
		v = map[string]any{}
	} else if err := json.Unmarshal(raw, &v); err != nil {
		return fmt.Errorf("tool arguments are not valid JSON: %v", err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return fmt.Errorf("tool arguments must be a single JSON object, not %s", jsonKind(v))
	}
	props, _ := schema["properties"].(map[string]any)
	for _, name := range requiredNames(schema["required"]) {
		if _, present := m[name]; !present {
			return fmt.Errorf("missing required argument %q; the call was not executed", name)
		}
	}
	for key, val := range m {
		spec, _ := props[key].(map[string]any)
		if spec == nil {
			continue // unknown property — the SDK tolerates these, and so do we
		}
		enum := enumValues(spec["enum"])
		if len(enum) == 0 {
			continue
		}
		s, isString := val.(string)
		if !isString {
			continue // the SDK's type check owns non-string shapes
		}
		if !slices.Contains(enum, s) {
			return fmt.Errorf("argument %q = %q is not valid; use one of: %s", key, s, strings.Join(enum, ", "))
		}
	}
	return nil
}

// requiredNames reads a schema's required list in either JSON form: the SDK
// decodes JSON into []any, while ARTEX's obj() helper stores []string. Both must
// be honoured or the contract silently disappears.
func requiredNames(v any) []string {
	switch list := v.(type) {
	case []string:
		return list
	case []any:
		out := make([]string, 0, len(list))
		for _, e := range list {
			if s, ok := e.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func enumValues(v any) []string {
	switch list := v.(type) {
	case []string:
		return list
	case []any:
		out := make([]string, 0, len(list))
		for _, e := range list {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func jsonKind(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case map[string]any:
		return "an object"
	case []any:
		return "an array"
	case string:
		return "a string"
	case float64:
		return "a number"
	case bool:
		return "a boolean"
	}
	return fmt.Sprintf("%T", v)
}
