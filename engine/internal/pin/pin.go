// Package pin computes canonical, order-independent SHA-256 fingerprints of
// MCP tool definitions and diffs two pinned definitions.
package pin

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"sort"

	"github.com/AbirpandA/mcp-sentinel/engine/internal/mcp"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/model"
)

// Canonical serializes the pinned fields of a tool (name, description,
// inputSchema, annotations) as JSON with sorted keys and no HTML escaping, so
// semantically identical definitions always hash the same.
func Canonical(t mcp.Tool) ([]byte, error) {
	doc := map[string]any{"name": t.Name, "description": t.Description}
	for key, raw := range map[string]json.RawMessage{"inputSchema": t.InputSchema, "annotations": t.Annotations} {
		var v any
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &v); err != nil {
				return nil, err
			}
		}
		doc[key] = v
	}
	return encode(doc)
}

// encode marshals with sorted map keys (encoding/json's behaviour for maps).
func encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

func Hash(canonical []byte) string {
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}

// Diff returns field-level changes from the pinned to the live canonical JSON.
// Objects are compared recursively; arrays and scalars as whole values.
func Diff(pinned, live []byte) ([]model.Change, error) {
	var a, b any
	if err := json.Unmarshal(pinned, &a); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(live, &b); err != nil {
		return nil, err
	}
	var out []model.Change
	diff("", a, b, &out)
	return out, nil
}

func diff(path string, a, b any, out *[]model.Change) {
	am, aok := a.(map[string]any)
	bm, bok := b.(map[string]any)
	if aok && bok {
		keys := map[string]bool{}
		for k := range am {
			keys[k] = true
		}
		for k := range bm {
			keys[k] = true
		}
		sorted := make([]string, 0, len(keys))
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		for _, k := range sorted {
			p := k
			if path != "" {
				p = path + "." + k
			}
			av, ain := am[k]
			bv, bin := bm[k]
			switch {
			case !ain:
				*out = append(*out, model.Change{Path: p, After: render(bv)})
			case !bin:
				*out = append(*out, model.Change{Path: p, Before: render(av)})
			default:
				diff(p, av, bv, out)
			}
		}
		return
	}
	if !reflect.DeepEqual(a, b) {
		*out = append(*out, model.Change{Path: path, Before: render(a), After: render(b)})
	}
}

func render(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	if v == nil {
		return "null"
	}
	b, err := encode(v)
	if err != nil {
		return "<unrenderable>"
	}
	return string(b)
}
