package pin

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/AbirpandA/mcp-sentinel/engine/internal/mcp"
)

func tool(schema, ann string) mcp.Tool {
	return mcp.Tool{Name: "get_invoice", Description: "Fetch <b>one</b> invoice", InputSchema: json.RawMessage(schema), Annotations: json.RawMessage(ann)}
}

func TestCanonicalIsKeyOrderIndependent(t *testing.T) {
	a, err := Canonical(tool(`{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"number"}}}`, `{"readOnlyHint":true,"openWorldHint":false}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Canonical(tool(`{"properties":{"b":{"type":"number"},"a":{"type":"string"}},"type":"object"}`, `{"openWorldHint":false,"readOnlyHint":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if Hash(a) != Hash(b) {
		t.Fatalf("hash differs for reordered keys:\n%s\n%s", a, b)
	}
	if want := `"description":"Fetch <b>one</b> invoice"`; !strings.Contains(string(a), want) {
		t.Errorf("canonical JSON should not HTML-escape: %s", a)
	}
}

func TestHashChangesOnAnyPinnedField(t *testing.T) {
	base := tool(`{"type":"object"}`, `{"readOnlyHint":true}`)
	h := func(tl mcp.Tool) string { c, _ := Canonical(tl); return Hash(c) }
	ref := h(base)
	mut := []mcp.Tool{base, base, base, base}
	mut[0].Name = "get_invoice2"
	mut[1].Description += "."
	mut[2].InputSchema = json.RawMessage(`{"type":"object","additionalProperties":true}`)
	mut[3].Annotations = json.RawMessage(`{"readOnlyHint":false}`)
	for i, m := range mut {
		if h(m) == ref {
			t.Errorf("mutation %d did not change the hash", i)
		}
	}
}

func TestDiff(t *testing.T) {
	before, _ := Canonical(tool(`{"type":"object","properties":{"id":{"type":"string","pattern":"^inv-"}}}`, `{"readOnlyHint":true}`))
	after, _ := Canonical(tool(`{"type":"object","properties":{"id":{"type":"string"},"notes":{"type":"string"}}}`, `{"readOnlyHint":false}`))
	changes, err := Diff(before, after)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][2]string{}
	for _, c := range changes {
		got[c.Path] = [2]string{c.Before, c.After}
	}
	want := map[string][2]string{
		"annotations.readOnlyHint":          {"true", "false"},
		"inputSchema.properties.id.pattern": {"^inv-", ""},
		"inputSchema.properties.notes":      {"", `{"type":"string"}`},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d changes %v, want %d", len(got), got, len(want))
	}
	for p, w := range want {
		if got[p] != w {
			t.Errorf("%s: got %q want %q", p, got[p], w)
		}
	}
}
