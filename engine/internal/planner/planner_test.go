package planner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AbirpandA/mcp-sentinel/engine/internal/mcp"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/model"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/openapi"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/policy"
)

const testPolicy = `
version: 1
roles:
  admin:           { auth: { type: bearer, token: a } }
  user_a:          { auth: { type: bearer, token: b } }
  unauthenticated: { auth: { type: none } }
rules:
  - id: rest-me
    resource: { kind: rest, method: GET, path: /api/me }
    expect: { admin: allow, user_a: allow, unauthenticated: deny }
  - id: rest-shadow
    resource: { kind: rest, method: GET, path: /api/shadow }
    expect: { admin: allow, user_a: deny, unauthenticated: deny }
  - id: rest-delete
    resource: { kind: rest, method: DELETE, path: /api/me }
    expect: { admin: allow, user_a: deny, unauthenticated: deny }
  - id: rest-delete-unsafe
    resource: { kind: rest, method: POST, path: /api/reset }
    expect: { admin: allow, user_a: deny, unauthenticated: deny }
    unsafe: true
  - id: mcp-whoami
    resource: { kind: mcp_tool, name: whoami }
    expect: { admin: allow, user_a: allow, unauthenticated: deny }
  - id: mcp-ghost
    resource: { kind: mcp_tool, name: ghost_tool }
    expect: { admin: allow, user_a: deny, unauthenticated: deny }
`

func loadPolicy(t *testing.T) *policy.Policy {
	t.Helper()
	path := filepath.Join(t.TempDir(), "roles.yaml")
	if err := os.WriteFile(path, []byte(testPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := policy.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func testOps() []openapi.Operation {
	return []openapi.Operation{
		{Method: "GET", Path: "/api/me", OperationID: "getMe", RequiredRole: "user"},
		{Method: "POST", Path: "/api/reset", OperationID: "reset", RequiredRole: "admin"},
		{Method: "GET", Path: "/health", OperationID: "getHealth", RequiredRole: "public"},
		{Method: "GET", Path: "/api/admin/users", OperationID: "adminUsers", RequiredRole: "admin"},
		{Method: "GET", Path: "/api/invoices/{id}", OperationID: "getInvoice", RequiredRole: "user",
			Params: []openapi.Param{{Name: "id", In: "path", Required: true, Example: "inv-1"}}},
		{Method: "GET", Path: "/api/orders/{id}", OperationID: "getOrder", RequiredRole: "user",
			Params: []openapi.Param{{Name: "id", In: "path", Required: true}}}, // no example
		{Method: "GET", Path: "/api/owned", OperationID: "owned", RequiredRole: "owner-or-admin"},
		{Method: "POST", Path: "/api/write", OperationID: "write", RequiredRole: "user"},
		{Method: "GET", Path: "/debug/state", OperationID: "debugState", RequiredRole: "public", Skip: true},
	}
}

func testTools() []mcp.Tool {
	return []mcp.Tool{{Name: "whoami", Annotations: []byte(`{"readOnlyHint":true}`)}, {Name: "list_employees"}}
}

func ruleIDs(rs []policy.Rule) []string {
	ids := make([]string, len(rs))
	for i, r := range rs {
		ids[i] = r.ID
	}
	return ids
}

func findingByID(fs []model.Finding, id string) (model.Finding, bool) {
	for _, f := range fs {
		if f.ID == id {
			return f, true
		}
	}
	return model.Finding{}, false
}

func TestBuildRuleOrderAndSelection(t *testing.T) {
	plan, err := Build(loadPolicy(t), testOps(), testTools(), true)
	if err != nil {
		t.Fatal(err)
	}
	// Explicit rules first in file order (minus skipped ones), then generated
	// rules in spec order. Covered, skipped, non-GET, exampleless and
	// owner-or-admin operations generate nothing.
	want := "rest-me,rest-shadow,rest-delete-unsafe,mcp-whoami,auto-getHealth,auto-adminUsers,auto-getInvoice"
	if got := strings.Join(ruleIDs(plan.Rules), ","); got != want {
		t.Errorf("rules = %s\nwant    %s", got, want)
	}
}

func TestBuildSkipsUnsafeRESTWithoutFlag(t *testing.T) {
	plan, err := Build(loadPolicy(t), testOps(), testTools(), true)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Skipped) != 1 || !strings.Contains(plan.Skipped[0], "rule rest-delete: DELETE is not a safe method") {
		t.Errorf("skipped = %q", plan.Skipped)
	}
}

func TestBuildGeneratedExpectations(t *testing.T) {
	plan, err := Build(loadPolicy(t), testOps(), testTools(), true)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]policy.Rule{}
	for _, r := range plan.Rules {
		byID[r.ID] = r
	}
	cases := []struct {
		id, sev, owasp string
		expect         map[string]string
	}{
		{"auto-getHealth", "low", "MCP07", map[string]string{"admin": "allow", "user_a": "allow", "unauthenticated": "allow"}},
		{"auto-adminUsers", "high", "MCP02", map[string]string{"admin": "allow", "user_a": "deny", "unauthenticated": "deny"}},
		{"auto-getInvoice", "medium", "MCP07", map[string]string{"admin": "allow", "user_a": "allow", "unauthenticated": "deny"}},
	}
	for _, tc := range cases {
		r, ok := byID[tc.id]
		if !ok {
			t.Errorf("%s not generated", tc.id)
			continue
		}
		if !r.Generated || string(r.Severity) != tc.sev || r.OwaspMcpID != tc.owasp {
			t.Errorf("%s: generated=%v severity=%s owasp=%s", tc.id, r.Generated, r.Severity, r.OwaspMcpID)
		}
		for role, want := range tc.expect {
			if r.Expect[role] != want {
				t.Errorf("%s: expect[%s] = %s, want %s", tc.id, role, r.Expect[role], want)
			}
		}
	}
	if got := byID["auto-getInvoice"].Params["id"]; got != "inv-1" {
		t.Errorf("auto-getInvoice params id = %q, want example inv-1", got)
	}
}

func TestBuildCoverageFindings(t *testing.T) {
	plan, err := Build(loadPolicy(t), testOps(), testTools(), true)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		id  string
		sev model.Severity
	}{
		{"COVERAGE-undocumented-rest-shadow", model.Low},
		{"COVERAGE-missing-tool-mcp-ghost", model.Medium},
		{"COVERAGE-op-getOrder", model.Info},
		{"COVERAGE-op-owned", model.Info},
		{"COVERAGE-op-write", model.Info},
		{"COVERAGE-tool-list_employees", model.Info},
	}
	for _, tc := range cases {
		f, ok := findingByID(plan.Findings, tc.id)
		if !ok {
			t.Errorf("missing finding %s", tc.id)
			continue
		}
		if f.Severity != tc.sev || f.Category != model.CatCoverage {
			t.Errorf("%s: severity=%s category=%s", tc.id, f.Severity, f.Category)
		}
		if f.Expected == "" || f.Observed == "" || f.RemediationSnippet == "" || f.OwaspMcpID == "" {
			t.Errorf("%s: required field empty: %+v", tc.id, f)
		}
	}
	if len(plan.Findings) != len(cases) {
		t.Errorf("got %d findings, want %d: %v", len(plan.Findings), len(cases), plan.Findings)
	}
	for _, id := range []string{"COVERAGE-op-debugState", "COVERAGE-tool-whoami", "COVERAGE-op-reset"} {
		if _, ok := findingByID(plan.Findings, id); ok {
			t.Errorf("unexpected finding %s", id)
		}
	}
}

func TestBuildWithoutMCPOrSpec(t *testing.T) {
	plan, err := Build(loadPolicy(t), nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ruleIDs(plan.Rules), ","); got != "rest-me,rest-shadow,rest-delete-unsafe" {
		t.Errorf("rules = %s", got)
	}
	var mcpSkips int
	for _, s := range plan.Skipped {
		if strings.Contains(s, "no MCP target configured") {
			mcpSkips++
		}
	}
	if mcpSkips != 2 {
		t.Errorf("want 2 MCP skips, got %q", plan.Skipped)
	}
	if len(plan.Findings) != 0 {
		t.Errorf("no spec and no tools should give no coverage findings, got %v", plan.Findings)
	}
}

func TestBuildGatesMCPToolsThatMayChangeState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "roles.yaml")
	body := `
roles:
  admin: { auth: { type: bearer, token: a } }
rules:
  - { id: ro,           resource: { kind: mcp_tool, name: read_only },   expect: { admin: allow } }
  - { id: destructive,  resource: { kind: mcp_tool, name: destructive }, expect: { admin: allow } }
  - { id: writer,       resource: { kind: mcp_tool, name: writer },      expect: { admin: allow } }
  - { id: unannotated,  resource: { kind: mcp_tool, name: unannotated }, expect: { admin: allow } }
  - { id: destructive-ok, resource: { kind: mcp_tool, name: destructive }, expect: { admin: allow }, unsafe: true }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := policy.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	tools := []mcp.Tool{
		{Name: "read_only", Annotations: []byte(`{"readOnlyHint":true}`)},
		{Name: "destructive", Annotations: []byte(`{"readOnlyHint":false,"destructiveHint":true}`)},
		{Name: "writer", Annotations: []byte(`{"readOnlyHint":false,"destructiveHint":false}`)},
		{Name: "unannotated"}, // MCP spec defaults: readOnlyHint=false, destructiveHint=true
	}
	plan, err := Build(p, nil, tools, true)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ruleIDs(plan.Rules), ","); got != "ro,destructive-ok" {
		t.Errorf("rules = %s, want ro,destructive-ok", got)
	}
	for _, id := range []string{"destructive", "writer", "unannotated"} {
		f, ok := findingByID(plan.Findings, "COVERAGE-unsafe-tool-"+id)
		if !ok {
			t.Errorf("missing info note for gated rule %s", id)
			continue
		}
		if f.Severity != model.Info || !strings.Contains(f.Observed, "unsafe: true") {
			t.Errorf("%s: %+v", id, f)
		}
		var skipped bool
		for _, s := range plan.Skipped {
			skipped = skipped || strings.HasPrefix(s, "rule "+id+":")
		}
		if !skipped {
			t.Errorf("rule %s not listed in Skipped: %q", id, plan.Skipped)
		}
	}
	// A gated rule still counts as covering its tool: no "uncovered tool" note.
	for _, name := range []string{"destructive", "writer", "unannotated"} {
		if _, ok := findingByID(plan.Findings, "COVERAGE-tool-"+name); ok {
			t.Errorf("tool %s reported as uncovered", name)
		}
	}
}
