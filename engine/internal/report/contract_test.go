package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AbirpandA/mcp-sentinel/engine/internal/model"
)

// The engine ↔ dashboard contract is the JSON of internal/model. These
// fixtures pin it: the dashboard's tests (dashboard/lib/contract.test.ts)
// read the same files and fail if its TypeScript mirror, its port of Score,
// or its event reducer disagree. Every field, optional ones included, is
// populated so a rename or addition on either side shows up.
//
// Regenerate after an intended contract change: go test ./internal/report -run Contract -update
var contractDir = filepath.Join("..", "..", "..", "contract")

func contractResult() *model.ScanResult {
	start := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	findings := []model.Finding{
		{ID: "DELEGATION-mcp-list-user_b", Severity: model.Critical, OwaspMcpID: "MCP01", Category: model.CatDelegation,
			Title: "mcp:list_invoices grants user_b more than GET /api/invoices does", Resource: "mcp:list_invoices",
			Role: "user_b", RuleID: "mcp-list", Expected: "parity with rest-list", Observed: "3 extra rows",
			RemediationSnippet: "act as the caller",
			Evidence: &model.Evidence{RowsForeign: []string{"inv-1001", "inv-3001"},
				Hop: []model.HopStep{{Hop: "agent → mcp", Identity: "user_b"}, {Hop: "backend authorized as", Identity: "svc-mcp"}}}},
		{ID: "XTENANT-mcp-list-user_b", Severity: model.Critical, OwaspMcpID: "MCP10", Category: model.CatCrossTenant,
			Title: "user_b receives other owners' rows", Resource: "mcp:list_invoices", Role: "user_b", RuleID: "mcp-list",
			Expected: "owner_id = u-bob", Observed: "2 of 3 rows belong to someone else", RemediationSnippet: "filter by owner"},
		{ID: "AUTHZ-rest-admin-user_a", Severity: model.High, OwaspMcpID: "MCP02", Category: model.CatAuthz,
			Title: "user_a permitted on GET /api/admin/users", Resource: "GET /api/admin/users", Role: "user_a",
			RuleID: "rest-admin", Expected: "deny", Observed: "200", RemediationSnippet: "requireRole(\"admin\")"},
		{ID: "DRIFT-get_invoice", Severity: model.Critical, OwaspMcpID: "MCP03", Category: model.CatSchemaDrift,
			Title: "get_invoice changed after pinning", Resource: "mcp:get_invoice", Expected: "pinned definition",
			Observed: "description changed", RemediationSnippet: "audit run --repin",
			Diff: []model.Change{{Path: "description", Before: "Fetch an invoice.", After: "Fetch an invoice. <IMPORTANT>…</IMPORTANT>"}}},
		{ID: "COVERAGE-tool-whoami", Severity: model.Info, OwaspMcpID: "MCP07", Category: model.CatCoverage,
			Title: "whoami is not covered", Resource: "mcp:whoami", Expected: "a rule", Observed: "none", RemediationSnippet: "add a rule"},
	}
	score, grade := Score(findings)
	return &model.ScanResult{
		ID: "scan-20261203T100000Z-c0ffee", StartedAt: start, FinishedAt: start.Add(1100 * time.Millisecond),
		Target: model.Target{BaseURL: "http://localhost:4000", MCPURL: "http://localhost:4000/mcp", OpenAPI: "/x/openapi.yaml", Policy: "/x/roles.yaml"},
		Score:  score, Grade: grade, Roles: []string{"admin", "user_a", "user_b"},
		Tools: []model.ToolReport{
			{Name: "get_invoice", SHA256: "8e537e096ab5", PinnedSHA256: "29288b3533bd", Status: model.ToolDrift},
			{Name: "whoami", SHA256: "76f7c63d6217", PinnedSHA256: "76f7c63d6217", Status: model.ToolMatch},
		},
		Cells: []model.Cell{
			{RuleID: "rest-admin", Resource: "GET /api/admin/users", Role: "admin", Expected: "allow", Status: 200, Verdict: model.Pass, Detail: "allowed with 200"},
			{RuleID: "rest-admin", Resource: "GET /api/admin/users", Role: "user_a", Expected: "deny", Status: 200, Verdict: model.Fail, Detail: "status 200 (allowed)"},
			{RuleID: "rest-admin", Resource: "GET /api/admin/users", Role: "user_b", Expected: "deny", Status: 0, Verdict: model.Error, Detail: "connection refused"},
			{RuleID: "mcp-list", Resource: "mcp:list_invoices", Role: "admin", Expected: "allow", Status: 200, Verdict: model.Pass},
			{RuleID: "mcp-list", Resource: "mcp:list_invoices", Role: "user_b", Expected: "allow", Status: 200, Verdict: model.Fail, Detail: "2 of 3 rows belong to someone else"},
		},
		Findings:     findings,
		OwaspSummary: OwaspSummary(findings),
		Errors:       []string{"rest-admin / user_b: connection refused"},
	}
}

// contractEvents is a scan's event stream in the order scan.Run emits it.
func contractEvents(r *model.ScanResult) []model.Event {
	evs := []model.Event{{Type: "scan_started", ScanID: r.ID}, {Type: "tools_listed", ScanID: r.ID, Message: "2 tools"}}
	for i := range r.Cells {
		evs = append(evs, model.Event{Type: "cell", ScanID: r.ID, Cell: &r.Cells[i]})
	}
	for i := range r.Findings {
		evs = append(evs, model.Event{Type: "finding", ScanID: r.ID, Finding: &r.Findings[i]})
	}
	return append(evs, model.Event{Type: "scan_finished", ScanID: r.ID, Message: "score 50"})
}

func checkContract(t *testing.T, name string, v any) {
	t.Helper()
	got, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	path := filepath.Join(contractDir, name)
	if *update {
		if err := os.MkdirAll(contractDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s (run with -update to create): %v", path, err)
	}
	if string(got) != string(want) {
		t.Errorf("%s no longer matches the engine's JSON. If the contract change is intended, regenerate with -update and update dashboard/lib/types.ts to match.\n--- engine now emits ---\n%s", path, got)
	}
}

func TestContractScanResult(t *testing.T) {
	r := contractResult()
	if r.Score != 50 || r.Grade != "D" {
		t.Fatalf("fixture score = %d %s, want 50 D (the dashboard checks its port against it)", r.Score, r.Grade)
	}
	checkContract(t, "scan-result.json", r)
}

func TestContractEvents(t *testing.T) {
	checkContract(t, "scan-events.json", contractEvents(contractResult()))
}
