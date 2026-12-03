package report

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AbirpandA/mcp-sentinel/engine/internal/model"
)

var update = flag.Bool("update", false, "rewrite golden files in testdata/")

func sampleResult() *model.ScanResult {
	start := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	return &model.ScanResult{
		ID:         "scan-test",
		StartedAt:  start,
		FinishedAt: start.Add(978 * time.Millisecond),
		Target:     model.Target{BaseURL: "http://localhost:4000", MCPURL: "http://localhost:4000/mcp", Policy: "roles.yaml"},
		Score:      70,
		Grade:      "C",
		Roles:      []string{"admin", "user_b"},
		Tools: []model.ToolReport{
			{Name: "get_invoice", SHA256: "29288b3533bdffff", PinnedSHA256: "aaaaaaaaaaaaffff", Status: model.ToolDrift},
			{Name: "whoami", SHA256: "76f7c63d6217ffff", PinnedSHA256: "76f7c63d6217ffff", Status: model.ToolMatch},
		},
		Cells: []model.Cell{
			{RuleID: "rest-invoice", Resource: "GET /api/invoices/{id}", Role: "admin", Expected: "allow", Status: 200, Verdict: model.Pass},
			{RuleID: "rest-invoice", Resource: "GET /api/invoices/{id}", Role: "user_b", Expected: "deny", Status: 200, Verdict: model.Fail},
			{RuleID: "mcp-payroll", Resource: "mcp:export_payroll", Role: "admin", Expected: "allow", Status: 0, Verdict: model.Error},
		},
		Findings: []model.Finding{
			{ID: "AUTHZ-rest-invoice-user_b", Severity: model.High, OwaspMcpID: "MCP07", Role: "user_b", RuleID: "rest-invoice",
				Title: "user_b permitted on GET /api/invoices/{id}", Expected: "deny", Observed: "status 200",
				RemediationSnippet: "line one\nline two"},
			{ID: "DRIFT-get_invoice", Severity: model.Critical, OwaspMcpID: "MCP03", Title: "get_invoice changed",
				Expected: "pinned", Observed: "changed", RemediationSnippet: "re-pin"},
			{ID: "COVERAGE-x", Severity: model.Info, OwaspMcpID: "MCP07", Title: "uncovered", Expected: "-", Observed: "-", RemediationSnippet: "-"},
		},
		OwaspSummary: map[string]int{"MCP07": 1, "MCP03": 1},
	}
}

func checkGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden (run with -update to create): %v", err)
	}
	if got != string(want) {
		t.Errorf("%s mismatch\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
	}
}

func TestPrintGolden(t *testing.T) {
	cases := []struct {
		golden string
		opts   Options
	}{
		{"table.golden.txt", Options{}},
		{"table_details_info.golden.txt", Options{Details: true, ShowInfo: true}},
	}
	for _, tc := range cases {
		t.Run(tc.golden, func(t *testing.T) {
			r := sampleResult()
			SortFindings(r.Findings)
			var buf bytes.Buffer
			Print(&buf, r, tc.opts)
			checkGolden(t, tc.golden, buf.String())
		})
	}
}

func TestPrintNoColorByDefault(t *testing.T) {
	var buf bytes.Buffer
	Print(&buf, sampleResult(), Options{})
	if strings.Contains(buf.String(), "\x1b[") {
		t.Error("ANSI escape codes printed with Color=false")
	}
	buf.Reset()
	Print(&buf, sampleResult(), Options{Color: true})
	if !strings.Contains(buf.String(), "\x1b[") {
		t.Error("no ANSI escape codes printed with Color=true")
	}
}

func TestPrintIncompleteHidesScore(t *testing.T) {
	r := sampleResult()
	r.Grade = "INCOMPLETE"
	r.Errors = []string{"GET /api/me as admin: connection refused"}
	var buf bytes.Buffer
	Print(&buf, r, Options{})
	out := buf.String()
	if strings.Contains(out, "70/100") {
		t.Error("score shown for an INCOMPLETE scan")
	}
	for _, want := range []string{"INCOMPLETE: 1 error(s)", "ERRORS", "connection refused"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q", want)
		}
	}
}

func TestPrintCleanScan(t *testing.T) {
	r := sampleResult()
	r.Findings, r.OwaspSummary, r.Score, r.Grade = nil, nil, 100, "A"
	var buf bytes.Buffer
	Print(&buf, r, Options{})
	out := buf.String()
	for _, want := range []string{"FINDINGS (0)", "No policy violations or integrity issues.", "POSTURE SCORE 100/100 (A)\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q", want)
		}
	}
}

func TestSortFindingsBySeverityThenID(t *testing.T) {
	fs := []model.Finding{
		{ID: "b", Severity: model.Low},
		{ID: "z", Severity: model.Critical},
		{ID: "a", Severity: model.Low},
		{ID: "m", Severity: model.Info},
		{ID: "c", Severity: model.High},
	}
	SortFindings(fs)
	var got []string
	for _, f := range fs {
		got = append(got, f.ID)
	}
	if strings.Join(got, ",") != "z,c,a,b,m" {
		t.Errorf("order = %v, want z,c,a,b,m", got)
	}
}
