package report

import (
	"testing"

	"github.com/AbirpandA/mcp-sentinel/engine/internal/model"
)

func TestScoreDeductsOncePerResource(t *testing.T) {
	fs := []model.Finding{
		{RuleID: "r1", Severity: model.High, OwaspMcpID: "MCP02"},
		{RuleID: "r1", Severity: model.Critical, OwaspMcpID: "MCP02"}, // same rule: worst wins
		{RuleID: "r2", Severity: model.Medium, OwaspMcpID: "MCP07"},
		{Category: model.CatCoverage, Resource: "x", Severity: model.Info, OwaspMcpID: "MCP07"},
	}
	score, grade := Score(fs)
	if score != 75 || grade != "C" {
		t.Errorf("score = %d %s, want 75 C", score, grade)
	}
	sum := OwaspSummary(fs)
	if sum["MCP02"] != 2 || sum["MCP07"] != 1 {
		t.Errorf("summary = %v (info must be excluded)", sum)
	}
	if s, g := Score(nil); s != 100 || g != "A" {
		t.Errorf("clean scan = %d %s", s, g)
	}
}
