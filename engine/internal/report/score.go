package report

import "github.com/AbirpandA/mcp-sentinel/engine/internal/model"

var weights = map[model.Severity]int{
	model.Critical: 20,
	model.High:     10,
	model.Medium:   5,
	model.Low:      2,
	model.Info:     0,
}

// Score returns a 0-100 posture score and letter grade. Each affected
// resource (rule or tool) deducts once, at its worst severity, so one broken
// endpoint failing for three roles counts as one problem, not three.
func Score(findings []model.Finding) (int, string) {
	worst := map[string]model.Severity{}
	for _, f := range findings {
		key := f.RuleID
		if key == "" {
			key = f.Category + "|" + f.Resource
		}
		if cur, ok := worst[key]; !ok || f.Severity.Rank() > cur.Rank() {
			worst[key] = f.Severity
		}
	}
	score := 100
	for _, s := range worst {
		score -= weights[s]
	}
	if score < 0 {
		score = 0
	}
	return score, grade(score)
}

func grade(s int) string {
	switch {
	case s >= 90:
		return "A"
	case s >= 80:
		return "B"
	case s >= 70:
		return "C"
	case s >= 50:
		return "D"
	}
	return "F"
}

// OwaspSummary counts non-info findings per OWASP MCP category.
func OwaspSummary(findings []model.Finding) map[string]int {
	out := map[string]int{}
	for _, f := range findings {
		if f.Severity != model.Info {
			out[f.OwaspMcpID]++
		}
	}
	return out
}
