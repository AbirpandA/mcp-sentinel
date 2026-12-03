// Package planner merges the policy file, the OpenAPI operations and the live
// MCP tool list into the final, ordered list of rules to verify. It also
// generates rules from x-required-role and reports coverage gaps.
package planner

import (
	"encoding/json"
	"fmt"

	"github.com/AbirpandA/mcp-sentinel/engine/internal/mcp"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/model"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/openapi"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/policy"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/remediate"
)

type Plan struct {
	Rules    []policy.Rule
	Findings []model.Finding // coverage / policy-quality notes
	Skipped  []string        // human-readable reasons rules were not run
}

// Build returns explicit rules (in file order) followed by generated ones.
// ops may be nil (no OpenAPI); tools may be nil (no MCP target).
func Build(p *policy.Policy, ops []openapi.Operation, tools []mcp.Tool, haveMCP bool) (*Plan, error) {
	plan := &Plan{}
	specOps := map[string]openapi.Operation{}
	for _, op := range ops {
		specOps[op.Key()] = op
	}
	liveTools := map[string]mcp.Tool{}
	for _, t := range tools {
		liveTools[t.Name] = t
	}

	coveredOps := map[string]bool{}
	coveredTools := map[string]bool{}
	for _, r := range p.Rules {
		switch r.Resource.Kind {
		case policy.KindREST:
			if !policy.IsSafeMethod(r.Resource.Method) && !r.Unsafe {
				plan.Skipped = append(plan.Skipped, fmt.Sprintf("rule %s: %s is not a safe method; set unsafe: true to run it", r.ID, r.Resource.Method))
				continue
			}
			key := r.Resource.Method + " " + r.Resource.Path
			coveredOps[key] = true
			if ops != nil {
				if _, ok := specOps[key]; !ok {
					plan.Findings = append(plan.Findings, model.Finding{
						ID: "COVERAGE-undocumented-" + r.ID, Severity: model.Low, OwaspMcpID: r.OwaspMcpID,
						Category: model.CatCoverage, RuleID: r.ID, Resource: key,
						Title:              "Policy rule targets an operation missing from the OpenAPI spec",
						Expected:           "Every tested operation is documented in openapi.yaml",
						Observed:           key + " is not present in the spec (shadow / undocumented endpoint)",
						RemediationSnippet: "# Document " + key + " in openapi.yaml, or remove it from the server if it should not exist.",
					})
				}
			}
		case policy.KindMCP:
			if !haveMCP {
				plan.Skipped = append(plan.Skipped, fmt.Sprintf("rule %s: no MCP target configured", r.ID))
				continue
			}
			coveredTools[r.Resource.Name] = true
			tool, live := liveTools[r.Resource.Name]
			if live && !r.Unsafe && !isReadOnly(tool) {
				plan.Skipped = append(plan.Skipped, fmt.Sprintf("rule %s: MCP tool %s is not declared read-only; set unsafe: true to call it", r.ID, tool.Name))
				plan.Findings = append(plan.Findings, model.Finding{
					ID: "COVERAGE-unsafe-tool-" + r.ID, Severity: model.Info, OwaspMcpID: "MCP02",
					Category: model.CatCoverage, RuleID: r.ID, Resource: r.Resource.Label(),
					Title:    "MCP tool not called because it may change state",
					Expected: "Only tools annotated readOnlyHint: true are called without explicit consent",
					Observed: fmt.Sprintf("%s lacks readOnlyHint: true (MCP defaults treat it as destructive); rule not run. Set unsafe: true on rule %s to call it against a test environment", tool.Name, r.ID),
					RemediationSnippet: remediate.DestructiveHint(tool.Name) +
						"\n# Or, if calling it is safe in your test environment, add `unsafe: true` to rule " + r.ID + " in roles.yaml.",
				})
				continue
			}
			if !live {
				plan.Findings = append(plan.Findings, model.Finding{
					ID: "COVERAGE-missing-tool-" + r.ID, Severity: model.Medium, OwaspMcpID: "MCP03",
					Category: model.CatCoverage, RuleID: r.ID, Resource: r.Resource.Label(),
					Title:              "Policy references an MCP tool the server does not advertise",
					Expected:           fmt.Sprintf("tools/list includes %q", r.Resource.Name),
					Observed:           "tool not found in the live manifest; rule not run",
					RemediationSnippet: remediate.RemovedTool(r.Resource.Name),
				})
				continue
			}
		}
		plan.Rules = append(plan.Rules, r)
	}

	for _, op := range ops {
		if op.Skip || coveredOps[op.Key()] {
			continue
		}
		rule, ok := generate(p, op)
		if !ok {
			plan.Findings = append(plan.Findings, model.Finding{
				ID: "COVERAGE-op-" + op.OperationID, Severity: model.Info, OwaspMcpID: "MCP07",
				Category: model.CatCoverage, Resource: op.Key(),
				Title:              "Operation is not covered by any authorization rule",
				Expected:           "A roles.yaml rule, or x-required-role public|user|admin with path examples",
				Observed:           fmt.Sprintf("x-required-role=%q; no rule could be generated", op.RequiredRole),
				RemediationSnippet: remediate.Coverage(op.Key()),
			})
			continue
		}
		if err := p.ValidateRule(&rule); err != nil {
			return nil, fmt.Errorf("generated %w", err)
		}
		plan.Rules = append(plan.Rules, rule)
	}

	for _, t := range tools {
		if coveredTools[t.Name] {
			continue
		}
		plan.Findings = append(plan.Findings, model.Finding{
			ID: "COVERAGE-tool-" + t.Name, Severity: model.Info, OwaspMcpID: "MCP07",
			Category: model.CatCoverage, Resource: "mcp:" + t.Name,
			Title:              "MCP tool is not covered by any authorization rule",
			Expected:           "A roles.yaml rule with kind: mcp_tool",
			Observed:           "no rule; access for this tool was not verified",
			RemediationSnippet: remediate.Coverage("MCP tool " + t.Name),
		})
	}
	return plan, nil
}

// generate derives expectations from x-required-role for read-only operations
// whose path parameters all have examples.
func generate(p *policy.Policy, op openapi.Operation) (policy.Rule, bool) {
	if op.Method != "GET" {
		return policy.Rule{}, false
	}
	var allowLevels map[string]bool
	sev, owasp := "medium", "MCP07"
	switch op.RequiredRole {
	case "public":
		allowLevels = map[string]bool{policy.LevelAnonymous: true, policy.LevelUser: true, policy.LevelAdmin: true}
		sev = "low"
	case "user":
		allowLevels = map[string]bool{policy.LevelUser: true, policy.LevelAdmin: true}
	case "admin":
		allowLevels = map[string]bool{policy.LevelAdmin: true}
		sev, owasp = "high", "MCP02"
	default:
		return policy.Rule{}, false // e.g. owner-or-admin needs a hand-written rule
	}
	params := map[string]string{}
	for _, name := range policy.PathParams(op.Path) {
		ex := op.PathExample(name)
		if ex == "" {
			return policy.Rule{}, false
		}
		params[name] = ex
	}
	expect := map[string]string{}
	for _, name := range p.Roles.Order {
		if allowLevels[p.Roles.ByName[name].Level] {
			expect[name] = policy.Allow
		} else {
			expect[name] = policy.Deny
		}
	}
	return policy.Rule{
		ID:         "auto-" + op.OperationID,
		Title:      fmt.Sprintf("%s requires %s (from OpenAPI x-required-role)", op.Key(), op.RequiredRole),
		Resource:   policy.Resource{Kind: policy.KindREST, Method: op.Method, Path: op.Path},
		Params:     params,
		Expect:     expect,
		Severity:   sev,
		OwaspMcpID: owasp,
		Generated:  true,
	}, true
}

// isReadOnly reports whether a tool declares readOnlyHint: true. Per the MCP
// spec, missing annotations default to readOnlyHint=false and
// destructiveHint=true, so anything else may change state and is only called
// when the rule opts in with unsafe: true (mirroring safe HTTP methods).
func isReadOnly(t mcp.Tool) bool {
	var a struct {
		ReadOnlyHint *bool `json:"readOnlyHint"`
	}
	if len(t.Annotations) == 0 || json.Unmarshal(t.Annotations, &a) != nil {
		return false
	}
	return a.ReadOnlyHint != nil && *a.ReadOnlyHint
}
