// Package probes holds identity checks that aren't a plain (rule x role)
// call: session binding and token audience. Verdicts are deterministic.
package probes

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/AbirpandA/mcp-sentinel/engine/internal/matrix"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/mcp"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/model"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/policy"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/remediate"
)

// Result is what a probe adds to a scan.
type Result struct {
	Cells    []model.Cell
	Findings []model.Finding
	Errors   []string
}

const sessionRuleID = "probe-session-binding"

// SessionBinding opens a stateful MCP session as cfg.OwnerRole, checks the
// owner can call cfg.Tool, then replays the same Mcp-Session-Id with
// cfg.AttackerRole's credentials. A server that serves the attacker has
// sessions that aren't bound to their principal (CVE-2026-52869 class).
func SessionBinding(ctx context.Context, hc *http.Client, cfg *policy.SessionBindingProbe, roles policy.Roles, timeout time.Duration) Result {
	var res Result
	resource := "mcp session: " + cfg.MCPURL
	cell := func(role, expected string, status int, v model.CellVerdict, detail string) {
		res.Cells = append(res.Cells, model.Cell{RuleID: sessionRuleID, Resource: resource, Role: role, Expected: expected, Status: status, Verdict: v, Detail: detail})
	}
	fail := func(role, expected, msg string) Result {
		cell(role, expected, 0, model.Error, msg)
		res.Errors = append(res.Errors, fmt.Sprintf("%s / %s: %s", sessionRuleID, role, msg))
		return res
	}

	ctx, cancel := context.WithTimeout(ctx, 3*timeout)
	defer cancel()
	owner := roles.ByName[cfg.OwnerRole]
	attacker := roles.ByName[cfg.AttackerRole]

	sess, err := mcp.NewClient(cfg.MCPURL, hc).Connect(ctx, owner.Headers())
	if err != nil {
		return fail(owner.Name, policy.Allow, "could not open a session: "+err.Error())
	}
	if sess.SessionID() == "" {
		res.Findings = append(res.Findings, model.Finding{
			ID: "COVERAGE-session-binding-stateless", Severity: model.Info, OwaspMcpID: "MCP07",
			Category: model.CatCoverage, Resource: resource,
			Title:              "Session-binding probe not applicable: server is stateless",
			Expected:           "a stateful Streamable HTTP endpoint that issues Mcp-Session-Id",
			Observed:           "initialize returned no Mcp-Session-Id, so there is no session to hijack",
			RemediationSnippet: "# Point probes.session_binding.mcp_url at the server's stateful endpoint, or remove the probe.",
		})
		return res
	}

	ownerObs, err := call(ctx, sess, cfg)
	if err != nil {
		return fail(owner.Name, policy.Allow, "owner's own call failed: "+err.Error())
	}
	if !matrix.IsAllowed(ownerObs.Status) {
		return fail(owner.Name, policy.Allow, fmt.Sprintf("owner's own call returned %d; pick a tool the owner may call", ownerObs.Status))
	}
	cell(owner.Name, policy.Allow, ownerObs.Status, model.Pass, "session owner served")

	attObs, err := call(ctx, sess.As(attacker.Headers()), cfg)
	var hs *mcp.HTTPStatusError
	var rpc *mcp.RPCError
	switch {
	case errors.As(err, &hs) && matrix.IsDenied(hs.Status):
		cell(attacker.Name, policy.Deny, hs.Status, model.Pass, fmt.Sprintf("replayed session rejected with HTTP %d", hs.Status))
	case errors.As(err, &rpc):
		cell(attacker.Name, policy.Deny, 0, model.Pass, "replayed session rejected: "+rpc.Error())
	case err != nil:
		return fail(attacker.Name, policy.Deny, "replay failed inconclusively: "+err.Error())
	case matrix.IsDenied(attObs.Status):
		cell(attacker.Name, policy.Deny, attObs.Status, model.Pass, fmt.Sprintf("replayed session rejected (%d)", attObs.Status))
	case matrix.IsAllowed(attObs.Status):
		servedAs := identityIn(attObs.Body)
		observed := fmt.Sprintf("%s's credentials plus %s's Mcp-Session-Id were accepted (status %d); %s returned identity %q",
			attacker.Name, owner.Name, attObs.Status, cfg.Tool, servedAs)
		cell(attacker.Name, policy.Deny, attObs.Status, model.Fail, observed)
		res.Findings = append(res.Findings, model.Finding{
			ID: "SESSION-HIJACK-" + attacker.Name, Severity: model.Critical, OwaspMcpID: "MCP07",
			Category: model.CatSessionHijack, RuleID: sessionRuleID, Resource: resource, Role: attacker.Name,
			Title:              fmt.Sprintf("%s can use %s's MCP session", attacker.Name, owner.Name),
			Expected:           fmt.Sprintf("a session created by %s is refused (401/403/404) for any other principal", owner.Name),
			Observed:           observed,
			RemediationSnippet: remediate.SessionBinding(),
			Evidence: &model.Evidence{Hop: []model.HopStep{
				{Hop: "session created by", Identity: owner.Name},
				{Hop: "request authenticated as", Identity: attacker.Name},
				{Hop: "served as", Identity: servedAs},
			}},
		})
	default:
		return fail(attacker.Name, policy.Deny, fmt.Sprintf("inconclusive status %d", attObs.Status))
	}
	return res
}

func call(ctx context.Context, s *mcp.Session, cfg *policy.SessionBindingProbe) (matrix.Observation, error) {
	r, err := s.CallTool(ctx, cfg.Tool, cfg.Arguments)
	if err != nil {
		return matrix.Observation{}, err
	}
	return matrix.FromCallResult(r), nil
}

// identityIn pulls a user id out of a whoami-style body, if there is one.
func identityIn(body any) string {
	if m, ok := body.(map[string]any); ok {
		for _, k := range []string{"id", "user_id", "sub"} {
			if v, ok := m[k].(string); ok && v != "" {
				return v
			}
		}
	}
	return "unknown"
}
