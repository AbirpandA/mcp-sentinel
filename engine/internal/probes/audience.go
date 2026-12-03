package probes

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/AbirpandA/mcp-sentinel/engine/internal/matrix"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/mcp"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/model"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/policy"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/remediate"
)

const (
	ownTokenRule     = "probe-audience-own-token"
	foreignTokenRule = "probe-audience-foreign-token"
)

// Audience checks that the MCP server validates token audience (RFC 8707 /
// MCP authorization spec): it publishes RFC 9728 protected-resource metadata,
// accepts a token minted for itself, and rejects one minted for another
// resource (the CVE-2026-111771 shape when it doesn't).
func Audience(ctx context.Context, hc *http.Client, mcpURL string, cfg *policy.OAuthTarget, roles policy.Roles, timeout time.Duration) Result {
	var res Result
	ctx, cancel := context.WithTimeout(ctx, 6*timeout)
	defer cancel()
	client := roles.ByName[cfg.ClientRole]
	resource := "mcp token audience: " + mcpURL
	cell := func(rule, expected string, status int, v model.CellVerdict, detail string) {
		res.Cells = append(res.Cells, model.Cell{RuleID: rule, Resource: resource, Role: client.Name, Expected: expected, Status: status, Verdict: v, Detail: detail})
	}
	fail := func(rule, expected, msg string) Result {
		cell(rule, expected, 0, model.Error, msg)
		res.Errors = append(res.Errors, fmt.Sprintf("%s / %s: %s", rule, client.Name, msg))
		return res
	}

	if problem := checkMetadata(ctx, hc, cfg.Resource, timeout); problem != "" {
		res.Findings = append(res.Findings, model.Finding{
			ID: "AUDIENCE-metadata", Severity: model.Medium, OwaspMcpID: "MCP01",
			Category: model.CatTokenAudience, Resource: resource,
			Title:              "MCP server lacks valid RFC 9728 protected-resource metadata",
			Expected:           fmt.Sprintf("/.well-known/oauth-protected-resource names resource %q and at least one authorization server", cfg.Resource),
			Observed:           problem,
			RemediationSnippet: remediate.ProtectedResourceMetadata(cfg.Resource),
		})
	}

	own, err := mint(ctx, hc, cfg.TokenURL, cfg.Resource, client, timeout)
	if err != nil {
		return fail(ownTokenRule, policy.Allow, "could not mint a token for "+cfg.Resource+": "+err.Error())
	}
	st, err := tryToken(ctx, hc, mcpURL, own, cfg.Tool)
	if err != nil {
		return fail(ownTokenRule, policy.Allow, "inconclusive: "+err.Error())
	}
	if !matrix.IsAllowed(st) {
		return fail(ownTokenRule, policy.Allow, fmt.Sprintf("a token minted for the MCP resource itself was rejected (%d), so rejection of foreign tokens proves nothing", st))
	}
	cell(ownTokenRule, policy.Allow, st, model.Pass, "token with aud = "+cfg.Resource+" accepted")

	foreign, err := mint(ctx, hc, cfg.TokenURL, cfg.ForeignResource, client, timeout)
	if err != nil {
		return fail(foreignTokenRule, policy.Deny, "could not mint a token for "+cfg.ForeignResource+": "+err.Error())
	}
	st, err = tryToken(ctx, hc, mcpURL, foreign, cfg.Tool)
	switch {
	case err != nil:
		return fail(foreignTokenRule, policy.Deny, "inconclusive: "+err.Error())
	case matrix.IsDenied(st):
		cell(foreignTokenRule, policy.Deny, st, model.Pass, fmt.Sprintf("token with aud = %s rejected (%d)", cfg.ForeignResource, st))
	case matrix.IsAllowed(st):
		observed := fmt.Sprintf("a token minted for %s was accepted by %s (status %d)", cfg.ForeignResource, mcpURL, st)
		cell(foreignTokenRule, policy.Deny, st, model.Fail, observed)
		res.Findings = append(res.Findings, model.Finding{
			ID: "AUDIENCE-foreign-token-accepted", Severity: model.High, OwaspMcpID: "MCP01",
			Category: model.CatTokenAudience, RuleID: foreignTokenRule, Resource: resource, Role: client.Name,
			Title:              "MCP server accepts tokens issued for a different resource",
			Expected:           fmt.Sprintf("tokens whose audience is not %s are rejected (401/403)", cfg.Resource),
			Observed:           observed,
			RemediationSnippet: remediate.TokenAudience(cfg.Resource),
		})
	default:
		return fail(foreignTokenRule, policy.Deny, fmt.Sprintf("inconclusive status %d", st))
	}
	return res
}

// checkMetadata returns "" if valid RFC 9728 metadata exists for resource,
// otherwise a description of the problem. Tries the path-specific location
// first (/.well-known/oauth-protected-resource/<path>), then the root.
func checkMetadata(ctx context.Context, hc *http.Client, resource string, timeout time.Duration) string {
	u, err := url.Parse(resource)
	if err != nil || u.Host == "" {
		return fmt.Sprintf("resource %q is not an absolute URL", resource)
	}
	origin := u.Scheme + "://" + u.Host
	candidates := []string{origin + "/.well-known/oauth-protected-resource"}
	if p := strings.TrimRight(u.Path, "/"); p != "" {
		candidates = append([]string{origin + "/.well-known/oauth-protected-resource" + p}, candidates...)
	}
	for _, c := range candidates {
		rctx, cancel := context.WithTimeout(ctx, timeout)
		req, _ := http.NewRequestWithContext(rctx, http.MethodGet, c, nil)
		req.Header.Set("Accept", "application/json")
		resp, err := hc.Do(req)
		if err != nil {
			cancel()
			return "could not fetch metadata: " + err.Error()
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		cancel()
		if resp.StatusCode == http.StatusNotFound {
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Sprintf("%s returned %d", c, resp.StatusCode)
		}
		var md struct {
			Resource             string   `json:"resource"`
			AuthorizationServers []string `json:"authorization_servers"`
		}
		if json.Unmarshal(raw, &md) != nil {
			return c + " is not valid JSON"
		}
		if md.Resource != resource {
			return fmt.Sprintf("%s declares resource %q, want %q", c, md.Resource, resource)
		}
		if len(md.AuthorizationServers) == 0 {
			return c + " lists no authorization_servers"
		}
		return ""
	}
	return "no protected-resource metadata at " + strings.Join(candidates, " or ")
}

// mint asks the token endpoint for an access token bound to resource.
func mint(ctx context.Context, hc *http.Client, tokenURL, resource string, as policy.Role, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	body, _ := json.Marshal(map[string]string{"resource": resource})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range as.Headers() {
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token endpoint returned %d", resp.StatusCode)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&tok); err != nil || tok.AccessToken == "" {
		return "", errors.New("token endpoint returned no access_token")
	}
	return tok.AccessToken, nil
}

// tryToken calls the MCP server with token and returns an HTTP-like status:
// the transport status if it rejected the request, otherwise the tool's
// status (or 200 for a successful tools/list).
func tryToken(ctx context.Context, hc *http.Client, mcpURL, token, tool string) (int, error) {
	headers := map[string]string{"Authorization": "Bearer " + token}
	var hs *mcp.HTTPStatusError
	sess, err := mcp.NewClient(mcpURL, hc).Connect(ctx, headers)
	if errors.As(err, &hs) {
		return hs.Status, nil
	}
	if err != nil {
		return 0, err
	}
	if tool == "" {
		_, err = sess.ListTools(ctx)
		if errors.As(err, &hs) {
			return hs.Status, nil
		}
		if err != nil {
			return 0, err
		}
		return http.StatusOK, nil
	}
	r, err := sess.CallTool(ctx, tool, map[string]any{})
	if errors.As(err, &hs) {
		return hs.Status, nil
	}
	if err != nil {
		return 0, err
	}
	return matrix.FromCallResult(r).Status, nil
}
