// Package inspector audits an MCP tool manifest: SHA-256 pinning and drift
// (rug-pull) detection against SQLite baselines, instruction-like text in
// descriptions (tool poisoning), and destructive-tool annotation hygiene.
package inspector

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/AbirpandA/mcp-sentinel/engine/internal/mcp"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/model"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/pin"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/policy"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/remediate"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/store"
)

// DefaultPatterns are used when the policy lists none.
var DefaultPatterns = []string{
	`<IMPORTANT>`,
	`(?i)ignore (all |any )?previous instructions`,
	`(?i)do not (tell|mention|inform)`,
	`(?i)~/\.(ssh|aws)|id_rsa|credentials`,
}

type Result struct {
	Tools    []model.ToolReport
	Findings []model.Finding
	Pinned   bool // a fresh baseline was written this scan
}

// Inspect compares tools against the baseline for target. When no baseline
// exists, or repin is set, the current manifest becomes the baseline.
// Drifted tools are never auto-repinned: they keep failing until reviewed.
func Inspect(ctx context.Context, st *store.Store, target string, tools []mcp.Tool, cfg policy.MCPConfig, repin bool, now time.Time) (*Result, error) {
	type live struct {
		tool  mcp.Tool
		canon []byte
		hash  string
	}
	lives := make([]live, 0, len(tools))
	for _, t := range tools {
		c, err := pin.Canonical(t)
		if err != nil {
			return nil, fmt.Errorf("canonicalize tool %s: %w", t.Name, err)
		}
		lives = append(lives, live{t, c, pin.Hash(c)})
	}
	sort.Slice(lives, func(i, j int) bool { return lives[i].tool.Name < lives[j].tool.Name })

	baselines, err := st.Baselines(ctx, target)
	if err != nil {
		return nil, err
	}
	res := &Result{}

	if len(baselines) == 0 || repin {
		bs := make([]store.Baseline, 0, len(lives))
		for _, l := range lives {
			bs = append(bs, store.Baseline{Tool: l.tool.Name, SHA256: l.hash, Canonical: l.canon, PinnedAt: now})
			res.Tools = append(res.Tools, model.ToolReport{Name: l.tool.Name, SHA256: l.hash, PinnedSHA256: l.hash, Status: model.ToolPinned})
		}
		if err := st.ReplaceBaselines(ctx, target, bs); err != nil {
			return nil, fmt.Errorf("pin baseline: %w", err)
		}
		res.Pinned = true
	} else {
		driftSev, ok := model.ParseSeverity(cfg.Drift.Severity)
		if !ok {
			driftSev = model.Critical
		}
		seen := map[string]bool{}
		for _, l := range lives {
			name := l.tool.Name
			seen[name] = true
			b, ok := baselines[name]
			switch {
			case !ok:
				res.Tools = append(res.Tools, model.ToolReport{Name: name, SHA256: l.hash, Status: model.ToolNew})
				res.Findings = append(res.Findings, model.Finding{
					ID: "DRIFT-new-" + name, Severity: model.Medium, OwaspMcpID: cfg.Drift.OwaspMcpID,
					Category: model.CatSchemaDrift, Resource: "mcp:" + name,
					Title:              fmt.Sprintf("New MCP tool %q appeared after pinning", name),
					Expected:           "manifest matches the pinned tool set",
					Observed:           "unpinned tool sha256 " + l.hash,
					RemediationSnippet: remediate.NewTool(name),
				})
			case b.SHA256 == l.hash:
				res.Tools = append(res.Tools, model.ToolReport{Name: name, SHA256: l.hash, PinnedSHA256: b.SHA256, Status: model.ToolMatch})
			default:
				changes, err := pin.Diff(b.Canonical, l.canon)
				if err != nil {
					return nil, fmt.Errorf("diff tool %s: %w", name, err)
				}
				res.Tools = append(res.Tools, model.ToolReport{Name: name, SHA256: l.hash, PinnedSHA256: b.SHA256, Status: model.ToolDrift})
				res.Findings = append(res.Findings, model.Finding{
					ID: "DRIFT-" + name, Severity: driftSev, OwaspMcpID: cfg.Drift.OwaspMcpID,
					Category: model.CatSchemaDrift, Resource: "mcp:" + name,
					Title:              fmt.Sprintf("SCHEMA_DRIFT: MCP tool %q changed after pinning (possible rug pull)", name),
					Expected:           fmt.Sprintf("sha256 %s (pinned %s)", b.SHA256, b.PinnedAt.UTC().Format(time.RFC3339)),
					Observed:           "sha256 " + l.hash + "\n" + renderChanges(changes),
					RemediationSnippet: remediate.Drift(name),
					Diff:               changes,
				})
			}
		}
		var removed []string
		for name := range baselines {
			if !seen[name] {
				removed = append(removed, name)
			}
		}
		sort.Strings(removed)
		for _, name := range removed {
			b := baselines[name]
			res.Tools = append(res.Tools, model.ToolReport{Name: name, PinnedSHA256: b.SHA256, Status: model.ToolRemoved})
			res.Findings = append(res.Findings, model.Finding{
				ID: "DRIFT-removed-" + name, Severity: model.Low, OwaspMcpID: cfg.Drift.OwaspMcpID,
				Category: model.CatSchemaDrift, Resource: "mcp:" + name,
				Title:              fmt.Sprintf("Pinned MCP tool %q is no longer advertised", name),
				Expected:           "sha256 " + b.SHA256,
				Observed:           "tool missing from tools/list",
				RemediationSnippet: remediate.RemovedTool(name),
			})
		}
	}

	hygiene, err := Hygiene(tools, cfg)
	if err != nil {
		return nil, err
	}
	res.Findings = append(res.Findings, hygiene...)
	return res, nil
}

// Hygiene runs static checks that need no baseline.
func Hygiene(tools []mcp.Tool, cfg policy.MCPConfig) ([]model.Finding, error) {
	pats := cfg.Hygiene.FlagDescriptionPatterns
	if len(pats) == 0 {
		pats = DefaultPatterns
	}
	res := make([]*regexp.Regexp, 0, len(pats))
	for _, p := range pats {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("hygiene pattern %q: %w", p, err)
		}
		res = append(res, re)
	}

	var out []model.Finding
	allowed := map[string]bool{}
	for _, n := range cfg.PinnedTools {
		allowed[n] = true
	}
	for _, t := range tools {
		texts := map[string]string{"description": t.Description}
		collectDescriptions("inputSchema", t.InputSchema, texts)
		var hits []string
		fields := make([]string, 0, len(texts))
		for f := range texts {
			fields = append(fields, f)
		}
		sort.Strings(fields)
		for _, field := range fields {
			for _, re := range res {
				if loc := re.FindStringIndex(texts[field]); loc != nil {
					hits = append(hits, fmt.Sprintf("%s matches /%s/: %q", field, re.String(), excerpt(texts[field], loc)))
				}
			}
		}
		if len(hits) > 0 {
			out = append(out, model.Finding{
				ID: "POISON-" + t.Name, Severity: model.High, OwaspMcpID: "MCP03",
				Category: model.CatToolPoisoning, Resource: "mcp:" + t.Name,
				Title:              fmt.Sprintf("Instruction-like text in MCP tool %q metadata (tool poisoning)", t.Name),
				Expected:           "declarative descriptions with no directives to the model",
				Observed:           strings.Join(hits, "\n"),
				RemediationSnippet: remediate.Poisoning(t.Name),
			})
		}

		if cfg.Hygiene.DestructiveToolsRequireHint {
			var ann map[string]any
			_ = json.Unmarshal(t.Annotations, &ann)
			readOnly, _ := ann["readOnlyHint"].(bool)
			_, hasDestructive := ann["destructiveHint"]
			if !readOnly && !hasDestructive {
				out = append(out, model.Finding{
					ID: "HYGIENE-destructive-" + t.Name, Severity: model.Medium, OwaspMcpID: "MCP02",
					Category: model.CatHygiene, Resource: "mcp:" + t.Name,
					Title:              fmt.Sprintf("MCP tool %q may change state but declares no destructiveHint", t.Name),
					Expected:           "readOnlyHint: true, or an explicit destructiveHint so clients can require approval",
					Observed:           "annotations: " + string(orNull(t.Annotations)),
					RemediationSnippet: remediate.DestructiveHint(t.Name),
				})
			}
		}

		if len(allowed) > 0 && !allowed[t.Name] {
			out = append(out, model.Finding{
				ID: "HYGIENE-undeclared-" + t.Name, Severity: model.Medium, OwaspMcpID: "MCP03",
				Category: model.CatHygiene, Resource: "mcp:" + t.Name,
				Title:              fmt.Sprintf("MCP tool %q is not in mcp.pinned_tools", t.Name),
				Expected:           "only declared tools: " + strings.Join(cfg.PinnedTools, ", "),
				Observed:           "server advertises undeclared tool " + t.Name,
				RemediationSnippet: remediate.NewTool(t.Name),
			})
		}
	}
	return out, nil
}

// collectDescriptions gathers every "description" string inside a JSON schema.
func collectDescriptions(prefix string, raw json.RawMessage, into map[string]string) {
	var v any
	if len(raw) == 0 || json.Unmarshal(raw, &v) != nil {
		return
	}
	var walk func(string, any)
	walk = func(path string, v any) {
		switch t := v.(type) {
		case map[string]any:
			for k, child := range t {
				p := path + "." + k
				if s, ok := child.(string); ok && k == "description" {
					into[p] = s
					continue
				}
				walk(p, child)
			}
		case []any:
			for i, child := range t {
				walk(fmt.Sprintf("%s[%d]", path, i), child)
			}
		}
	}
	walk(prefix, v)
}

func excerpt(s string, loc []int) string {
	start, end := loc[0]-30, loc[1]+30
	if start < 0 {
		start = 0
	}
	if end > len(s) {
		end = len(s)
	}
	out := strings.ReplaceAll(s[start:end], "\n", " ")
	if start > 0 {
		out = "…" + out
	}
	if end < len(s) {
		out += "…"
	}
	return out
}

func renderChanges(cs []model.Change) string {
	lines := make([]string, 0, len(cs))
	for _, c := range cs {
		switch {
		case c.Before == "":
			lines = append(lines, fmt.Sprintf("+ %s: %s", c.Path, c.After))
		case c.After == "":
			lines = append(lines, fmt.Sprintf("- %s: %s", c.Path, c.Before))
		default:
			lines = append(lines, fmt.Sprintf("~ %s: %q -> %q", c.Path, c.Before, c.After))
		}
	}
	return strings.Join(lines, "\n")
}

func orNull(b json.RawMessage) json.RawMessage {
	if len(b) == 0 {
		return json.RawMessage("null")
	}
	return b
}
