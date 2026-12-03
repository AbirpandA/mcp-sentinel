// Package scan orchestrates one audit run: load inputs, list MCP tools,
// plan, run the MCP inspector and the role matrix concurrently, score, persist.
package scan

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/AbirpandA/mcp-sentinel/engine/internal/inspector"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/matrix"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/mcp"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/model"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/openapi"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/planner"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/policy"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/probes"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/report"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/store"
)

type Options struct {
	ID          string // scan id to use; generated with NewID when empty
	PolicyPath  string
	OpenAPIPath string // overrides policy target.openapi
	BaseURL     string // overrides policy target.base_url
	MCPURL      string // overrides policy target.mcp_url; a bare origin gets /mcp appended
	Concurrency int
	RPS         float64
	Timeout     time.Duration // per outbound request
	Repin       bool
	NoMCP       bool
	OnEvent     func(model.Event)
	Log         *slog.Logger
}

// Run performs a scan and saves it to st. A returned error means the scan
// could not run at all; per-check failures are reported in ScanResult.Errors.
func Run(ctx context.Context, st *store.Store, o Options) (*model.ScanResult, error) {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Second
	}
	emit := func(e model.Event) {
		if o.OnEvent != nil {
			o.OnEvent(e)
		}
	}

	pol, err := policy.Load(o.PolicyPath)
	if err != nil {
		return nil, err
	}
	baseURL := first(o.BaseURL, pol.Target.BaseURL)
	if baseURL == "" {
		return nil, errors.New("no base URL: set target.base_url in the policy or pass --base-url")
	}
	mcpURL := ""
	if !o.NoMCP {
		mcpURL = normalizeMCPURL(first(o.MCPURL, pol.Target.MCPURL))
	}
	specPath := first(o.OpenAPIPath, pol.Target.OpenAPI)

	id := o.ID
	if id == "" {
		id = NewID(time.Now())
	}
	res := &model.ScanResult{
		ID:        id,
		StartedAt: time.Now().UTC(),
		Target:    model.Target{BaseURL: baseURL, MCPURL: mcpURL, OpenAPI: specPath, Policy: pol.Path},
		Roles:     pol.Roles.Order,
		Findings:  []model.Finding{},
		Cells:     []model.Cell{},
		Tools:     []model.ToolReport{},
	}
	emit(model.Event{Type: "scan_started", ScanID: res.ID})

	var ops []openapi.Operation
	if specPath != "" {
		if ops, err = openapi.Load(specPath); err != nil {
			return nil, err
		}
	}

	httpClient := &http.Client{
		// Never follow redirects: a 302 to a login page must not count as "allowed".
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	var mcpClient *mcp.Client
	var tools []mcp.Tool
	if mcpURL != "" {
		mcpClient = mcp.NewClient(mcpURL, httpClient)
		tools, err = listTools(ctx, mcpClient, pol.Roles.ByName[pol.MCP.PinWithRole], o.Timeout)
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("mcp: could not list tools at %s: %v", mcpURL, err))
			mcpClient, tools = nil, nil
		} else {
			emit(model.Event{Type: "tools_listed", ScanID: res.ID, Message: fmt.Sprintf("%d tools", len(tools))})
		}
	}

	plan, err := planner.Build(pol, ops, tools, mcpClient != nil)
	if err != nil {
		return nil, err
	}
	for _, s := range plan.Skipped {
		o.Log.Warn("rule skipped", "reason", s)
	}
	res.Findings = append(res.Findings, plan.Findings...)

	// MCP Inspector worker and Policy Matrix worker pool run side by side.
	var wg sync.WaitGroup
	var insp *inspector.Result
	var inspErr error
	if mcpClient != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			insp, inspErr = inspector.Inspect(ctx, st, mcpURL, tools, pol.MCP, o.Repin, res.StartedAt)
		}()
	}

	runner := &matrix.Runner{
		BaseURL: baseURL, HTTP: httpClient, MCP: mcpClient, Roles: pol.Roles,
		Concurrency: o.Concurrency, RPS: o.RPS, Timeout: o.Timeout, Log: o.Log,
	}
	cells, mfind := runner.Run(ctx, plan.Rules, func(c model.Cell) {
		emit(model.Event{Type: "cell", ScanID: res.ID, Cell: &c})
	})
	wg.Wait()

	res.Cells = append(res.Cells, cells...)
	res.Findings = append(res.Findings, mfind...)

	// Identity probes that aren't plain (rule x role) calls.
	var probeResults []probes.Result
	if sb := pol.Probes.SessionBinding; sb != nil && mcpURL != "" {
		cfg := *sb
		if cfg.MCPURL == "" {
			cfg.MCPURL = mcpURL
		}
		probeResults = append(probeResults, probes.SessionBinding(ctx, httpClient, &cfg, pol.Roles, o.Timeout))
	}
	if oa := pol.Target.OAuth; oa != nil && mcpURL != "" {
		probeResults = append(probeResults, probes.Audience(ctx, httpClient, mcpURL, oa, pol.Roles, o.Timeout))
	}
	for _, pr := range probeResults {
		for i := range pr.Cells {
			emit(model.Event{Type: "cell", ScanID: res.ID, Cell: &pr.Cells[i]})
		}
		res.Cells = append(res.Cells, pr.Cells...)
		res.Findings = append(res.Findings, pr.Findings...)
		res.Errors = append(res.Errors, pr.Errors...)
	}
	for _, c := range cells {
		if c.Verdict == model.Error {
			res.Errors = append(res.Errors, fmt.Sprintf("%s / %s: %s", c.RuleID, c.Role, c.Detail))
		}
	}
	if inspErr != nil {
		res.Errors = append(res.Errors, "mcp inspector: "+inspErr.Error())
	} else if insp != nil {
		res.Tools = insp.Tools
		res.Findings = append(res.Findings, insp.Findings...)
	}

	report.SortFindings(res.Findings)
	for i := range res.Findings {
		emit(model.Event{Type: "finding", ScanID: res.ID, Finding: &res.Findings[i]})
	}
	res.Score, res.Grade = report.Score(res.Findings)
	if len(res.Errors) > 0 {
		res.Grade = "INCOMPLETE" // never present a partial scan as a clean grade
	}
	res.OwaspSummary = report.OwaspSummary(res.Findings)
	res.FinishedAt = time.Now().UTC()

	if err := st.SaveScan(ctx, res); err != nil {
		return res, fmt.Errorf("save scan: %w", err)
	}
	emit(model.Event{Type: "scan_finished", ScanID: res.ID, Message: fmt.Sprintf("score %d", res.Score)})
	return res, nil
}

func listTools(ctx context.Context, c *mcp.Client, role policy.Role, timeout time.Duration) ([]mcp.Tool, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*timeout)
	defer cancel()
	s, err := c.Connect(ctx, role.Headers())
	if err != nil {
		return nil, err
	}
	return s.ListTools(ctx)
}

// normalizeMCPURL lets users pass a bare origin (as in `--mcp http://localhost:4000`).
func normalizeMCPURL(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Path != "" && u.Path != "/" {
		return raw
	}
	u.Path = "/mcp"
	return u.String()
}

func first(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// NewID returns a sortable, unique scan id such as scan-20261203T100000Z-1a2b3c.
func NewID(t time.Time) string {
	b := make([]byte, 3)
	_, _ = rand.Read(b)
	return "scan-" + t.UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(b)
}
