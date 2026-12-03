// Package matrix executes every (rule x role) check concurrently through a
// bounded, rate-limited worker pool, then evaluates results deterministically.
package matrix

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/AbirpandA/mcp-sentinel/engine/internal/mcp"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/model"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/policy"
	"github.com/AbirpandA/mcp-sentinel/engine/internal/remediate"
)

const maxResponseBody = 1 << 20

// Observation is what one role saw when calling one resource.
type Observation struct {
	Status int    // HTTP status, MCP structuredContent.status, or transport status
	Body   any    // decoded JSON body / tool payload, nil if not JSON
	Note   string // how the status was derived (MCP)
	Err    error  // transport failure or inconclusive response
}

type Runner struct {
	BaseURL     string
	HTTP        *http.Client
	MCP         *mcp.Client // nil when no MCP target
	Roles       policy.Roles
	Concurrency int           // max in-flight checks
	RPS         float64       // max checks started per second; <=0 means unlimited
	Timeout     time.Duration // per-check deadline
	Log         *slog.Logger

	sessMu   sync.Mutex
	sessions map[string]*sessionEntry
}

type sessionEntry struct {
	once sync.Once
	s    *mcp.Session
	err  error
}

type job struct {
	rule int
	role string
}

// Run executes all checks and returns ordered cells plus findings.
// onCell, if non-nil, receives each rule's row as soon as that rule's last
// check returns (rows arrive in completion order; calls never overlap), so a
// slow endpoint doesn't hold back the rest of the live matrix. The returned
// cells and findings are always in policy order.
func (r *Runner) Run(ctx context.Context, rules []policy.Rule, onCell func(model.Cell)) ([]model.Cell, []model.Finding) {
	if r.Concurrency <= 0 {
		r.Concurrency = 8
	}
	if r.Log == nil {
		r.Log = slog.Default()
	}

	var jobs []job
	for i, rule := range rules {
		for _, role := range r.Roles.Order {
			if _, ok := rule.Expect[role]; ok {
				jobs = append(jobs, job{rule: i, role: role})
			}
		}
	}

	obs := make([]map[string]Observation, len(rules))
	remaining := make([]int, len(rules))
	for i := range obs {
		obs[i] = map[string]Observation{}
	}
	for _, j := range jobs {
		remaining[j.rule]++
	}
	ruleCells := make([][]model.Cell, len(rules))
	ruleFindings := make([][]model.Finding, len(rules))
	var mu sync.Mutex     // guards obs and remaining
	var emitMu sync.Mutex // serializes Evaluate + onCell so callers see one rule's row at a time

	// finish evaluates rule i and streams its row. Called exactly once per
	// rule, by whichever goroutine records the rule's last observation.
	finish := func(i int) {
		emitMu.Lock()
		defer emitMu.Unlock()
		ruleCells[i], ruleFindings[i] = Evaluate(rules[i], r.Roles, obs[i])
		if onCell != nil {
			for _, cell := range ruleCells[i] {
				onCell(cell)
			}
		}
	}
	// record stores an observation and finishes the rule if it was the last one.
	record := func(j job, o Observation) {
		mu.Lock()
		obs[j.rule][j.role] = o
		remaining[j.rule]--
		done := remaining[j.rule] == 0
		mu.Unlock()
		if done {
			finish(j.rule)
		}
	}
	for i := range rules {
		if remaining[i] == 0 {
			finish(i) // a rule no role is checked against still gets evaluated
		}
	}

	var tick <-chan time.Time
	if r.RPS > 0 {
		t := time.NewTicker(time.Duration(float64(time.Second) / r.RPS))
		defer t.Stop()
		tick = t.C
	}

	sem := make(chan struct{}, r.Concurrency)
	var wg sync.WaitGroup
	for _, j := range jobs {
		if tick != nil {
			select {
			case <-tick:
			case <-ctx.Done():
			}
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			record(j, Observation{Err: ctx.Err()})
			continue
		}
		wg.Add(1)
		go func(j job) {
			defer wg.Done()
			defer func() { <-sem }()
			o := r.execute(ctx, rules[j.rule], j.role)
			r.Log.Debug("check", "rule", rules[j.rule].ID, "role", j.role, "status", o.Status, "err", o.Err)
			record(j, o)
		}(j)
	}
	wg.Wait()

	// Results are returned in policy order, whatever order rules finished in.
	var cells []model.Cell
	var findings []model.Finding
	for i := range rules {
		cells = append(cells, ruleCells[i]...)
		findings = append(findings, ruleFindings[i]...)
	}
	return cells, findings
}

func (r *Runner) execute(ctx context.Context, rule policy.Rule, roleName string) Observation {
	ctx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()
	role := r.Roles.ByName[roleName]
	if rule.Resource.Kind == policy.KindMCP {
		return r.executeMCP(ctx, rule, role)
	}
	return r.executeREST(ctx, rule, role)
}

func (r *Runner) executeREST(ctx context.Context, rule policy.Rule, role policy.Role) Observation {
	url := strings.TrimRight(r.BaseURL, "/") + rule.ConcretePath()
	req, err := http.NewRequestWithContext(ctx, rule.Resource.Method, url, nil)
	if err != nil {
		return Observation{Err: err}
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range role.Headers() {
		req.Header.Set(k, v)
	}
	resp, err := r.HTTP.Do(req)
	if err != nil {
		return Observation{Err: err}
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	if err != nil {
		return Observation{Status: resp.StatusCode, Err: err}
	}
	var body any
	if json.Unmarshal(raw, &body) != nil {
		body = nil
	}
	return Observation{Status: resp.StatusCode, Body: body}
}

func (r *Runner) session(ctx context.Context, role policy.Role) (*mcp.Session, error) {
	r.sessMu.Lock()
	if r.sessions == nil {
		r.sessions = map[string]*sessionEntry{}
	}
	e, ok := r.sessions[role.Name]
	if !ok {
		e = &sessionEntry{}
		r.sessions[role.Name] = e
	}
	r.sessMu.Unlock()
	e.once.Do(func() { e.s, e.err = r.MCP.Connect(ctx, role.Headers()) })
	return e.s, e.err
}

func (r *Runner) executeMCP(ctx context.Context, rule policy.Rule, role policy.Role) Observation {
	if r.MCP == nil {
		return Observation{Err: errors.New("no MCP target configured")}
	}
	s, err := r.session(ctx, role)
	if err == nil {
		var res *mcp.CallResult
		res, err = s.CallTool(ctx, rule.Resource.Name, rule.Resource.Arguments)
		if err == nil {
			return fromCallResult(res)
		}
	}
	var hs *mcp.HTTPStatusError
	if errors.As(err, &hs) && (hs.Status == 401 || hs.Status == 403) {
		return Observation{Status: hs.Status, Note: "rejected by MCP transport"}
	}
	return Observation{Err: err}
}

// fromCallResult maps a tool result onto an HTTP-like status. Servers that
// publish structuredContent.status (like the sandbox) are read exactly;
// otherwise isError means denied and success means 200.
func fromCallResult(res *mcp.CallResult) Observation {
	var textBody any
	if len(res.Content) > 0 && res.Content[0].Type == "text" {
		if json.Unmarshal([]byte(res.Content[0].Text), &textBody) != nil {
			textBody = res.Content[0].Text
		}
	}
	if sc := res.StructuredContent; sc != nil {
		if st, ok := sc["status"].(float64); ok {
			body := any(sc)
			if b, ok := sc["body"]; ok {
				body = b
			}
			return Observation{Status: int(st), Body: body, Note: "structuredContent.status"}
		}
	}
	if res.IsError {
		return Observation{Status: 403, Body: textBody, Note: "tool returned isError (treated as deny)"}
	}
	body := textBody
	if res.StructuredContent != nil {
		body = res.StructuredContent
	}
	return Observation{Status: 200, Body: body, Note: "tool returned success"}
}

func isAllowed(status int) bool { return status >= 200 && status < 300 }
func isDenied(status int) bool  { return status == 401 || status == 403 || status == 404 }

// Evaluate applies the rule's expectations to the observations. Pure and
// deterministic: same inputs always yield the same cells and findings.
func Evaluate(rule policy.Rule, roles policy.Roles, obs map[string]Observation) ([]model.Cell, []model.Finding) {
	var cells []model.Cell
	var findings []model.Finding
	label := rule.Resource.Label()

	// Reference shape: the first allowed role that actually got data.
	var refRole string
	var refKeys map[string]bool
	for _, name := range roles.Order {
		o, ok := obs[name]
		if ok && rule.Expect[name] == policy.Allow && o.Err == nil && isAllowed(o.Status) && o.Body != nil {
			refRole, refKeys = name, KeySet(o.Body)
			break
		}
	}

	for _, name := range roles.Order {
		want, ok := rule.Expect[name]
		if !ok {
			continue
		}
		o := obs[name]
		cell := model.Cell{RuleID: rule.ID, Resource: label, Role: name, Expected: want, Status: o.Status}

		switch {
		case o.Err != nil:
			cell.Verdict, cell.Detail = model.Error, o.Err.Error()
		case !isAllowed(o.Status) && !isDenied(o.Status):
			cell.Verdict, cell.Detail = model.Error, fmt.Sprintf("inconclusive status %d", o.Status)

		case want == policy.Deny && isAllowed(o.Status):
			keys := KeySet(o.Body)
			leaked := intersect(keys, append(append([]string{}, rule.ForbiddenFields...), rule.ForbiddenFieldsAllRoles...))
			observed := fmt.Sprintf("status %d (allowed)", o.Status)
			if refKeys != nil {
				observed += fmt.Sprintf("; response shares %d/%d JSON keys with %s's response", overlap(keys, refKeys), len(refKeys), refRole)
			}
			if len(leaked) > 0 {
				observed += "; sensitive fields exposed: " + strings.Join(leaked, ", ")
			}
			cell.Verdict, cell.Detail = model.Fail, observed
			sev, _ := model.ParseSeverity(rule.Severity)
			findings = append(findings, model.Finding{
				ID: "AUTHZ-" + rule.ID + "-" + name, Severity: sev, OwaspMcpID: rule.OwaspMcpID,
				Category: model.CatAuthz, RuleID: rule.ID, Resource: label, Role: name,
				Title:              fmt.Sprintf("%s permitted on %s", name, label),
				Expected:           fmt.Sprintf("deny (401/403/404) for %s; %s", name, rule.Title),
				Observed:           observed,
				RemediationSnippet: remediate.Authz(rule, roles, name),
			})

		case want == policy.Deny:
			leaked := intersect(KeySet(o.Body), append(append([]string{}, rule.ForbiddenFields...), rule.ForbiddenFieldsAllRoles...))
			if len(leaked) == 0 {
				cell.Verdict, cell.Detail = model.Pass, fmt.Sprintf("denied with %d", o.Status)
				break
			}
			cell.Verdict = model.Fail
			cell.Detail = fmt.Sprintf("denied with %d but body leaks: %s", o.Status, strings.Join(leaked, ", "))
			sev, _ := model.ParseSeverity(rule.Severity)
			findings = append(findings, model.Finding{
				ID: "LEAK-" + rule.ID + "-" + name, Severity: sev, OwaspMcpID: rule.OwaspMcpID,
				Category: model.CatDataLeak, RuleID: rule.ID, Resource: label, Role: name,
				Title:              fmt.Sprintf("Denial response to %s on %s still contains data", name, label),
				Expected:           "denial body contains no resource fields",
				Observed:           cell.Detail,
				RemediationSnippet: remediate.LeakDenied(rule),
			})

		case want == policy.Allow && isDenied(o.Status):
			cell.Verdict, cell.Detail = model.Fail, fmt.Sprintf("denied with %d", o.Status)
			findings = append(findings, model.Finding{
				ID: "MISMATCH-" + rule.ID + "-" + name, Severity: model.Low, OwaspMcpID: rule.OwaspMcpID,
				Category: model.CatPolicyMismatch, RuleID: rule.ID, Resource: label, Role: name,
				Title:              fmt.Sprintf("%s blocked from %s although policy allows it", name, label),
				Expected:           "allow (2xx)",
				Observed:           cell.Detail,
				RemediationSnippet: remediate.Mismatch(rule, name),
			})

		default: // allow expected and allowed
			leaked := intersect(KeySet(o.Body), rule.ForbiddenFieldsAllRoles)
			if len(leaked) == 0 {
				cell.Verdict, cell.Detail = model.Pass, fmt.Sprintf("allowed with %d", o.Status)
				break
			}
			cell.Verdict = model.Fail
			cell.Detail = fmt.Sprintf("allowed with %d but exposes: %s", o.Status, strings.Join(leaked, ", "))
			sev, _ := model.ParseSeverity(rule.Severity)
			findings = append(findings, model.Finding{
				ID: "LEAK-" + rule.ID + "-" + name, Severity: sev, OwaspMcpID: rule.OwaspMcpID,
				Category: model.CatDataLeak, RuleID: rule.ID, Resource: label, Role: name,
				Title:              fmt.Sprintf("%s on %s returns fields no role may see", label, name),
				Expected:           "response omits: " + strings.Join(rule.ForbiddenFieldsAllRoles, ", "),
				Observed:           cell.Detail,
				RemediationSnippet: remediate.LeakAllowed(rule, leaked),
			})
		}
		if o.Note != "" && cell.Verdict != model.Error {
			cell.Detail += " [" + o.Note + "]"
		}
		cells = append(cells, cell)
	}
	return cells, findings
}

// KeySet collects every object key at any depth (array elements included).
func KeySet(v any) map[string]bool {
	out := map[string]bool{}
	var walk func(any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			for k, child := range t {
				out[k] = true
				walk(child)
			}
		case []any:
			for _, child := range t {
				walk(child)
			}
		}
	}
	walk(v)
	return out
}

// intersect returns the fields (in the given order, de-duplicated) present in keys.
func intersect(keys map[string]bool, fields []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, f := range fields {
		if keys[f] && !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	return out
}

func overlap(a, b map[string]bool) int {
	n := 0
	for k := range a {
		if b[k] {
			n++
		}
	}
	return n
}
