// Package model holds the types shared across the engine and serialized to
// the dashboard (JSON field names are the API contract).
package model

import "time"

type Severity string

const (
	Critical Severity = "critical"
	High     Severity = "high"
	Medium   Severity = "medium"
	Low      Severity = "low"
	Info     Severity = "info"
)

// Rank orders severities: higher is worse. Unknown values rank as Info.
func (s Severity) Rank() int {
	switch s {
	case Critical:
		return 4
	case High:
		return 3
	case Medium:
		return 2
	case Low:
		return 1
	}
	return 0
}

func ParseSeverity(s string) (Severity, bool) {
	switch v := Severity(s); v {
	case Critical, High, Medium, Low, Info:
		return v, true
	}
	return "", false
}

// Finding categories.
const (
	CatAuthz          = "AUTHZ_VIOLATION"
	CatDataLeak       = "DATA_LEAK"
	CatPolicyMismatch = "POLICY_MISMATCH"
	CatSchemaDrift    = "SCHEMA_DRIFT"
	CatToolPoisoning  = "TOOL_POISONING"
	CatHygiene        = "HYGIENE"
	CatCoverage       = "COVERAGE"
	// Identity-hop categories.
	CatCrossTenant   = "CROSS_TENANT_LEAK" // rows owned by another tenant/user returned (even with 200)
	CatDelegation    = "DELEGATION_BYPASS" // MCP tool grants more than the REST endpoint it wraps
	CatSessionHijack = "SESSION_HIJACK"    // a session id works with another user's credentials
	CatTokenAudience = "TOKEN_AUDIENCE"    // token minted for another resource accepted, or no RFC 9728 metadata
)

// HopStep is one hop of a request and the identity seen there. Display
// evidence only (from the target's own reporting); never used for verdicts.
type HopStep struct {
	Hop      string `json:"hop"`
	Identity string `json:"identity"`
}

// Evidence is extra, structured proof attached to identity findings.
type Evidence struct {
	RowsForeign []string  `json:"rows_foreign,omitempty"` // ids of rows that belong to someone else
	Hop         []HopStep `json:"hop,omitempty"`
}

// Change is one field-level difference between a pinned and a live tool definition.
type Change struct {
	Path   string `json:"path"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}

// Finding is the unit the dashboard renders. id, severity, owasp_mcp_id,
// expected, observed and remediation_snippet are always populated.
type Finding struct {
	ID                 string    `json:"id"`
	Severity           Severity  `json:"severity"`
	OwaspMcpID         string    `json:"owasp_mcp_id"`
	Category           string    `json:"category"`
	Title              string    `json:"title"`
	Resource           string    `json:"resource"`
	Role               string    `json:"role,omitempty"`
	RuleID             string    `json:"rule_id,omitempty"`
	Expected           string    `json:"expected"`
	Observed           string    `json:"observed"`
	RemediationSnippet string    `json:"remediation_snippet"`
	Diff               []Change  `json:"diff,omitempty"`
	Evidence           *Evidence `json:"evidence,omitempty"`
}

type CellVerdict string

const (
	Pass  CellVerdict = "PASS"
	Fail  CellVerdict = "FAIL"
	Error CellVerdict = "ERROR"
)

// Cell is one (resource x role) square of the permission matrix.
type Cell struct {
	RuleID   string      `json:"rule_id"`
	Resource string      `json:"resource"`
	Role     string      `json:"role"`
	Expected string      `json:"expected"` // allow | deny
	Status   int         `json:"status"`   // HTTP status or MCP structuredContent.status; 0 if unknown
	Verdict  CellVerdict `json:"verdict"`
	Detail   string      `json:"detail,omitempty"`
}

type ToolStatus string

const (
	ToolPinned  ToolStatus = "PINNED"  // baseline created this scan
	ToolMatch   ToolStatus = "MATCH"   // hash equals baseline
	ToolDrift   ToolStatus = "DRIFT"   // hash differs from baseline
	ToolNew     ToolStatus = "NEW"     // live tool with no baseline
	ToolRemoved ToolStatus = "REMOVED" // baseline tool missing from live manifest
)

type ToolReport struct {
	Name         string     `json:"name"`
	SHA256       string     `json:"sha256"`
	PinnedSHA256 string     `json:"pinned_sha256,omitempty"`
	Status       ToolStatus `json:"status"`
}

type Target struct {
	BaseURL string `json:"base_url"`
	MCPURL  string `json:"mcp_url,omitempty"`
	OpenAPI string `json:"openapi,omitempty"`
	Policy  string `json:"policy"`
}

type ScanResult struct {
	ID           string         `json:"id"`
	StartedAt    time.Time      `json:"started_at"`
	FinishedAt   time.Time      `json:"finished_at"`
	Target       Target         `json:"target"`
	Score        int            `json:"score"`
	Grade        string         `json:"grade"`
	Roles        []string       `json:"roles"`
	Tools        []ToolReport   `json:"tools"`
	Cells        []Cell         `json:"cells"`
	Findings     []Finding      `json:"findings"`
	OwaspSummary map[string]int `json:"owasp_summary"`
	Errors       []string       `json:"errors,omitempty"`
}

// Event is a progress notification emitted while a scan runs (future SSE payload).
type Event struct {
	Type    string   `json:"type"` // scan_started | tools_listed | cell | finding | scan_finished
	ScanID  string   `json:"scan_id"`
	Cell    *Cell    `json:"cell,omitempty"`
	Finding *Finding `json:"finding,omitempty"`
	Message string   `json:"message,omitempty"`
}
