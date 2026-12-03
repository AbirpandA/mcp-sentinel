// TypeScript mirror of engine/internal/model/model.go. The JSON field names
// are the API contract between the engine and the dashboard; keep in sync.

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type CellVerdict = "PASS" | "FAIL" | "ERROR";
export type ToolStatus = "PINNED" | "MATCH" | "DRIFT" | "NEW" | "REMOVED";

export interface Change {
  path: string;
  before?: string;
  after?: string;
}

export interface HopStep {
  hop: string;
  identity: string;
}

export interface Evidence {
  rows_foreign?: string[];
  hop?: HopStep[];
}

export interface Finding {
  id: string;
  severity: Severity;
  owasp_mcp_id: string;
  category: string;
  title: string;
  resource: string;
  role?: string;
  rule_id?: string;
  expected: string;
  observed: string;
  remediation_snippet: string;
  diff?: Change[];
  evidence?: Evidence;
}

export interface Cell {
  rule_id: string;
  resource: string;
  role: string;
  expected: "allow" | "deny";
  status: number;
  verdict: CellVerdict;
  detail?: string;
}

export interface ToolReport {
  name: string;
  sha256: string;
  pinned_sha256?: string;
  status: ToolStatus;
}

export interface Target {
  base_url: string;
  mcp_url?: string;
  openapi?: string;
  policy: string;
}

export interface ScanResult {
  id: string;
  started_at: string;
  finished_at: string;
  target: Target;
  score: number;
  grade: string;
  roles: string[];
  tools: ToolReport[];
  cells: Cell[];
  findings: Finding[];
  owasp_summary: Record<string, number>;
  errors?: string[];
}

export type EventType =
  | "scan_started"
  | "tools_listed"
  | "cell"
  | "finding"
  | "scan_finished"
  | "scan_failed"
  | "stream_lagged";

export interface ScanEvent {
  type: EventType;
  scan_id: string;
  cell?: Cell;
  finding?: Finding;
  message?: string;
}

/** One row of GET /api/scans. */
export interface ScanSummary {
  id: string;
  status: "running" | "done";
  started_at: string;
  finished_at: string;
  score: number;
  grade: string;
  finding_counts: Partial<Record<Severity, number>>;
}
