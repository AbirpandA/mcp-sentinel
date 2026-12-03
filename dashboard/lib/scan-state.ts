import type { Cell, Finding, ScanEvent, ScanResult } from "./types";

export type ScanStatus = "idle" | "running" | "finished" | "failed" | "lagged";

/** Everything the matrix and findings views need, built from SSE events. */
export interface ScanState {
  id: string | null;
  status: ScanStatus;
  /** Role columns: the order of the first streamed row (the policy's order). */
  roles: string[];
  /** Rule rows in first-seen order. */
  rules: string[];
  resources: Record<string, string>;
  /** Keyed by `${rule_id}|${role}`. */
  cells: Record<string, Cell>;
  findings: Finding[];
  tools?: string;
  message?: string;
  /** Present once the saved scan has been loaded from the API. */
  result?: ScanResult;
}

export const cellKey = (ruleId: string, role: string) => `${ruleId}|${role}`;

export function emptyScan(): ScanState {
  return { id: null, status: "idle", roles: [], rules: [], resources: {}, cells: {}, findings: [] };
}

function addCell(s: ScanState, c: Cell): ScanState {
  const rules = s.rules.includes(c.rule_id) ? s.rules : [...s.rules, c.rule_id];
  const roles = s.roles.includes(c.role) ? s.roles : [...s.roles, c.role];
  return {
    ...s,
    rules,
    roles,
    resources: { ...s.resources, [c.rule_id]: c.resource },
    cells: { ...s.cells, [cellKey(c.rule_id, c.role)]: c },
  };
}

/** Pure reducer: apply one engine event. Events for another scan are ignored. */
export function reduce(s: ScanState, e: ScanEvent): ScanState {
  if (e.type === "scan_started") return { ...emptyScan(), id: e.scan_id, status: "running" };
  if (s.id === null && e.type === "scan_failed") return { ...emptyScan(), id: e.scan_id, status: "failed", message: e.message };
  if (e.scan_id !== s.id) return s;
  switch (e.type) {
    case "tools_listed":
      return { ...s, tools: e.message };
    case "cell":
      return e.cell ? addCell(s, e.cell) : s;
    case "finding":
      if (!e.finding || s.findings.some((f) => f.id === e.finding!.id)) return s;
      return { ...s, findings: [...s.findings, e.finding] };
    case "scan_finished":
      return { ...s, status: "finished", message: e.message };
    case "scan_failed":
      return { ...s, status: "failed", message: e.message };
    case "stream_lagged":
      return { ...s, status: "lagged", message: e.message };
  }
  return s;
}

/** A saved scan, as a finished state. Its declared role order wins. */
export function fromResult(r: ScanResult): ScanState {
  let s: ScanState = { ...emptyScan(), id: r.id, status: "finished", roles: [...r.roles] };
  for (const c of r.cells) s = addCell(s, c);
  return { ...s, findings: r.findings, result: r };
}

export interface MatrixRow {
  ruleId: string;
  resource: string;
}
export interface MatrixGroup {
  title: string;
  rows: MatrixRow[];
}

const GROUPS: { title: string; match: (ruleId: string, resource: string) => boolean }[] = [
  { title: "REST endpoints", match: (id, res) => !id.startsWith("probe-") && !res.startsWith("mcp:") },
  { title: "MCP tools", match: (id, res) => !id.startsWith("probe-") && res.startsWith("mcp:") },
  { title: "Identity probes", match: (id) => id.startsWith("probe-") },
];

/** Rows grouped by what they test, keeping first-seen order; empty groups omitted. */
export function matrixGroups(s: ScanState): MatrixGroup[] {
  return GROUPS.map((g) => ({
    title: g.title,
    rows: s.rules.filter((id) => g.match(id, s.resources[id] ?? "")).map((id) => ({ ruleId: id, resource: s.resources[id] ?? "" })),
  })).filter((g) => g.rows.length > 0);
}
