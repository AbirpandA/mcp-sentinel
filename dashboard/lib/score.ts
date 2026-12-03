import type { Cell, Finding, Severity } from "./types";

// Port of engine/internal/report/score.go. Keep the two in step.
const WEIGHTS: Record<Severity, number> = { critical: 20, high: 10, medium: 5, low: 2, info: 0 };
const RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

/** 0-100: each affected rule (or tool) deducts once, at its worst severity. */
export function score(findings: Finding[]): number {
  const worst = new Map<string, Severity>();
  for (const f of findings) {
    const key = f.rule_id || `${f.category}|${f.resource}`;
    const cur = worst.get(key);
    if (!cur || RANK[f.severity] > RANK[cur]) worst.set(key, f.severity);
  }
  let s = 100;
  for (const sev of worst.values()) s -= WEIGHTS[sev];
  return Math.max(0, s);
}

export function grade(s: number): string {
  if (s >= 90) return "A";
  if (s >= 80) return "B";
  if (s >= 70) return "C";
  if (s >= 50) return "D";
  return "F";
}

/** Grade while streaming: an errored check means the scan can't be trusted yet. */
export function liveGrade(s: number, cells: Cell[]): string {
  return cells.some((c) => c.verdict === "ERROR") ? "INCOMPLETE" : grade(s);
}

/** Non-info findings per OWASP MCP id. */
export function owaspSummary(findings: Finding[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const f of findings) if (f.severity !== "info") out[f.owasp_mcp_id] = (out[f.owasp_mcp_id] ?? 0) + 1;
  return out;
}
