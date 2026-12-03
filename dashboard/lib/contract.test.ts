// The engine ↔ dashboard contract. The engine writes contract/*.json from
// its real Go types and scoring (engine/internal/report/contract_test.go);
// this test fails if lib/types.ts, lib/score.ts or the event reducer drift
// from it. After an intended contract change: regenerate the fixtures with
// `go test ./internal/report -run Contract -update`, then update types.ts.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { hopModel } from "./hop";
import { emptyScan, fromResult, reduce } from "./scan-state";
import { grade, owaspSummary, score } from "./score";
import type { Cell, CellVerdict, Finding, ScanEvent, ScanResult, Severity, Target, ToolReport, ToolStatus } from "./types";

const load = <T>(name: string): T => JSON.parse(readFileSync(new URL(`../../contract/${name}`, import.meta.url), "utf8")) as T;
const result = load<ScanResult>("scan-result.json");
const events = load<ScanEvent[]>("scan-events.json");

type Presence = "required" | "optional";
// `satisfies` makes the compiler insist each map lists exactly the type's fields.
const resultKeys = {
  id: "required", started_at: "required", finished_at: "required", target: "required", score: "required", grade: "required",
  roles: "required", tools: "required", cells: "required", findings: "required", owasp_summary: "required", errors: "optional",
} satisfies Record<keyof ScanResult, Presence>;
const targetKeys = { base_url: "required", mcp_url: "optional", openapi: "optional", policy: "required" } satisfies Record<keyof Target, Presence>;
const toolKeys = { name: "required", sha256: "required", pinned_sha256: "optional", status: "required" } satisfies Record<keyof ToolReport, Presence>;
const cellKeys = {
  rule_id: "required", resource: "required", role: "required", expected: "required", status: "required", verdict: "required", detail: "optional",
} satisfies Record<keyof Cell, Presence>;
const findingKeys = {
  id: "required", severity: "required", owasp_mcp_id: "required", category: "required", title: "required", resource: "required",
  role: "optional", rule_id: "optional", expected: "required", observed: "required", remediation_snippet: "required",
  diff: "optional", evidence: "optional",
} satisfies Record<keyof Finding, Presence>;
const eventKeys = { type: "required", scan_id: "required", cell: "optional", finding: "optional", message: "optional" } satisfies Record<keyof ScanEvent, Presence>;

const severities: Severity[] = ["critical", "high", "medium", "low", "info"];
const verdicts: CellVerdict[] = ["PASS", "FAIL", "ERROR"];
const toolStatuses: ToolStatus[] = ["PINNED", "MATCH", "DRIFT", "NEW", "REMOVED"];

/** Every field the engine sent is known; required ones are present; every declared field occurs somewhere. */
function checkShape(what: string, objects: object[], keys: Record<string, Presence>) {
  const seen = new Set<string>();
  for (const o of objects) {
    for (const k of Object.keys(o)) {
      expect(keys, `${what}: engine sends "${k}", which lib/types.ts doesn't declare`).toHaveProperty(k);
      seen.add(k);
    }
    for (const [k, p] of Object.entries(keys)) if (p === "required") expect(o, `${what}: required "${k}" missing`).toHaveProperty(k);
  }
  for (const k of Object.keys(keys)) expect(seen.has(k), `${what}: lib/types.ts declares "${k}" but the engine never sends it`).toBe(true);
}

describe("engine ↔ dashboard contract", () => {
  it("lib/types.ts matches the engine's JSON field by field", () => {
    checkShape("ScanResult", [result], resultKeys);
    checkShape("Target", [result.target], targetKeys);
    checkShape("ToolReport", result.tools, toolKeys);
    checkShape("Cell", result.cells, cellKeys);
    checkShape("Finding", result.findings, findingKeys);
    checkShape("Event", events, eventKeys);
  });

  it("enum values are ones the dashboard knows", () => {
    for (const f of result.findings) expect(severities).toContain(f.severity);
    for (const c of result.cells) expect(verdicts).toContain(c.verdict);
    for (const t of result.tools) expect(toolStatuses).toContain(t.status);
  });

  it("the ported score, grade and OWASP summary agree with the engine", () => {
    expect(score(result.findings)).toBe(result.score);
    expect(grade(result.score)).toBe(result.grade);
    expect(owaspSummary(result.findings)).toEqual(result.owasp_summary);
  });

  it("replaying the event stream rebuilds the saved scan's matrix", () => {
    const live = events.reduce(reduce, emptyScan());
    const saved = fromResult(result);
    expect(live.status).toBe("finished");
    expect(live.roles).toEqual(saved.roles);
    expect(live.rules).toEqual(saved.rules);
    expect(live.cells).toEqual(saved.cells);
    expect(live.findings.map((f) => f.id)).toEqual(saved.findings.map((f) => f.id));
  });

  it("identity evidence feeds the hop view", () => {
    const withHop = result.findings.find((f) => f.evidence?.hop);
    expect(withHop && hopModel(withHop)?.effective).toBe("svc-mcp");
  });
});
