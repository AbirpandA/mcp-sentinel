import { describe, expect, it } from "vitest";
import { emptyScan, fromResult, matrixGroups, reduce } from "./scan-state";
import type { Cell, Finding, ScanEvent, ScanResult } from "./types";

const cell = (rule_id: string, resource: string, role: string, verdict: Cell["verdict"] = "PASS", status = 200): Cell => ({
  rule_id, resource, role, expected: "allow", status, verdict,
});
const finding = (id: string, rule_id = "r1"): Finding => ({
  id, severity: "high", owasp_mcp_id: "MCP07", category: "AUTHZ_VIOLATION", title: id, resource: "GET /x",
  rule_id, expected: "deny", observed: "200", remediation_snippet: "fix",
});
const ev = (e: Omit<ScanEvent, "scan_id">, scan_id = "s1"): ScanEvent => ({ scan_id, ...e });

function play(events: ScanEvent[]) {
  return events.reduce(reduce, emptyScan());
}

describe("reduce", () => {
  it("builds the matrix from streamed events", () => {
    const s = play([
      ev({ type: "scan_started" }),
      ev({ type: "tools_listed", message: "7 tools" }),
      ev({ type: "cell", cell: cell("rest-me", "GET /api/me", "admin") }),
      ev({ type: "cell", cell: cell("rest-me", "GET /api/me", "user_b", "FAIL") }),
      ev({ type: "cell", cell: cell("mcp-list", "mcp:list_invoices", "admin") }),
      ev({ type: "finding", finding: finding("AUTHZ-rest-me-user_b", "rest-me") }),
    ]);
    expect(s.id).toBe("s1");
    expect(s.status).toBe("running");
    expect(s.tools).toBe("7 tools");
    expect(s.roles).toEqual(["admin", "user_b"]);
    expect(s.rules).toEqual(["rest-me", "mcp-list"]);
    expect(s.cells["rest-me|user_b"].verdict).toBe("FAIL");
    expect(s.findings.map((f) => f.id)).toEqual(["AUTHZ-rest-me-user_b"]);
  });

  it("keeps role order from the first row and appends roles seen later", () => {
    const s = play([
      ev({ type: "scan_started" }),
      ev({ type: "cell", cell: cell("r1", "GET /a", "admin") }),
      ev({ type: "cell", cell: cell("r1", "GET /a", "user_a") }),
      ev({ type: "cell", cell: cell("probe-session-binding", "mcp session: x", "user_a") }),
      ev({ type: "cell", cell: cell("r2", "GET /b", "anon") }),
    ]);
    expect(s.roles).toEqual(["admin", "user_a", "anon"]);
  });

  it("ignores duplicate findings and events for other scans", () => {
    const s = play([
      ev({ type: "scan_started" }),
      ev({ type: "finding", finding: finding("F1") }),
      ev({ type: "finding", finding: finding("F1") }),
      ev({ type: "cell", cell: cell("r9", "GET /z", "admin") }, "other-scan"),
    ]);
    expect(s.findings).toHaveLength(1);
    expect(s.rules).toEqual([]);
  });

  it("a new scan_started resets the state", () => {
    const s = play([
      ev({ type: "scan_started" }),
      ev({ type: "cell", cell: cell("r1", "GET /a", "admin") }),
      ev({ type: "scan_started" }, "s2"),
    ]);
    expect(s.id).toBe("s2");
    expect(s.rules).toEqual([]);
  });

  it.each([
    ["scan_finished", "finished", "score 20"],
    ["scan_failed", "failed", "policy roles.yaml: no roles defined"],
    ["stream_lagged", "lagged", "client fell behind; reconnect"],
  ] as const)("%s sets status %s and keeps the message", (type, status, message) => {
    const s = play([ev({ type: "scan_started" }), ev({ type, message })]);
    expect(s.status).toBe(status);
    expect(s.message).toBe(message);
  });

  it("scan_failed for a scan we haven't seen still shows the failure", () => {
    const s = play([ev({ type: "scan_failed", message: "boom" })]);
    expect(s.id).toBe("s1");
    expect(s.status).toBe("failed");
  });
});

describe("fromResult", () => {
  it("loads a saved scan as a finished state", () => {
    const r: ScanResult = {
      id: "s9", started_at: "", finished_at: "", target: { base_url: "http://x", policy: "p" },
      score: 90, grade: "A", roles: ["admin", "user_a"], tools: [],
      cells: [cell("r1", "GET /a", "user_a"), cell("r1", "GET /a", "admin")],
      findings: [finding("F1")], owasp_summary: { MCP07: 1 },
    };
    const s = fromResult(r);
    expect(s.status).toBe("finished");
    expect(s.roles).toEqual(["admin", "user_a"]); // the result's declared order wins
    expect(s.rules).toEqual(["r1"]);
    expect(s.result).toBe(r);
  });
});

describe("matrixGroups", () => {
  it("groups rows into REST endpoints, MCP tools and identity probes, keeping order", () => {
    const s = play([
      ev({ type: "scan_started" }),
      ev({ type: "cell", cell: cell("mcp-list", "mcp:list_invoices", "admin") }),
      ev({ type: "cell", cell: cell("rest-list", "GET /api/invoices", "admin") }),
      ev({ type: "cell", cell: cell("probe-session-binding", "mcp session: http://x/mcp/stateful", "user_a") }),
      ev({ type: "cell", cell: cell("rest-me", "GET /api/me", "admin") }),
    ]);
    const groups = matrixGroups(s);
    expect(groups.map((g) => [g.title, g.rows.map((r) => r.ruleId)])).toEqual([
      ["REST endpoints", ["rest-list", "rest-me"]],
      ["MCP tools", ["mcp-list"]],
      ["Identity probes", ["probe-session-binding"]],
    ]);
    expect(groups[0].rows[0].resource).toBe("GET /api/invoices");
  });

  it("omits empty groups", () => {
    const s = play([ev({ type: "scan_started" }), ev({ type: "cell", cell: cell("r", "GET /a", "admin") })]);
    expect(matrixGroups(s).map((g) => g.title)).toEqual(["REST endpoints"]);
  });
});
