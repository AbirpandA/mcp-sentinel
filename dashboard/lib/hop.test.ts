import { describe, expect, it } from "vitest";
import { hopModel } from "./hop";
import type { Finding } from "./types";

const base: Finding = {
  id: "DELEGATION-mcp-list-user_b", severity: "critical", owasp_mcp_id: "MCP01", category: "DELEGATION_BYPASS",
  title: "t", resource: "mcp:list_invoices", role: "user_b", expected: "", observed: "", remediation_snippet: "",
};

describe("hopModel", () => {
  it("returns null without hop evidence", () => {
    expect(hopModel(base)).toBeNull();
    expect(hopModel({ ...base, evidence: { rows_foreign: ["inv-1"] } })).toBeNull();
  });

  it("marks the identity the system finally acted as", () => {
    const m = hopModel({
      ...base,
      evidence: {
        hop: [{ hop: "agent → mcp", identity: "user_b" }, { hop: "backend authorized as", identity: "svc-mcp" }],
        rows_foreign: ["inv-1001", "inv-3001"],
      },
    })!;
    expect(m.steps.map((s) => [s.label, s.identity, s.effective])).toEqual([
      ["agent → mcp", "user_b", false],
      ["backend authorized as", "svc-mcp", true],
    ]);
    expect(m.caller).toBe("user_b");
    expect(m.effective).toBe("svc-mcp");
    expect(m.foreignRows).toEqual(["inv-1001", "inv-3001"]);
  });

  it("handles the three-step session hijack chain", () => {
    const m = hopModel({
      ...base, category: "SESSION_HIJACK",
      evidence: { hop: [
        { hop: "session created by", identity: "user_a" },
        { hop: "request authenticated as", identity: "user_b" },
        { hop: "served as", identity: "u-alice" },
      ] },
    })!;
    expect(m.steps).toHaveLength(3);
    expect(m.steps.filter((s) => s.effective).map((s) => s.identity)).toEqual(["u-alice"]);
    expect(m.caller).toBe("user_a");
    expect(m.foreignRows).toEqual([]);
  });
});
