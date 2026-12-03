import { describe, expect, it } from "vitest";
import { findingForCell } from "./select";
import type { Finding } from "./types";

const f = (id: string, category: string, rule_id: string, role?: string, severity: Finding["severity"] = "high"): Finding => ({
  id, category, rule_id, role, severity, owasp_mcp_id: "MCP07", title: "", resource: "", expected: "", observed: "", remediation_snippet: "",
});

describe("findingForCell", () => {
  const fs = [
    f("XTENANT-mcp-list-user_b", "CROSS_TENANT_LEAK", "mcp-list", "user_b", "critical"),
    f("DELEGATION-mcp-list-user_b", "DELEGATION_BYPASS", "mcp-list", "user_b", "critical"),
    f("AUTHZ-rest-x-user_a", "AUTHZ_VIOLATION", "rest-x", "user_a"),
    f("SESSION-HIJACK-user_b", "SESSION_HIJACK", "probe-session-binding", "user_b", "critical"),
    f("COVERAGE-x", "COVERAGE", "mcp-list", undefined, "info"),
  ];

  it("prefers the delegation explanation for a cell with several findings", () => {
    expect(findingForCell(fs, "mcp-list", "user_b")?.id).toBe("DELEGATION-mcp-list-user_b");
  });
  it("matches rule and role", () => {
    expect(findingForCell(fs, "rest-x", "user_a")?.id).toBe("AUTHZ-rest-x-user_a");
    expect(findingForCell(fs, "probe-session-binding", "user_b")?.id).toBe("SESSION-HIJACK-user_b");
  });
  it("returns undefined for a passing cell and never picks info notes", () => {
    expect(findingForCell(fs, "rest-x", "admin")).toBeUndefined();
    expect(findingForCell(fs, "mcp-list", "admin")).toBeUndefined();
  });
});

describe("defaultFinding", () => {
  it("opens the strongest identity finding first, then the worst", async () => {
    const { defaultFinding } = await import("./select");
    const fs = [
      f("AUTHZ-mcp-export-payroll-admin-only-unauthenticated", "AUTHZ_VIOLATION", "mcp-export", "unauthenticated", "critical"),
      f("XTENANT-mcp-list-user_a", "CROSS_TENANT_LEAK", "mcp-list", "user_a", "critical"),
      f("DELEGATION-mcp-list-user_b", "DELEGATION_BYPASS", "mcp-list", "user_b", "critical"),
      f("DELEGATION-mcp-list-user_a", "DELEGATION_BYPASS", "mcp-list", "user_a", "critical"),
    ];
    expect(defaultFinding(fs)?.id).toBe("DELEGATION-mcp-list-user_a");
    expect(defaultFinding([fs[0]])?.id).toBe(fs[0].id);
    expect(defaultFinding([])).toBeUndefined();
  });
});
