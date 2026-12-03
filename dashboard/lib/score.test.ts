import { describe, expect, it } from "vitest";
import { grade, liveGrade, owaspSummary, score } from "./score";
import type { Cell, Finding } from "./types";

const f = (o: Partial<Finding>): Finding => ({
  id: Math.random().toString(), severity: "high", owasp_mcp_id: "MCP07", category: "AUTHZ_VIOLATION", title: "",
  resource: "", expected: "", observed: "", remediation_snippet: "", ...o,
});

// Mirrors engine/internal/report/score_test.go so live and saved scores agree.
describe("score", () => {
  it("deducts once per resource at its worst severity", () => {
    const fs = [
      f({ rule_id: "r1", severity: "high", owasp_mcp_id: "MCP02" }),
      f({ rule_id: "r1", severity: "critical", owasp_mcp_id: "MCP02" }),
      f({ rule_id: "r2", severity: "medium" }),
      f({ category: "COVERAGE", resource: "x", severity: "info" }),
    ];
    expect(score(fs)).toBe(75);
    expect(grade(75)).toBe("C");
    expect(owaspSummary(fs)).toEqual({ MCP02: 2, MCP07: 1 });
    expect(score([])).toBe(100);
  });

  it("uses category and resource when a finding has no rule", () => {
    const fs = [
      f({ category: "SCHEMA_DRIFT", resource: "mcp:get_invoice", severity: "critical" }),
      f({ category: "TOOL_POISONING", resource: "mcp:get_invoice", severity: "high" }),
    ];
    expect(score(fs)).toBe(70);
  });

  it("never goes below zero", () => {
    expect(score(Array.from({ length: 9 }, (_, i) => f({ rule_id: `r${i}`, severity: "critical" })))).toBe(0);
  });

  it.each([[90, "A"], [89, "B"], [80, "B"], [70, "C"], [50, "D"], [49, "F"]])("grade(%i) = %s", (s, g) => {
    expect(grade(s)).toBe(g);
  });

  it("is incomplete while any cell errored", () => {
    const cells: Cell[] = [{ rule_id: "r", resource: "x", role: "a", expected: "allow", status: 0, verdict: "ERROR" }];
    expect(liveGrade(100, cells)).toBe("INCOMPLETE");
    expect(liveGrade(100, [])).toBe("A");
  });
});
