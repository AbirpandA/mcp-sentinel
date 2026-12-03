import { describe, expect, it } from "vitest";
import { sortFindings } from "./format";
import type { Finding } from "./types";

const f = (id: string, severity: Finding["severity"]): Finding => ({
  id, severity, owasp_mcp_id: "MCP07", category: "X", title: "", resource: "", expected: "", observed: "", remediation_snippet: "",
});

describe("sortFindings", () => {
  it("orders worst first, then by id, without mutating the input", () => {
    const input = [f("b", "low"), f("z", "critical"), f("a", "low"), f("m", "info"), f("c", "high")];
    expect(sortFindings(input).map((x) => x.id)).toEqual(["z", "c", "a", "b", "m"]);
    expect(input[0].id).toBe("b");
  });
});
