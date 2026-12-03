import type { Finding, Severity } from "./types";

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

export const severityLabel: Record<Severity, string> = {
  critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info",
};

/** Worst first, then by id: the same order as the engine's reports. */
export function sortFindings(fs: Finding[]): Finding[] {
  return [...fs].sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) || a.id.localeCompare(b.id));
}

/** Plain-language names for finding categories. */
export const categoryLabel: Record<string, string> = {
  AUTHZ_VIOLATION: "Access allowed that should be denied",
  POLICY_MISMATCH: "Access denied that should be allowed",
  DATA_LEAK: "Sensitive fields in the response",
  SCHEMA_DRIFT: "Tool changed after approval",
  TOOL_POISONING: "Hidden instructions in a tool",
  HYGIENE: "Tool metadata problem",
  COVERAGE: "Not covered by a rule",
  CROSS_TENANT_LEAK: "Rows from another tenant",
  DELEGATION_BYPASS: "MCP grants more than the API",
  SESSION_HIJACK: "Session usable by another user",
  TOKEN_AUDIENCE: "Token for another service accepted",
};
