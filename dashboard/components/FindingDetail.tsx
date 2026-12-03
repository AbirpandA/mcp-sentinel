import { categoryLabel, severityLabel } from "@/lib/format";
import type { Finding } from "@/lib/types";
import { CopyButton } from "./CopyButton";
import { HopView } from "./HopView";

const sevColor: Record<string, string> = {
  critical: "bg-fail text-canvas", high: "bg-fail/20 text-fail", medium: "bg-error/20 text-error", low: "bg-raised text-muted", info: "bg-raised text-muted",
};

export function FindingDetail({ finding }: { finding: Finding }) {
  return (
    <article className="flex flex-col gap-4" aria-labelledby="finding-title">
      <header>
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <span className={`rounded px-2 py-0.5 font-medium ${sevColor[finding.severity]}`}>{severityLabel[finding.severity]}</span>
          <span className="text-muted">{finding.owasp_mcp_id}</span>
          <span className="text-muted">{categoryLabel[finding.category] ?? finding.category}</span>
        </div>
        <h2 id="finding-title" className="mt-2 text-xl font-semibold leading-snug">{finding.title}</h2>
        <p className="mt-1 font-mono text-xs text-muted">{finding.id}</p>
      </header>

      <HopView finding={finding} />

      <div className="grid gap-3 sm:grid-cols-2">
        <section className="print-plain rounded-lg border border-line bg-surface p-3">
          <h3 className="text-sm font-medium text-pass">Expected</h3>
          <p className="mt-1 text-[15px] leading-relaxed">{finding.expected}</p>
        </section>
        <section className="print-plain rounded-lg border border-fail/40 bg-surface p-3">
          <h3 className="text-sm font-medium text-fail">Observed</h3>
          <p className="mt-1 text-[15px] leading-relaxed">{finding.observed}</p>
        </section>
      </div>

      {finding.diff && finding.diff.length > 0 && (
        <section>
          <h3 className="text-sm font-medium text-muted">What changed in the tool</h3>
          <div className="mt-2 overflow-x-auto rounded-lg border border-line">
            <table className="w-full text-left text-sm">
              <thead className="bg-surface text-muted">
                <tr><th className="px-3 py-2 font-medium">Field</th><th className="px-3 py-2 font-medium">Pinned</th><th className="px-3 py-2 font-medium">Now</th></tr>
              </thead>
              <tbody>
                {finding.diff.map((c) => (
                  <tr key={c.path} className="border-t border-line align-top">
                    <td className="px-3 py-2 font-mono text-xs">{c.path}</td>
                    <td className="px-3 py-2 font-mono text-xs text-muted whitespace-pre-wrap break-words">{c.before ?? "—"}</td>
                    <td className="px-3 py-2 font-mono text-xs text-fail whitespace-pre-wrap break-words">{c.after ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      <section>
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-medium text-muted">How to fix it</h3>
          <CopyButton text={finding.remediation_snippet} />
        </div>
        <pre className="print-plain mt-2 max-h-80 overflow-auto rounded-lg border border-line bg-canvas p-3 font-mono text-[13px] leading-relaxed text-ink">
          {finding.remediation_snippet}
        </pre>
      </section>
    </article>
  );
}
