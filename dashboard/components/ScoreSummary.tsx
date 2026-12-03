import type { ScanState } from "@/lib/scan-state";
import { liveGrade, owaspSummary, score } from "@/lib/score";

const gradeColor = (g: string) =>
  g === "INCOMPLETE" ? "text-error" : g === "A" ? "text-pass" : g === "B" || g === "C" ? "text-error" : "text-fail";

export function ScoreSummary({ state }: { state: ScanState }) {
  const r = state.result;
  const s = r ? r.score : score(state.findings);
  const g = r ? r.grade : liveGrade(s, Object.values(state.cells));
  const owasp = r ? r.owasp_summary : owaspSummary(state.findings);
  const cells = Object.values(state.cells);
  const failed = cells.filter((c) => c.verdict === "FAIL").length;
  const ids = Object.keys(owasp).sort();

  return (
    <section aria-label="Posture score" className="print-plain flex flex-wrap items-end gap-x-10 gap-y-4 rounded-xl border border-line bg-surface px-6 py-5">
      <div>
        <div className="text-sm text-muted">{state.status === "running" ? "Score so far" : "Posture score"}</div>
        <div className="mt-1 flex items-baseline gap-3">
          {g === "INCOMPLETE" ? (
            <span className="text-5xl font-semibold text-error">Incomplete</span>
          ) : (
            <>
              <span className="text-6xl font-semibold leading-none tabular-nums">{s}</span>
              <span className="text-muted">/ 100</span>
              <span className={`text-4xl font-semibold ${gradeColor(g)}`}>{g}</span>
            </>
          )}
        </div>
      </div>
      <dl className="flex flex-wrap gap-x-8 gap-y-3 text-sm">
        <div><dt className="text-muted">Checks</dt><dd className="mt-1 text-2xl tabular-nums">{cells.length}</dd></div>
        <div><dt className="text-muted">Failed</dt><dd className={`mt-1 text-2xl tabular-nums ${failed ? "text-fail" : ""}`}>{failed}</dd></div>
        <div><dt className="text-muted">Findings</dt><dd className="mt-1 text-2xl tabular-nums">{state.findings.filter((f) => f.severity !== "info").length}</dd></div>
      </dl>
      {ids.length > 0 && (
        <ul aria-label="Findings by OWASP MCP category" className="flex flex-wrap gap-1.5">
          {ids.map((id) => (
            <li key={id} className="rounded-md border border-line bg-canvas px-2.5 py-1 text-sm">
              {id} <span className="text-muted">×{owasp[id]}</span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
