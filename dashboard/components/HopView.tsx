import { hopModel } from "@/lib/hop";
import type { Finding } from "@/lib/types";

/**
 * The Identity Hop view: who the request started as, and who the system
 * ended up acting as. The final identity is drawn in the failure colour
 * because, on a finding, it is the identity that should not have been used.
 */
export function HopView({ finding }: { finding: Finding }) {
  const m = hopModel(finding);
  if (!m) return null;
  return (
    <section aria-label="Identity hop" className="print-plain rounded-lg border border-line bg-canvas p-4">
      <h3 className="text-sm font-medium text-muted">Identity at each hop</h3>
      <ol className="mt-3 flex flex-wrap items-stretch gap-2">
        {m.steps.map((s, i) => (
          <li key={i} className="flex items-stretch gap-2">
            {i > 0 && (
              <span aria-hidden className="self-center text-muted">
                <svg width="28" height="12" viewBox="0 0 28 12"><path d="M0 6h24m-5-5 5 5-5 5" fill="none" stroke="currentColor" strokeWidth="1.5" /></svg>
              </span>
            )}
            <div
              className={`min-w-32 rounded-md border px-3 py-2 ${s.effective ? "border-fail bg-fail/10" : "border-line bg-surface"}`}
            >
              <div className="text-xs text-muted">{s.label}</div>
              <div className={`mt-0.5 text-lg font-semibold ${s.effective ? "text-fail" : "text-identity"}`}>{s.identity}</div>
            </div>
          </li>
        ))}
      </ol>
      {m.foreignRows.length > 0 && (
        <div className="mt-4">
          <div className="text-sm text-muted">
            Rows {m.caller} received that belong to someone else
          </div>
          <ul className="mt-2 flex flex-wrap gap-1.5">
            {m.foreignRows.map((id) => (
              <li key={id} className="rounded border border-fail/50 px-2 py-0.5 font-mono text-sm text-fail">
                {id}
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}
