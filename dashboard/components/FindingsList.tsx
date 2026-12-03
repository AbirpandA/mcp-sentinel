import { sortFindings } from "@/lib/format";
import type { Finding } from "@/lib/types";

const dot: Record<string, string> = { critical: "bg-fail", high: "bg-fail/60", medium: "bg-error", low: "bg-muted", info: "bg-line" };

export function FindingsList({ findings, selected, onSelect, finished }: { findings: Finding[]; selected?: string; onSelect: (id: string) => void; finished: boolean }) {
  const real = sortFindings(findings.filter((f) => f.severity !== "info"));
  if (real.length === 0)
    return <p className="px-2 text-sm text-muted">{finished ? "No findings. Every check passed." : "Findings appear here as checks fail."}</p>;
  return (
    <ul className="flex flex-col">
      {real.map((f) => (
        <li key={f.id}>
          <button
            type="button"
            onClick={() => onSelect(f.id)}
            aria-current={f.id === selected}
            className={`flex w-full items-start gap-2.5 rounded-md px-2 py-1.5 text-left text-sm hover:bg-raised ${f.id === selected ? "bg-raised" : ""}`}
          >
            <span aria-hidden className={`mt-1.5 size-2 shrink-0 rounded-full ${dot[f.severity]}`} />
            <span className="min-w-0">
              <span className="block truncate">{f.title}</span>
              <span className="block truncate text-xs text-muted">{f.owasp_mcp_id} {f.role ? `as ${f.role}` : ""}</span>
            </span>
          </button>
        </li>
      ))}
    </ul>
  );
}
