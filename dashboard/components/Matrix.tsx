import { cellKey, matrixGroups, type ScanState } from "@/lib/scan-state";
import type { Cell } from "@/lib/types";

function CellView({ cell, onSelect, selected }: { cell?: Cell; onSelect: () => void; selected: boolean }) {
  if (!cell) return <td className="px-1 py-1"><div className="h-12 rounded border border-dashed border-line/60" aria-label="not tested" /></td>;
  const tone =
    cell.verdict === "PASS" ? "bg-pass/12 text-pass border-pass/25"
    : cell.verdict === "FAIL" ? "bg-fail text-canvas border-fail font-semibold"
    : "bg-error/10 text-error border-error/60";
  const verdict = cell.verdict === "PASS" ? "passed" : cell.verdict === "FAIL" ? "failed" : "errored";
  return (
    <td className="px-1 py-1">
      <button
        type="button"
        onClick={onSelect}
        title={cell.detail}
        aria-label={`${cell.role}: expected ${cell.expected}, got ${cell.status || "no response"}, ${verdict}`}
        className={`cell-in flex h-12 w-full flex-col items-center justify-center rounded border text-sm leading-tight ${tone} ${selected ? "ring-2 ring-identity ring-offset-2 ring-offset-canvas" : ""}`}
      >
        <span className="text-base">{cell.status || "—"}</span>
        <span className="text-[11px] opacity-80">{cell.expected}</span>
      </button>
    </td>
  );
}

export function Matrix({ state, selected, onSelect }: { state: ScanState; selected?: { rule: string; role: string }; onSelect: (rule: string, role: string) => void }) {
  const groups = matrixGroups(state);
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[640px] table-fixed border-separate border-spacing-0 text-sm">
        <thead>
          <tr>
            <th className="w-[34%] pb-2 text-left font-medium text-muted">Rule</th>
            {state.roles.map((r) => (
              <th key={r} className="truncate px-1 pb-2 text-center font-medium text-muted" title={r}>{r}</th>
            ))}
          </tr>
        </thead>
        {groups.map((g) => (
          <tbody key={g.title}>
            <tr>
              <th colSpan={state.roles.length + 1} className="pt-4 pb-1 text-left text-xs font-medium text-identity">{g.title}</th>
            </tr>
            {g.rows.map((row) => (
              <tr key={row.ruleId}>
                <th scope="row" className="py-1 pr-3 text-left align-middle font-normal">
                  <div className="truncate" title={row.ruleId}>{row.ruleId}</div>
                  <div className="truncate text-xs text-muted" title={row.resource}>{row.resource}</div>
                </th>
                {state.roles.map((role) => (
                  <CellView
                    key={role}
                    cell={state.cells[cellKey(row.ruleId, role)]}
                    selected={selected?.rule === row.ruleId && selected.role === role}
                    onSelect={() => onSelect(row.ruleId, role)}
                  />
                ))}
              </tr>
            ))}
          </tbody>
        ))}
      </table>
    </div>
  );
}
