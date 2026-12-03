"use client";

import { useSearchParams } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import { api, type DemoAction } from "@/lib/api";
import { defaultFinding, findingForCell } from "@/lib/select";
import { sortFindings } from "@/lib/format";
import { useScan } from "@/lib/use-scan";
import { FindingDetail } from "./FindingDetail";
import { FindingsList } from "./FindingsList";
import { Matrix } from "./Matrix";
import { ScoreSummary } from "./ScoreSummary";
import { TopBar } from "./TopBar";

export function ControlRoom() {
  const { state, error, setError, start, load } = useScan();
  const params = useSearchParams();
  const [selectedId, setSelectedId] = useState<string>();
  const [selectedCell, setSelectedCell] = useState<{ rule: string; role: string }>();
  const [busyAction, setBusyAction] = useState(false);

  // /?scan=<id> opens a saved scan (linked from History).
  const scanParam = params.get("scan");
  useEffect(() => {
    if (scanParam) void load(scanParam);
  }, [scanParam, load]);

  const running = state.status === "running" || state.status === "lagged";
  const busy = running || busyAction;
  const findings = useMemo(() => sortFindings(state.findings.filter((f) => f.severity !== "info")), [state.findings]);
  const selected = findings.find((f) => f.id === selectedId) ?? (state.status === "finished" ? defaultFinding(findings) : undefined);

  async function runDemo(action: DemoAction | null) {
    setBusyAction(true);
    setSelectedId(undefined);
    setSelectedCell(undefined);
    try {
      if (action) await api.demo(action);
      await start();
    } catch (e) {
      const msg = (e as Error).message;
      setError(msg.includes("404") ? "Demo controls are off. Start the engine with --sandbox-url http://localhost:4000 to use them." : msg);
    } finally {
      setBusyAction(false);
    }
  }

  return (
    <main className="mx-auto flex max-w-[1500px] flex-col gap-6 px-4 py-5 sm:px-6">
      <TopBar
        status={state.status}
        target={state.result?.target.base_url}
        busy={busy}
        reportUrl={state.status === "finished" && state.id ? api.reportUrl(state.id) : undefined}
        onScan={() => runDemo(null)}
        onRugPull={() => runDemo("rug-pull")}
        onFix={() => runDemo("patch")}
        onReset={async () => {
          setBusyAction(true);
          try {
            await api.demo("vulnerable");
            await api.demo("restore");
          } catch (e) {
            setError((e as Error).message);
          } finally {
            setBusyAction(false);
          }
        }}
      />

      {error && (
        <div role="alert" className="rounded-lg border border-fail/50 bg-fail/10 px-4 py-3 text-sm">
          {error}
        </div>
      )}
      {state.status === "failed" && state.message && (
        <div role="alert" className="rounded-lg border border-fail/50 bg-fail/10 px-4 py-3 text-sm">
          The scan couldn't run: {state.message}
        </div>
      )}

      {state.status === "idle" ? (
        <section className="flex flex-col items-start gap-3 rounded-xl border border-line bg-surface px-6 py-10">
          <h1 className="text-2xl font-semibold">Does each user's identity survive the hop?</h1>
          <p className="max-w-[62ch] text-muted">
            A scan calls the target as every test user, directly through its API and through its MCP server, and checks
            each response against your policy, down to the rows that come back. Results appear here as each check finishes.
          </p>
          <button type="button" onClick={() => runDemo(null)} disabled={busy} className="mt-2 rounded-md bg-identity px-4 py-2 font-medium text-canvas">
            Run the first scan
          </button>
        </section>
      ) : (
        <>
          <ScoreSummary state={state} />
          <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_minmax(420px,520px)]">
            <section aria-label="Permission matrix" className="print-plain min-w-0 rounded-xl border border-line bg-surface p-4">
              <div className="flex flex-wrap items-baseline justify-between gap-x-4">
                <h2 className="text-base font-semibold">Permission matrix</h2>
                <p className="text-xs text-muted">Each cell: status code returned, and what the policy expects</p>
              </div>
              <Matrix
                state={state}
                selected={selectedCell}
                onSelect={(rule, role) => {
                  setSelectedCell({ rule, role });
                  const f = findingForCell(state.findings, rule, role);
                  if (f) setSelectedId(f.id);
                }}
              />
            </section>
            <aside className="flex min-w-0 flex-col gap-4">
              <section aria-label="Findings" className="print-plain rounded-xl border border-line bg-surface p-3">
                <h2 className="px-2 pb-2 text-base font-semibold">Findings</h2>
                <div className="max-h-72 overflow-y-auto">
                  <FindingsList findings={state.findings} selected={selected?.id} onSelect={setSelectedId} finished={state.status === "finished"} />
                </div>
              </section>
              {selected && (
                <section className="print-plain rounded-xl border border-line bg-surface p-4">
                  <FindingDetail finding={selected} />
                </section>
              )}
            </aside>
          </div>
        </>
      )}
    </main>
  );
}
