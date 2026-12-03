"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { ScoreTrend } from "@/components/ScoreTrend";
import { api } from "@/lib/api";
import type { ScanSummary, Severity } from "@/lib/types";

const SEVS: Severity[] = ["critical", "high", "medium", "low"];
const time = (iso: string) => (iso ? new Date(iso).toLocaleString() : "In progress");

export default function HistoryPage() {
  const [scans, setScans] = useState<ScanSummary[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.listScans().then(setScans).catch((e: Error) => setError(e.message));
  }, []);

  return (
    <main className="mx-auto flex max-w-[1100px] flex-col gap-6 px-4 py-5 sm:px-6">
      <header className="flex items-baseline justify-between border-b border-line pb-4">
        <Link href="/" className="text-lg font-semibold tracking-tight">MCP Sentinel</Link>
        <Link href="/" className="text-sm text-muted hover:text-ink">Back to the control room</Link>
      </header>
      <h1 className="text-2xl font-semibold">Scan history</h1>
      {error && <div role="alert" className="rounded-lg border border-fail/50 bg-fail/10 px-4 py-3 text-sm">{error}</div>}
      {scans && scans.length === 0 && <p className="text-muted">No scans yet. Run one from the control room and it will appear here.</p>}
      {scans && scans.length > 0 && (
        <>
          <section className="rounded-xl border border-line bg-surface p-4">
            <h2 className="mb-2 text-base font-semibold">Posture score per scan</h2>
            <ScoreTrend scans={scans} />
          </section>
          <section className="overflow-x-auto rounded-xl border border-line bg-surface">
            <table className="w-full text-left text-sm">
              <thead className="text-muted">
                <tr>
                  <th className="px-4 py-3 font-medium">Started</th>
                  <th className="px-4 py-3 font-medium">Score</th>
                  {SEVS.map((s) => <th key={s} className="px-4 py-3 font-medium capitalize">{s}</th>)}
                  <th className="px-4 py-3" />
                </tr>
              </thead>
              <tbody>
                {scans.map((s) => (
                  <tr key={s.id} className="border-t border-line">
                    <td className="px-4 py-2.5">{time(s.started_at)}</td>
                    <td className="px-4 py-2.5 tabular-nums">{s.status === "running" ? <span className="text-identity">Scanning</span> : <>{s.score} <span className="text-muted">{s.grade}</span></>}</td>
                    {SEVS.map((sev) => (
                      <td key={sev} className={`px-4 py-2.5 tabular-nums ${s.finding_counts[sev] ? (sev === "critical" || sev === "high" ? "text-fail" : "text-error") : "text-muted"}`}>
                        {s.finding_counts[sev] ?? 0}
                      </td>
                    ))}
                    <td className="px-4 py-2.5 text-right">
                      {s.status === "done" && <Link href={`/?scan=${encodeURIComponent(s.id)}`} className="text-identity hover:underline">Open</Link>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        </>
      )}
    </main>
  );
}
