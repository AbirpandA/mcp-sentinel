import Link from "next/link";
import type { ScanStatus } from "@/lib/scan-state";

const statusText: Record<ScanStatus, string> = {
  idle: "Ready",
  running: "Scanning",
  finished: "Scan finished",
  failed: "Scan failed",
  lagged: "Reconnecting",
};

interface Props {
  status: ScanStatus;
  target?: string;
  busy: boolean;
  reportUrl?: string;
  onScan: () => void;
  onRugPull: () => void;
  onFix: () => void;
  onReset: () => void;
}

const btn = "rounded-md px-3.5 py-2 text-sm font-medium disabled:opacity-40 disabled:cursor-not-allowed";

export function TopBar({ status, target, busy, reportUrl, onScan, onRugPull, onFix, onReset }: Props) {
  return (
    <header className="flex flex-wrap items-center justify-between gap-4 border-b border-line pb-4">
      <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
        <Link href="/" className="text-lg font-semibold tracking-tight">MCP Sentinel</Link>
        <span className="text-sm text-muted">
          {target ? <>Auditing <span className="text-ink">{target}</span></> : "Local engine"}
        </span>
        <span role="status" className={`text-sm ${status === "running" || status === "lagged" ? "text-identity" : status === "failed" ? "text-fail" : "text-muted"}`}>
          {statusText[status]}
        </span>
      </div>
      <nav aria-label="Scan controls" className="no-print flex flex-wrap items-center gap-2">
        <button type="button" disabled={busy} onClick={onScan} className={`${btn} bg-identity text-canvas hover:brightness-110`}>Run scan</button>
        <button type="button" disabled={busy} onClick={onRugPull} className={`${btn} border border-line hover:bg-raised`}>Trigger rug pull</button>
        <button type="button" disabled={busy} onClick={onFix} className={`${btn} border border-pass/50 text-pass hover:bg-pass/10`}>Apply fix and re-scan</button>
        <button type="button" disabled={busy} onClick={onReset} className={`${btn} text-muted hover:text-ink`}>Reset to vulnerable</button>
        <span aria-hidden className="mx-1 h-5 w-px bg-line" />
        {reportUrl && <a href={reportUrl} className={`${btn} text-muted hover:text-ink`}>Download report</a>}
        {reportUrl && <button type="button" onClick={() => window.print()} className={`${btn} text-muted hover:text-ink`}>Print</button>}
        <Link href="/history" className={`${btn} text-muted hover:text-ink`}>History</Link>
      </nav>
    </header>
  );
}
