"use client";

import Link from "next/link";
import { useState } from "react";
import { trendPoints } from "@/lib/trend";
import type { ScanSummary } from "@/lib/types";

const W = 720;
const H = 200;
const PAD = 16;

const time = (iso: string) => new Date(iso).toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });

/** Posture score per scan over time. One series, so no legend box; the heading names it. */
export function ScoreTrend({ scans }: { scans: ScanSummary[] }) {
  const pts = trendPoints(scans, W, H, PAD);
  const [hover, setHover] = useState<number | null>(null);
  if (pts.length === 0) return null;
  const y = (score: number) => PAD + (H - 2 * PAD) * (1 - score / 100);
  const h = hover !== null ? pts[hover] : null;

  return (
    <figure className="relative">
      <svg viewBox={`0 0 ${W} ${H}`} className="h-auto w-full" role="img" aria-label={`Posture score over the last ${pts.length} scans, from ${pts[0].score} to ${pts[pts.length - 1].score}`}>
        {[0, 50, 100].map((v) => (
          <g key={v}>
            <line x1={PAD} x2={W - PAD} y1={y(v)} y2={y(v)} stroke="var(--color-line)" strokeWidth="1" />
            <text x={0} y={y(v) + 4} fontSize="10" fill="var(--color-muted)">{v}</text>
          </g>
        ))}
        <line x1={PAD} x2={W - PAD} y1={y(90)} y2={y(90)} stroke="var(--color-pass)" strokeOpacity="0.5" strokeDasharray="4 4" strokeWidth="1" />
        <text x={PAD + 4} y={y(90) - 4} fontSize="10" fill="var(--color-muted)">A grade (90)</text>
        <polyline points={pts.map((p) => `${p.x},${p.y}`).join(" ")} fill="none" stroke="var(--color-identity)" strokeWidth="2" strokeLinejoin="round" />
        {pts.map((p, i) => (
          <Link key={p.id} href={`/?scan=${encodeURIComponent(p.id)}`} aria-label={`${time(p.startedAt)}: ${p.score} (${p.grade})`}>
            <circle cx={p.x} cy={p.y} r="14" fill="transparent" onMouseEnter={() => setHover(i)} onMouseLeave={() => setHover(null)} onFocus={() => setHover(i)} onBlur={() => setHover(null)} />
            <circle cx={p.x} cy={p.y} r={hover === i ? 6 : 4.5} fill="var(--color-identity)" stroke="var(--color-surface)" strokeWidth="2" pointerEvents="none" />
          </Link>
        ))}
      </svg>
      {h && (
        <div
          className="pointer-events-none absolute -translate-x-1/2 -translate-y-full rounded-md border border-line bg-raised px-2.5 py-1.5 text-xs shadow-lg"
          style={{ left: `${(h.x / W) * 100}%`, top: `${(h.y / H) * 100}%`, marginTop: -10 }}
        >
          <div className="text-base font-semibold text-ink">{h.score} <span className="text-muted">{h.grade}</span></div>
          <div className="text-muted">{time(h.startedAt)}</div>
        </div>
      )}
    </figure>
  );
}
