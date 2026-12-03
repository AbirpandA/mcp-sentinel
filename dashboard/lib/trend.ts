import type { ScanSummary } from "./types";

export interface TrendPoint {
  id: string;
  x: number;
  y: number;
  score: number;
  grade: string;
  startedAt: string;
}

/** Finished scans as chart points, oldest first, y on a fixed 0-100 scale. */
export function trendPoints(scans: ScanSummary[], width: number, height: number, pad: number): TrendPoint[] {
  const done = scans.filter((s) => s.status === "done").sort((a, b) => a.started_at.localeCompare(b.started_at));
  const innerW = width - 2 * pad;
  const innerH = height - 2 * pad;
  return done.map((s, i) => ({
    id: s.id,
    x: done.length === 1 ? width / 2 : pad + (innerW * i) / (done.length - 1),
    y: pad + innerH * (1 - s.score / 100),
    score: s.score,
    grade: s.grade,
    startedAt: s.started_at,
  }));
}
