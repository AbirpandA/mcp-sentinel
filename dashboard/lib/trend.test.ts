import { describe, expect, it } from "vitest";
import { trendPoints } from "./trend";
import type { ScanSummary } from "./types";

const s = (id: string, started_at: string, score: number, status: ScanSummary["status"] = "done"): ScanSummary => ({
  id, started_at, finished_at: started_at, score, grade: "F", status, finding_counts: {},
});

describe("trendPoints", () => {
  it("plots finished scans oldest to newest on a fixed 0-100 axis", () => {
    const pts = trendPoints([s("c", "2026-12-03T10:20:00Z", 100), s("run", "", 0, "running"), s("a", "2026-12-03T10:00:00Z", 0), s("b", "2026-12-03T10:10:00Z", 50)], 300, 100, 10);
    expect(pts.map((p) => p.id)).toEqual(["a", "b", "c"]);
    expect(pts.map((p) => p.x)).toEqual([10, 150, 290]);
    expect(pts.map((p) => p.y)).toEqual([90, 50, 10]);
  });

  it("centres a single scan", () => {
    expect(trendPoints([s("a", "2026-12-03T10:00:00Z", 80)], 300, 100, 10)[0].x).toBe(150);
  });

  it("returns nothing without finished scans", () => {
    expect(trendPoints([s("run", "", 0, "running")], 300, 100, 10)).toEqual([]);
  });
});
