/**
 * Ring buffer of MCP -> backend hops for the dashboard's Identity Hop view.
 * Demo evidence only: MCP Sentinel must never base a verdict on it.
 */
export interface Hop {
  ts: string;
  tool: string;
  /** Identity of the agent's caller at the MCP layer. */
  caller: string;
  /** Identity the REST backend authorized the request as. */
  effective_principal: string;
  path: string;
  status: number;
}

const CAPACITY = 200;
const hops: Hop[] = [];

export function recordHop(h: Omit<Hop, "ts">): void {
  hops.push({ ts: new Date().toISOString(), ...h });
  if (hops.length > CAPACITY) hops.splice(0, hops.length - CAPACITY);
}

/** Most recent `limit` hops, oldest first. */
export function recentHops(limit = CAPACITY): Hop[] {
  return hops.slice(-Math.max(1, Math.min(limit, CAPACITY)));
}

export function clearHops(): void {
  hops.length = 0;
}
