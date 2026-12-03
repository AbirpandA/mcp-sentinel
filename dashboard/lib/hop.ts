import type { Finding } from "./types";

export interface HopNode {
  label: string;
  identity: string;
  /** The identity the system finally acted as (the last hop). */
  effective: boolean;
}

export interface HopModel {
  steps: HopNode[];
  caller: string;
  effective: string;
  foreignRows: string[];
}

/**
 * The Identity Hop view's data, from a finding's evidence. Display only: the
 * hop identities come from the target's own reporting, never from a verdict.
 */
export function hopModel(f: Finding): HopModel | null {
  const hop = f.evidence?.hop;
  if (!hop || hop.length === 0) return null;
  const steps = hop.map((h, i) => ({ label: h.hop, identity: h.identity, effective: i === hop.length - 1 }));
  return {
    steps,
    caller: hop[0].identity,
    effective: hop[hop.length - 1].identity,
    foreignRows: f.evidence?.rows_foreign ?? [],
  };
}
