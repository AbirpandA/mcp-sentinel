"use client";

import { useCallback, useEffect, useReducer, useRef, useState } from "react";
import { api } from "./api";
import { emptyScan, fromResult, reduce, type ScanState } from "./scan-state";
import type { EventType, ScanEvent, ScanResult } from "./types";

type Action = { kind: "event"; event: ScanEvent } | { kind: "load"; result: ScanResult } | { kind: "reset" };

function reducer(s: ScanState, a: Action): ScanState {
  if (a.kind === "load") return fromResult(a.result);
  if (a.kind === "reset") return emptyScan();
  return reduce(s, a.event);
}

const EVENT_TYPES: EventType[] = ["scan_started", "tools_listed", "cell", "finding", "scan_finished", "scan_failed", "stream_lagged"];

/**
 * Live scan state from the engine's SSE stream. The stream is closed as soon
 * as the scan ends (otherwise EventSource would reconnect and replay it), and
 * reopened if the engine reports the client lagged; a reconnect replays the
 * scan from the start, which the reducer handles.
 */
export function useScan() {
  const [state, dispatch] = useReducer(reducer, undefined, emptyScan);
  const [error, setError] = useState<string | null>(null);
  const source = useRef<EventSource | null>(null);

  const close = useCallback(() => {
    source.current?.close();
    source.current = null;
  }, []);

  const load = useCallback(async (id: string) => {
    close();
    try {
      dispatch({ kind: "load", result: await api.getScan(id) });
      setError(null);
    } catch (e) {
      setError((e as Error).message);
    }
  }, [close]);

  const attach = useCallback((id: string) => {
    close();
    setError(null);
    const es = new EventSource(api.streamUrl(id));
    source.current = es;
    for (const type of EVENT_TYPES) {
      es.addEventListener(type, (msg) => {
        const event = JSON.parse((msg as MessageEvent).data) as ScanEvent;
        dispatch({ kind: "event", event });
        if (type === "scan_finished") void load(id);
        if (type === "scan_failed") close();
        if (type === "stream_lagged") attach(id);
      });
    }
    es.onerror = () => {
      if (es.readyState === EventSource.CLOSED && source.current === es) {
        setError("Lost the connection to the engine's live stream.");
        close();
      }
    };
  }, [close, load]);

  const start = useCallback(async (repin = false) => {
    try {
      const { id } = await api.startScan(repin);
      attach(id);
    } catch (e) {
      setError((e as Error).message);
    }
  }, [attach]);

  useEffect(() => close, [close]);

  return { state, error, setError, start, attach, load, reset: () => dispatch({ kind: "reset" }) };
}
