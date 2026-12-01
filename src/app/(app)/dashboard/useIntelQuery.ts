"use client";
/**
 * PRO-106: the threat-intel drawer's query on the solo dashboard. A lookup first asks the server for the value's
 * report (IntelLookupContext); until it answers, `pending` names the value being looked up (the feed shows a
 * loading panel at once instead of nothing). Only the LATEST click opens the drawer: an older lookup that answers
 * late (a cold start can take most of a minute) is dropped, and closing cancels a lookup still in flight.
 *
 * CODE-102: a lookup that fails (no answer, an error status, a timeout) never opens the drawer, which would then
 * have nothing from the server to show: the panel says the lookup failed and offers a retry.
 */
import { useCallback, useRef, useState } from "react";
import type { ThreatQuery } from "@/components/threat-intel/ThreatIntelDrawer";
import type { IntelLookup } from "./intelLookupContext";

export function useIntelQuery(intelLookup: IntelLookup | null) {
  const [query, setQuery] = useState<ThreatQuery | null>(null);
  const [pending, setPending] = useState<ThreatQuery | null>(null);
  const [failed, setFailed] = useState(false);
  const seqRef = useRef(0);
  const set = useCallback((q: ThreatQuery | null) => {
    const seq = ++seqRef.current;
    setFailed(false);
    if (!q || !intelLookup) { setPending(null); setQuery(q); return; }
    setQuery(null);
    setPending(q);
    void intelLookup({ type: q.type, value: q.value })
      .then(r => r, () => "failed" as const)
      .then(r => {
        if (seq !== seqRef.current) return;      // a newer click, or the panel was closed
        if (r === "failed") { setFailed(true); return; }   // the panel stays, with Retry
        setPending(null);
        setQuery(q);
      });
  }, [intelLookup]);
  /** Ask again for the value whose lookup failed. */
  const retry = useCallback(() => { if (pending) set(pending); }, [pending, set]);
  return { query, pending, failed, set, retry };
}
