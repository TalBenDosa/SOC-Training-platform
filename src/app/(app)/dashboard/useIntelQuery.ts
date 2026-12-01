"use client";
/**
 * PRO-106: the threat-intel drawer's query on the solo dashboard. A lookup first asks the server for the value's
 * verdict (IntelLookupContext); until it answers, `pending` names the value being looked up (the feed shows a
 * loading panel at once instead of nothing). Only the LATEST click opens the drawer: an older lookup that answers
 * late (a cold start can take most of a minute) is dropped, and closing cancels a lookup still in flight.
 */
import { useCallback, useRef, useState } from "react";
import type { ThreatQuery } from "@/components/threat-intel/ThreatIntelDrawer";
import type { IntelLookup } from "./intelLookupContext";

export function useIntelQuery(intelLookup: IntelLookup | null) {
  const [query, setQuery] = useState<ThreatQuery | null>(null);
  const [pending, setPending] = useState<ThreatQuery | null>(null);
  const seqRef = useRef(0);
  const set = useCallback((q: ThreatQuery | null) => {
    const seq = ++seqRef.current;
    if (!q || !intelLookup) { setPending(null); setQuery(q); return; }
    setQuery(null);
    setPending(q);
    void intelLookup({ type: q.type, value: q.value }).catch(() => {}).finally(() => {
      if (seq !== seqRef.current) return;      // a newer click, or the panel was closed
      setPending(null);
      setQuery(q);
    });
  }, [intelLookup]);
  return { query, pending, set };
}
