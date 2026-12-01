"use client";
import { createContext } from "react";
import type { ThreatQuery } from "@/components/threat-intel/ThreatIntelDrawer";

/**
 * Stage B2: a threat-intel lookup on the solo dashboard asks the server for that one value's report
 * (POST /api/dashboard/shift/[id]/intel) before the drawer opens; the page keeps the answer in the map it
 * provides through IntelReportContext. Absent elsewhere (the drawer then builds the report itself).
 */
/** "ok": the server answered (its report, or none for a value not in the feed); "failed": no usable answer (CODE-102). */
export type IntelLookupResult = "ok" | "failed";
export type IntelLookup = (q: Pick<ThreatQuery, "type" | "value">) => Promise<IntelLookupResult>;
export const IntelLookupContext = createContext<IntelLookup | null>(null);
