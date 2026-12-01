"use client";
import { createContext } from "react";
import type { ThreatQuery } from "@/components/threat-intel/ThreatIntelDrawer";

/**
 * Stage B2: a threat-intel lookup on the solo dashboard asks the server for that one value's report
 * (POST /api/dashboard/shift/[id]/intel) before the drawer opens; the page keeps the answer in the map it
 * provides through IntelReportContext. Absent elsewhere (the drawer then builds the report itself).
 */
export type IntelLookup = (q: Pick<ThreatQuery, "type" | "value">) => Promise<void>;
export const IntelLookupContext = createContext<IntelLookup | null>(null);
