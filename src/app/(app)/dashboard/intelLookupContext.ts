"use client";
import { createContext } from "react";
import type { ThreatQuery } from "@/components/threat-intel/ThreatIntelDrawer";

/**
 * Stage B2: a threat-intel lookup on the solo dashboard asks the server for that one value's verdict
 * (POST /api/dashboard/shift/[id]/intel) before the drawer opens; the page merges the answer into the
 * truth table it provides through IocTruthContext. Absent elsewhere (the drawer then answers as before).
 */
export type IntelLookup = (q: Pick<ThreatQuery, "type" | "value">) => Promise<void>;
export const IntelLookupContext = createContext<IntelLookup | null>(null);
