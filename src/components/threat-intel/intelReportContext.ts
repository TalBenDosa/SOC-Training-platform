"use client";
import { createContext } from "react";
import type { IntelReport } from "@/lib/edr/intelReport";

/** Key of a lookup in IntelReportContext: the type and the normalised value. */
export const intelReportKey = (type: IntelReport["type"], normalisedValue: string) => `${type}:${normalisedValue}`;

/**
 * Lookups the server already answered (the solo dashboard, Stage B2: POST /api/dashboard/shift/[id]/intel),
 * keyed by intelReportKey. When the drawer finds its value here it shows the server's report, which carries
 * no verdict; elsewhere it builds the same report in the browser from the surface's truth table.
 */
export const IntelReportContext = createContext<Record<string, IntelReport | null> | null>(null);

/**
 * Present on the solo dashboard: the drawer shows only the server's report (null = no record for the value) and
 * offers a retry when the lookup failed; it never builds a report in the browser (CODE-102).
 */
export const IntelServedContext = createContext<{ retry: (q: { type: IntelReport["type"]; value: string }) => Promise<unknown> } | null>(null);
