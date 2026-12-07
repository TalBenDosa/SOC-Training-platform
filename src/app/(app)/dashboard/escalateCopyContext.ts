"use client";
import { createContext } from "react";

/**
 * Wording of the detail panel's "flag this log" button. Tier-1 escalates to Tier-2 (the
 * default copy); in a team exercise Tier-2 / Tier-3 open a case on the log themselves.
 */
export interface EscalateCopy { title: string; hint: string; /** The button inside the bar (default "Open report →"). */ cta?: string; /** Who takes escalations on this shift: Tier-3 when the team has no Tier-2 (default Tier-2). */ tier?: "Tier-2" | "Tier-3" }
export const EscalateCopyContext = createContext<EscalateCopy | null>(null);
