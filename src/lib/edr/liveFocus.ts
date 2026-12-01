/**
 * The solo EDR tab's handoff marker (EDR_FOCUS_KEY): which host the analyst asked to open, and whether the
 * dashboard has stored the fleet for that request yet. Dependency-free (the /edr page imports it).
 */
export interface EdrFocus { host: string | null; nonce: string; pending: boolean; failed?: boolean }

/** The marker as stored, or null when absent or malformed. */
export function readEdrFocus(raw: string | null | undefined): EdrFocus | null {
  if (!raw) return null;
  try {
    const v = JSON.parse(raw) as Partial<EdrFocus> | null;
    if (!v || typeof v !== "object" || typeof v.nonce !== "string") return null;
    return { host: typeof v.host === "string" && v.host ? v.host : null, nonce: v.nonce, pending: v.pending === true, ...(v.failed ? { failed: true } : {}) };
  } catch { return null; }
}

/** The case id of a host's EDR view (hostView.ts hostCaseId), without importing the builder. */
export const hostCaseIdOf = (host: string) => `host:${host.trim().toLowerCase()}`;
