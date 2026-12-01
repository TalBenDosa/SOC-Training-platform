/**
 * CODE-301: the review of the analyst's EDR calls, sent with a credited incident report and at the end of the
 * training (never before). Client-safe type and parser (the server builds it in lib/dashboard/edrDecisions.ts).
 */
export interface EdrReviewItem {
  host: string;
  /** "Isolated the host", "Resolved as benign", "Flagged powershell.exe (pid 4410)". */
  call: string;
  correct: boolean;
  /** The analyst flagged the payload itself. */
  exact: boolean;
  /** The payload, when the host was attacked. */
  payload: { pid: number; name: string } | null;
  explanation: string;
}

/** The review as received (anything malformed dropped). */
export function parseEdrReview(v: unknown): EdrReviewItem[] {
  if (!Array.isArray(v)) return [];
  return v.filter((x): x is EdrReviewItem => !!x && typeof x === "object"
    && typeof (x as EdrReviewItem).host === "string" && typeof (x as EdrReviewItem).call === "string"
    && typeof (x as EdrReviewItem).correct === "boolean" && typeof (x as EdrReviewItem).explanation === "string").slice(0, 60);
}
