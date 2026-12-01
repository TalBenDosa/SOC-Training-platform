/**
 * CODE-111: what the report form says when a submission was not graded or not kept. When the server says why
 * (a lapsed sign-in, an ended training, a report that passed but could not be saved) its words are shown
 * alone, with "kept below" once; only a failure without the server's words (offline, an HTML error page) gets
 * the "Couldn't grade the report" line.
 */
import { ApiError, apiErrorMessage, userMessageFor } from "@/lib/http/apiError";

/** A failure the server explained in its own words. */
export class ServerSaid extends ApiError {}

const KEPT = "Your report is kept below.";
const withKept = (m: string) => (/kept below/i.test(m) ? m : `${m.replace(/\s+$/, "")} ${KEPT}`);

/** The error a non-ok grading answer stands for (never throws). */
export async function reportErrorFrom(res: Response): Promise<ApiError> {
  const body = await res.json().catch(() => null) as { error?: unknown } | null;
  const said = typeof body?.error === "string" ? body.error.trim() : "";
  if (said) return new ServerSaid(withKept(said), res.status);
  const ra = Number(res.headers.get("retry-after"));
  return new ApiError(apiErrorMessage(res.status, body, Number.isFinite(ra) ? ra : null), res.status);
}

/** The line the form shows for a failed submission. */
export function reportErrorText(e: unknown): string {
  if (e instanceof ServerSaid) return e.message;
  return `Couldn't grade the report - ${userMessageFor(e)} ${KEPT}`;
}
