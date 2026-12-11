import type { PhishCase } from "./types";
/** The organisation a case is set in (one fictional organisation per case). */
export function caseOrgName(c: Pick<PhishCase, "org">): string {
  return c.org.name;
}
