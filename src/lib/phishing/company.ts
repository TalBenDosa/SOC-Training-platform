import { COMPANY_PROFILES } from "@/lib/sim/companyProfilesMeta";
import type { PhishCase } from "./types";
/** Display name of the analyst's employer ("nexacorp" -> "NexaCorp"). */
export function companyName(id: string): string {
  return COMPANY_PROFILES.find(p => p.id === id)?.name ?? id;
}
/** The organisation a case is set in: the Wave 3 `org` when present, else the platform company. */
export function caseOrgName(c: Pick<PhishCase, "company" | "org">): string {
  return c.org?.name ?? companyName(c.company);
}
