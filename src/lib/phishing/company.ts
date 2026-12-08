import { COMPANY_PROFILES } from "@/lib/sim/companyProfilesMeta";
/** Display name of the analyst's employer ("nexacorp" -> "NexaCorp"). */
export function companyName(id: string): string {
  return COMPANY_PROFILES.find(p => p.id === id)?.name ?? id;
}
