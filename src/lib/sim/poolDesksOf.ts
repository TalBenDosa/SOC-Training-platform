import type { TelemetryEvent } from "./types";
import type { CompanyAssets } from "./companyProfilesMeta";
import { isNonHumanAccount } from "./nonHuman";

/** A person's machine by its name (instantiateStory's WORKSTATION_NAME): a laptop or a desktop, never a server or a terminal. */
const WORKSTATION_NAME = /^(lap|ws|wks|lt|nb|desktop|laptop|macbook|mbp)([-_]|\d)/i;

/**
 * Each roster person's desk in a company's pool: the workstation their own rows name most (ties by name). The same
 * rule instantiateStory uses to seat a story's person at their own desk, so the directory and the feed agree.
 */
export function poolDesks(rows: TelemetryEvent[], assets: Pick<CompanyAssets, "roster" | "domain">): Record<string, string> {
  const roster = new Set(assets.roster.map(r => `${r.name}@${assets.domain}`.toLowerCase()));
  const counts = new Map<string, Map<string, number>>();
  for (const e of rows) {
    const u = e.user_email?.toLowerCase();
    if (!u || !roster.has(u) || isNonHumanAccount(u) || !e.hostname || !WORKSTATION_NAME.test(e.hostname)) continue;
    const m = counts.get(u) ?? counts.set(u, new Map()).get(u)!;
    m.set(e.hostname, (m.get(e.hostname) ?? 0) + 1);
  }
  const out: Record<string, string> = {};
  for (const [u, m] of [...counts].sort((a, b) => a[0].localeCompare(b[0]))) {
    out[u.split("@")[0]] = [...m].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0][0];
  }
  return out;
}
