import type { PhishCase } from "./types";

/**
 * Every tool row is flaggable (acceptance play 2026-12-11, PRO-002): a row the author left without a
 * spot gets the next free neutral id (e<n>), so hovering the tools does not reveal which rows were
 * curated. Applied once in cases/index.ts, so the page, the grader and the gate see the same ids.
 */
export function withRowSpots(c: PhishCase): PhishCase {
  const t = c.tools;
  const used = new Set<string>();
  const note = (s?: string) => { if (s) used.add(s); };
  t.proxyLogs?.forEach(r => note(r.spot));
  t.signInLog?.rows.forEach(r => note(r.spot));
  t.endpointEvents?.rows.forEach(r => note(r.spot));
  t.mailboxSearch?.rows.forEach(r => note(r.spot));
  t.businessRecords?.forEach(r => note(r.spot));
  let n = 0;
  for (const s of used) { const m = /^e(\d+)$/.exec(s); if (m) n = Math.max(n, Number(m[1])); }
  const next = () => { let id: string; do id = `e${++n}`; while (used.has(id)); used.add(id); return id; };
  const fill = <T extends { spot?: string }>(rows?: T[]) => rows?.map(r => (r.spot ? r : { ...r, spot: next() }));
  return {
    ...c,
    tools: {
      ...t,
      ...(t.proxyLogs && { proxyLogs: fill(t.proxyLogs) }),
      ...(t.signInLog && { signInLog: { ...t.signInLog, rows: fill(t.signInLog.rows)! } }),
      ...(t.endpointEvents && { endpointEvents: { ...t.endpointEvents, rows: fill(t.endpointEvents.rows)! } }),
      ...(t.mailboxSearch && { mailboxSearch: { ...t.mailboxSearch, rows: fill(t.mailboxSearch.rows)! } }),
      ...(t.businessRecords && { businessRecords: fill(t.businessRecords) }),
    },
  };
}
