import type { PhishCase } from "./types";
import { registrableDomain } from "./urlTools";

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
  t.auditLogs?.forEach(l => l.rows.forEach(r => note(r.spot)));
  note(t.messageTrace?.spot);
  let n = 0;
  for (const s of used) { const m = /^e(\d+)$/.exec(s); if (m) n = Math.max(n, Number(m[1])); }
  const next = () => { let id: string; do id = `e${++n}`; while (used.has(id)); used.add(id); return id; };
  const fill = <T extends { spot?: string }>(rows?: T[]) => rows?.map(r => (r.spot ? r : { ...r, spot: next() }));
  // R3 playtest: the WHOIS / RDAP block of every registered domain is a spot too (w<n>, n = its
  // place in tools.domains), so the owner fields that prove or disprove a case are flagged where they
  // sit. Subdomains have no WHOIS of their own and get none.
  const domains = t.domains.map((d, i) => (d.spot || registrableDomain(d.domain) !== d.domain.toLowerCase() ? d : { ...d, spot: `w${i + 1}` }));
  return {
    ...c,
    tools: {
      ...t,
      domains,
      ...(t.proxyLogs && { proxyLogs: fill(t.proxyLogs) }),
      ...(t.signInLog && { signInLog: { ...t.signInLog, rows: fill(t.signInLog.rows)! } }),
      ...(t.endpointEvents && { endpointEvents: { ...t.endpointEvents, rows: fill(t.endpointEvents.rows)! } }),
      ...(t.mailboxSearch && { mailboxSearch: { ...t.mailboxSearch, rows: fill(t.mailboxSearch.rows)! } }),
      ...(t.businessRecords && { businessRecords: fill(t.businessRecords) }),
      ...(t.auditLogs && { auditLogs: t.auditLogs.map(l => ({ ...l, rows: fill(l.rows)! })) }),
      // R6 playtest: the message trace counts are a spot too (a countable fact the learner can flag).
      ...(t.messageTrace && { messageTrace: t.messageTrace.spot ? t.messageTrace : { ...t.messageTrace, spot: "t1" } }),
    },
  };
}
