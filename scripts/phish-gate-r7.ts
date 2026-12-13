/**
 * Gate checks from the round-7 preparation (2026-12-13). Called by validate-phishing.ts.
 *
 *  G43  proxy Referer follows the browser default policy (strict-origin-when-cross-origin, Fetch and
 *       Referrer Policy specs; the default in Chrome, Edge, Firefox and Safari): a request to another origin
 *       carries only the origin of the page ("https://host/"), and a request from an HTTPS page to a plain
 *       HTTP address carries no Referer at all. A full cross-origin path in the log is a detail a real proxy
 *       never shows (found in voice-message-link, partner-files-page, import-charges-text, staff-portal-login).
 *  G44  tickets use the page's own verb: the learner marks a spot ("Click any part ... to mark it",
 *       "Mark as: Indicator / Checked: benign"), so no brief tells them to "flag" anything.
 *  G45  every level offers every channel and a case that is not malicious; at advanced and expert at least
 *       40% of the cases are not malicious, so "it looks phishy" cannot carry a level.
 */
import type { PhishCase, PhishKey } from "../src/lib/phishing/types";

type Report = (code: string, id: string, msg: string) => void;

export function checkR7(c: PhishCase, report: Report): void {
  for (const r of c.tools.proxyLogs ?? []) {
    if (!r.referer) continue;
    let u: URL, f: URL;
    try { u = new URL(r.url); f = new URL(r.referer); } catch { continue; }
    if (f.protocol === "https:" && u.protocol === "http:") {
      report("G43", c.id, `${r.spot ?? r.time}: an HTTPS page sends no Referer to plain HTTP (${r.url.slice(0, 60)})`);
      continue;
    }
    if (u.origin !== f.origin && f.pathname + f.search + f.hash !== "/")
      report("G43", c.id, `${r.spot ?? r.time}: cross-origin Referer must be the origin only (${f.origin}/), not ${r.referer.slice(0, 70)}`);
  }
  if (/\bflag(?:s|ged|ging)?\b/i.test(c.brief)) report("G44", c.id, "the ticket says 'flag'; the page's verb is 'mark'");
}

export function checkR7Set(cases: PhishCase[], keys: PhishKey[], report: Report): void {
  const verdict = (id: string) => keys.find(k => k.id === id)?.verdict;
  for (const lv of ["beginner", "intermediate", "advanced", "expert"] as const) {
    const at = cases.filter(c => c.level === lv);
    if (!at.length) continue;
    for (const ch of ["email", "sms", "web"] as const)
      if (!at.some(c => c.channel === ch)) report("G45", lv, `no ${ch} case at ${lv}`);
    const benign = at.filter(c => verdict(c.id) && verdict(c.id) !== "malicious");
    if (!benign.length) report("G45", lv, `no case at ${lv} is legitimate or spam`);
    if ((lv === "advanced" || lv === "expert") && benign.length / at.length < 0.4)
      report("G45", lv, `only ${benign.length} of ${at.length} ${lv} cases are not malicious; at least 40% are`);
  }
}
