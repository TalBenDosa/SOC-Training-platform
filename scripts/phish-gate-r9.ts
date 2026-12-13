/**
 * Gate checks from the round-8 playtest fixes, waves M and N (2026-12-13). Called by validate-phishing.ts.
 *
 *  G56  browser strings agree across the records of one person and one session:
 *        a) a Chrome or Edge major version fits the date of its row (two-week stable cycle from 153 on
 *           2026-09-08: the current release or up to two behind, never a release that did not exist yet);
 *        b) one person on one device on one day runs one major version per browser in the proxy log;
 *        c) a record that names a browser in words ("Chrome 158 on Windows") names the version the
 *           proxy saw from the organisation within 90 seconds (the same sign-in seen twice);
 *        e) a sign-in row and a proxy row of the same person within 90 seconds name the same version.
 *  G60  every advanced and expert key names the glossary terms the case turns on (keyTerms); each is a
 *       PHISH_GLOSSARY term that this case's tools or thread show (so the learner sees its definition),
 *       and at least one is not one of the terms every case shows.
 *       (One user agent per sign-in session is NOT a rule: Entra shares a session across the apps of one
 *       device, and a replayed Okta session keeps its id behind the same relay.)
 */
import type { PhishCase, PhishKey } from "../src/lib/phishing/types";
import { caseGlossary, PHISH_GLOSSARY } from "../src/lib/phishing/guidance";

type Report = (code: string, id: string, msg: string) => void;

// ── G56 ──────────────────────────────────────────────────────────────────────
const CYCLE_START = Date.parse("2026-09-08T00:00:00Z");
const DAY = 86400000;
/** The Chrome/Edge stable major on a date (two-week cycle from 153 on 8 Sep 2026); null before that. */
export function chromeMajorOn(isoDate: string): number | null {
  const t = Date.parse(`${isoDate.slice(0, 10)}T12:00:00Z`);
  if (!(t >= CYCLE_START)) return null;
  return 153 + Math.floor((t - CYCLE_START) / (14 * DAY));
}
type Seen = { family: "Chrome" | "Edge" | "Firefox" | "Safari"; major: number };
/** Family and major version of a user agent string (Edge before Chrome, since Edge carries both tokens). */
export function parseUa(ua: string): Seen | null {
  let m = /\bEdg(?:e|A|iOS)?\/(\d+)/.exec(ua);
  if (m) return { family: "Edge", major: +m[1] };
  m = /\b(?:Chrome|CriOS)\/(\d+)/.exec(ua);
  if (m) return { family: "Chrome", major: +m[1] };
  m = /\bFirefox\/(\d+)/.exec(ua);
  if (m) return { family: "Firefox", major: +m[1] };
  return null;
}
const toMs = (t: string) => Date.parse(`${t.replace(" ", "T")}Z`);

export function checkR9Browsers(c: PhishCase, report: Report): void {
  const t = c.tools;
  const obs: { where: string; time: string; user: string; host: string; seen: Seen; ua: string }[] = [];
  for (const r of t.proxyLogs ?? []) if (r.userAgent) { const s = parseUa(r.userAgent); if (s) obs.push({ where: `proxy ${r.spot ?? r.time}`, time: r.time, user: r.user, host: r.host ?? "", seen: s, ua: r.userAgent }); }
  for (const r of t.signInLog?.rows ?? []) if (r.userAgent) { const s = parseUa(r.userAgent); if (s) obs.push({ where: `sign-in ${r.spot ?? r.time}`, time: r.time, user: r.user, host: "", seen: s, ua: r.userAgent }); }
  for (const l of t.auditLogs ?? []) for (const r of l.rows) {
    const m = /"(?:userAgent|user_agent|UserAgent)"\s*:\s*"([^"]+)"/.exec(r.raw);
    if (m) { const s = parseUa(m[1]); if (s) obs.push({ where: `audit ${r.spot ?? r.time}`, time: r.time, user: r.user ?? "", host: "", seen: s, ua: m[1] }); }
  }
  // a) version fits the date
  for (const o of obs) {
    if (o.seen.family !== "Chrome" && o.seen.family !== "Edge") continue;
    const cur = chromeMajorOn(o.time);
    if (cur === null) continue;
    if (o.seen.major > cur) report("G56", c.id, `${o.where}: ${o.seen.family} ${o.seen.major} on ${o.time.slice(0, 10)}, but the stable release that day is ${cur}`);
    else if (o.seen.major < cur - 2) report("G56", c.id, `${o.where}: ${o.seen.family} ${o.seen.major} on ${o.time.slice(0, 10)} is more than two releases behind ${cur}`);
  }
  // b) one major per person, device and day in the proxy log
  const byDay = new Map<string, Set<number>>();
  for (const o of obs.filter(x => x.where.startsWith("proxy") && x.host)) {
    const k = `${o.user}|${o.host}|${o.time.slice(0, 10)}|${o.seen.family}`;
    (byDay.get(k) ?? byDay.set(k, new Set()).get(k)!).add(o.seen.major);
  }
  for (const [k, v] of byDay) if (v.size > 1) report("G56", c.id, `proxy: ${k.split("|").slice(0, 3).join(" on ")} shows ${k.split("|")[3]} ${[...v].join(" and ")} on the same day`);
  // c) a browser named in words in a record agrees with the proxy in the same five minutes
  for (const rec of t.businessRecords ?? []) for (const f of rec.fields) {
    const m = /\b(Chrome|Edge|Firefox) (\d{2,3})\b/.exec(f.v);
    const tm = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}(:\d{2})?$/.exec(f.k.trim());
    if (!m || !tm) continue;
    const at = toMs(f.k.trim().length === 16 ? `${f.k.trim()}:00` : f.k.trim());
    const near = obs.filter(o => o.where.startsWith("proxy") && o.seen.family === m[1] && Math.abs(toMs(o.time) - at) <= 90000);
    if (near.length && !near.some(o => o.seen.major === +m[2]))
      report("G56", c.id, `${rec.spot ?? rec.title} ${f.k}: the record says ${m[1]} ${m[2]}, the proxy rows of the same minutes say ${[...new Set(near.map(o => o.seen.major))].join("/")}`);
    const cur = chromeMajorOn(f.k);
    if (cur !== null && (m[1] === "Chrome" || m[1] === "Edge") && +m[2] > cur) report("G56", c.id, `${rec.spot ?? rec.title} ${f.k}: ${m[1]} ${m[2]} did not exist yet (stable that day: ${cur})`);
  }
  // e) a sign-in row and a proxy row of the same person within 90 seconds name the same browser version
  const local = (u: string) => u.toLowerCase().replace(/@.*$/, "").replace(/^.*\\/, "");
  for (const o of obs.filter(x => x.where.startsWith("sign-in"))) {
    const near = obs.filter(p => p.where.startsWith("proxy") && local(p.user) === local(o.user) && p.seen.family === o.seen.family && Math.abs(toMs(p.time) - toMs(o.time)) <= 90000);
    if (near.length && !near.some(p => p.seen.major === o.seen.major))
      report("G56", c.id, `${o.where}: ${o.seen.family} ${o.seen.major} for ${o.user}, while the proxy rows of the same person within 90 s say ${[...new Set(near.map(p => p.seen.major))].join("/")}`);
  }
}

// ── G60 ──────────────────────────────────────────────────────────────────────
/** Terms that appear in nearly every case: they do not count as the term a case turns on. */
const GENERIC_TERMS = new Set(["Received", "Return-Path", "DKIM-Signature", "BCL", "SCL", "SFV", "CAT", "CIP", "SA|SL", "Message-ID", "GET and POST", "User agent", "Registrant (owner)", "Client IP (sign-in log)"]);
export function checkR9Terms(c: PhishCase, k: PhishKey, report: Report): void {
  const deep = c.level === "advanced" || c.level === "expert";
  const terms = k.keyTerms ?? [];
  if (deep && !terms.length) report("G60", c.id, "advanced or expert key without keyTerms (the glossary terms the case turns on)");
  if (deep && terms.length && terms.every(t => GENERIC_TERMS.has(t))) report("G60", c.id, `keyTerms are all generic (${terms.join(", ")}): name the term the case turns on`);
  const shown = new Set(caseGlossary(c).map(g => g.term));
  for (const t of terms) {
    if (!PHISH_GLOSSARY.some(g => g.term === t)) report("G60", c.id, `keyTerms "${t}" is not a glossary term`);
    else if (!shown.has(t)) report("G60", c.id, `keyTerms "${t}" does not appear in any tool or in the thread of this case, so its definition is never shown`);
  }
}
