/**
 * Gate checks from the round-8 playtest fixes, waves M and N (2026-12-13). Called by validate-phishing.ts.
 *
 *  G56  browser strings agree across the records of one person and one session:
 *        a) a Chrome or Edge major version fits the date of its row (two-week stable cycle from 153 on
 *           2026-09-08: the current release or up to two behind, never a release that did not exist yet);
 *        b) one person on one device on one day runs one major version per browser in the proxy log;
 *        c) a record that names a browser in words ("Chrome 158 on Windows") names the version the
 *           proxy saw from the organisation within 90 seconds (the same sign-in seen twice);
 *        e) a sign-in row and a proxy row of the same person within 90 seconds name the same version;
 *        f) an iPhone user agent from iOS 26 or later carries the frozen OS token 18_6_2 (WebKit bug 298473).
 *  G57  an Exchange Online inbound message carries both EOP antispam headers.
 *  G58  record formats (redirect bytes, AdditionalFields column, no Exchange text on a fictional platform,
 *       DBEB rejection, explicit proxy as the endpoint's remote address).
 *  G59  a web domain's entry carries an A or CNAME answer, and an A answer its ASN.
 *  G61  every person in the rows has a neutral role line (brief, record or tools.people).
 *  G62  a text case says plainly what the phone and IT keep.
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
  // f) Safari on iOS 26 and later freezes the OS token; WebKit revised the frozen value to 18.6.2 (bug 298473)
  for (const r of [...(t.proxyLogs ?? []).map(x => ({ w: `proxy ${x.spot ?? x.time}`, ua: x.userAgent ?? "" })), ...(t.signInLog?.rows ?? []).map(x => ({ w: `sign-in ${x.spot ?? x.time}`, ua: x.userAgent ?? "" }))]) {
    const m = /iPhone OS (\d+(?:_\d+)*) like Mac OS X/.exec(r.ua);
    const v = /Version\/(\d+)/.exec(r.ua);
    if (m && m[1].startsWith("18_") && (!v || +v[1] >= 26) && m[1] !== "18_6_2") report("G56", c.id, `${r.w}: iPhone user agent with the frozen OS token ${m[1]}; Safari on iOS 26 and later sends 18_6_2`);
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

// ── G57 ──────────────────────────────────────────────────────────────────────
/**
 * An inbound message that Exchange Online delivered (its own X-MS-Exchange-Organization-AuthAs header is there)
 * (an outlook.com hop in the chain, so not an on-premises Exchange server) carries the EOP antispam stamps, X-Forefront-Antispam-Report and X-Microsoft-Antispam. Sent items and
 * internal mail are not checked (no AuthAs Anonymous).
 */
export function checkR9Eop(c: PhishCase, report: Report): void {
  const msgs: { where: string; raw: string }[] = [];
  const a = c.artifact;
  if (a.kind === "email") msgs.push({ where: "the message", raw: `${a.rawHeaders}\n${a.gateway?.stamp ?? ""}` });
  for (const m of c.tools.mailboxSearch?.messages ?? []) msgs.push({ where: `mail search ${m.id}`, raw: m.rawHeaders });
  for (const m of msgs) {
    if (!/^X-MS-Exchange-Organization-AuthAs:\s*Anonymous/im.test(m.raw) || !/\.(?:prod|protection)\.outlook\.com/i.test(m.raw)) continue;
    for (const h of ["X-Forefront-Antispam-Report", "X-Microsoft-Antispam"])
      if (!new RegExp(`^${h}:`, "im").test(m.raw)) report("G57", c.id, `${m.where}: delivered by Exchange Online from outside but has no ${h} header`);
  }
}

// ── G58 ──────────────────────────────────────────────────────────────────────
/**
 * Record formats the products really write:
 *  a) a proxy row for a redirect (3xx) logs the bytes of its headers, never 0;
 *  b) Defender's AdditionalFields sit in their own column, not inside the command line;
 *  c) a fictional mail platform (Nimbus 365) prints no Exchange Online status text (RESOLVER.*, 5.7.133...);
 *  d) a cloud-only Exchange Online tenant rejects an unknown recipient at the edge (Directory-Based Edge
 *     Blocking, 550 5.4.1), not with 550 5.1.10 RESOLVER.ADR.RecipientNotFound;
 *  e) a case whose proxy is explicit (proxySource says so) shows the proxy, not the site, as the remote
 *     address of web connections in the endpoint log.
 */
export function checkR9Formats(c: PhishCase, report: Report): void {
  const t = c.tools;
  for (const r of t.proxyLogs ?? []) if (r.status >= 300 && r.status < 400 && r.bytes === 0) report("G58", c.id, `proxy ${r.spot ?? r.time}: a ${r.status} with 0 bytes; a redirect response has headers, so its byte count is not 0`);
  for (const r of t.endpointEvents?.rows ?? []) if (/AdditionalFields/i.test(r.commandLine ?? "")) report("G58", c.id, `endpoint ${r.spot ?? r.time}: AdditionalFields inside the command line; use the additionalFields column`);
  const all = JSON.stringify([t.messageTrace, t.mailboxSearch?.rows, t.businessRecords]);
  if (/nimbus/i.test(c.org.mailPlatform) && /RESOLVER\.|5\.7\.133|5\.1\.10/.test(all)) report("G58", c.id, "a fictional mail platform shows an Exchange Online status text");
  if (/exchange online/i.test(c.org.mailPlatform) && /550 5\.1\.10/.test(all)) report("G58", c.id, "an unknown recipient in a cloud-only Exchange Online tenant is rejected at the edge with 550 5.4.1 (Directory-Based Edge Blocking), not 5.1.10");
  if (/explicit/i.test(t.proxySource ?? "")) {
    const siteIps = new Set(t.domains.flatMap(d => d.a ?? []));
    for (const r of t.endpointEvents?.rows ?? []) {
      const m = /^(\d+\.\d+\.\d+\.\d+):(80|443)\b/.exec(r.remote ?? "");
      if (r.kind === "network" && m && siteIps.has(m[1])) report("G58", c.id, `endpoint ${r.spot ?? r.time}: the proxy is explicit, so the remote address of a web connection is the proxy, not ${m[1]}`);
    }
  }
}

// ── G59 ──────────────────────────────────────────────────────────────────────
/**
 * A domain whose hosts appear in the proxy log or the URLs tool is a web domain: its entry answers the first
 * thing a responder runs (dig A or CNAME), so it carries an A or CNAME answer, and an A answer carries its ASN.
 * Mail-only names (SPF includes, bounce domains) are exempt.
 */
export function checkR9Dns(c: PhishCase, report: Report): void {
  const hosts = new Set<string>();
  const add = (u?: string) => { if (!u) return; try { hosts.add(new URL(u).hostname.toLowerCase()); } catch { /* not a URL */ } };
  for (const r of c.tools.proxyLogs ?? []) add(r.url);
  for (const u of c.tools.urls ?? []) { add(u.url); add(u.finalUrl); }
  for (const d of c.tools.domains) {
    const dom = d.domain.toLowerCase();
    const served = [...hosts].filter(h => h === dom || h.endsWith(`.${dom}`));
    if (!served.length) continue;
    // Wave S (G82): a host with its own entry (and certificate) answers for itself; the apex then needs no A.
    const own = (h: string) => c.tools.domains.some(x => x.domain.toLowerCase() === h && (x.a?.length || x.cname?.length));
    if (served.every(h => h !== dom && own(h))) continue;
    if (!d.a?.length && !d.cname?.length) report("G59", c.id, `domain ${d.domain} serves web pages in this case but its entry has no A or CNAME answer`);
    if (d.a?.length && !d.asn) report("G59", c.id, `domain ${d.domain} has an A answer without its ASN`);
  }
}

// ── G61 ──────────────────────────────────────────────────────────────────────
/**
 * Every person the rows name (proxy, sign-in, endpoint, audit, mail search recipients) has a role line: in the
 * brief or a record as "name (Role)", or in tools.people. The roles are job titles; they never say what the
 * person did in the case (VERDICT_LEAN-free, checked with G42's pattern).
 */
const VERDICT_WORDS = /\b(phish|malicious|attacker|compromis|victim|legitimate|benign|fraud|scam|spoof|stolen)\w*/i;
export function checkR9People(c: PhishCase, report: Report): void {
  const t = c.tools;
  const users = new Set<string>();
  const add = (x?: string) => { if (!x || x === "-") return; const l = x.toLowerCase().split("@")[0].replace(/^.*\\/, ""); if (/^[a-z]\.[a-z-]+$/.test(l)) users.add(l); };
  t.proxyLogs?.forEach(r => add(r.user)); t.signInLog?.rows.forEach(r => add(r.user)); t.endpointEvents?.rows.forEach(r => add(r.user));
  t.auditLogs?.forEach(l => l.rows.forEach(r => add(r.user))); t.mailboxSearch?.rows.forEach(r => add(r.recipient));
  const named = new Set((t.people ?? []).map(p => p.user.toLowerCase()));
  const hay = `${c.brief} ${JSON.stringify(t.businessRecords ?? [])}`;
  for (const u of users) {
    if (named.has(u)) continue;
    if (new RegExp(`${u.replace(".", "\\.")}[^,.;]{0,6}\\(`, "i").test(hay)) continue;
    report("G61", c.id, `${u} appears in the rows but has no role line (brief, a record, or tools.people)`);
  }
  for (const p of t.people ?? []) if (VERDICT_WORDS.test(p.role)) report("G61", c.id, `people: the role of ${p.user} says what happened ("${p.role}")`);
}

// ── G62 ──────────────────────────────────────────────────────────────────────
/** A text case says plainly what the phone and IT keep (tools.phoneLogs), and the line agrees with the tools shown. */
export function checkR9PhoneLogs(c: PhishCase, report: Report): void {
  if (c.artifact.kind !== "sms") return;
  const n = c.tools.phoneLogs;
  if (!n) { report("G62", c.id, "a text case has no phoneLogs line saying what the phone and IT keep"); return; }
  const hasProxy = !!c.tools.proxyLogs?.length;
  if (hasProxy && !/proxy/i.test(n)) report("G62", c.id, "phoneLogs does not mention the proxy log the case shows");
  if (!hasProxy && /\(Proxy logs\)/.test(n)) report("G62", c.id, "phoneLogs points to Proxy logs, which the case does not have");
  if (/\(Records\)/.test(n) && !c.tools.businessRecords?.length) report("G62", c.id, "phoneLogs points to Records, which the case does not have");
}
