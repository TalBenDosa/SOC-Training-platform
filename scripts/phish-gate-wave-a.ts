/**
 * Gate checks from the round-4 playtest, wave A (Tal 2026-12-12). Called by validate-phishing.ts
 * for every case. Each check guards a defect class the testers found, so it cannot come back.
 *
 *  G25  tool notes are raw observations: no conclusion phrases in reputation notes, sandbox notes,
 *       request notes or attachment analysis lines ("unrelated", "borrowed", "listed as '...'",
 *       "with default ... settings", "which Explorer ignores", "info-stealer", "exit node"...).
 *  G26  browser versions fit the date of the row: Chrome and Edge major within 3 releases below the
 *       stable release of that day (or one above), Safari major within one of that year's release,
 *       Firefox major within 3 of the stable release.
 *  G27  one browser per session: sign-in rows with the same session id and client IP carry one version
 *       of each browser (a different device or app is allowed: that is a replay); proxy rows of one host on one day carry one Chrome major per browser family.
 *  G28  mail between two Exchange Online tenants keeps the sender tenant's own result line,
 *       renamed Authentication-Results-Original, when our gateway is Exchange Online.
 */
import type { PhishCase, PhishKey } from "../src/lib/phishing/types";

type Report = (code: string, id: string, msg: string) => void;

/** G25: phrases that draw the conclusion for the learner instead of showing what was observed. */
// R5 playtest (2026-12-13): also the copy and decode conclusions, form summaries, and intel counts only a
// mail provider could know ("copied page", "Both forms post to", "Unicode form", "webmail logins to 14 mailboxes").
const G25_WORDS = /\b(copied (?:page|site|form)|the copy\b|both forms post|unicode form|decod(?:es|ed) (?:to|as)\b|(?:webmail |smtp auth |imap )?logins? to \d+ (?:mailboxes|mail hosts|mail servers|accounts)|submissions to \d+ (?:mail )?servers|seen in \d+ submissions|receives post requests|answers with \S+ response headers|unrelated|borrow(?:s|ed|ing)? (?:the|a|its) |listed as '|with default \S+ settings|which \S+ ignores|no network request is made|processes started in the run: none|info-?stealer|stealer\b|exit node|residential proxy exit|cross-(?:site|origin) form posts?|inside the same tab|not by the page|hidden from the user|to trick|so that the user|disguised|pretend\w*|posing as|masquerad\w*|evad(?:e|es|ing) detection|windows? (?:drawn )?inside the page|open windows and tabs \d|in the page source, hidden)/i;

function toolNotes(c: PhishCase): [string, string][] {
  const out: [string, string][] = [];
  const t = c.tools;
  for (const d of t.domains) d.reputation.forEach(r => r.note && out.push([`${d.domain} reputation (${r.engine})`, r.note]));
  for (const ip of t.ips ?? []) ip.reputation.forEach(r => r.note && out.push([`${ip.ip} reputation (${r.engine})`, r.note]));
  for (const u of t.urls) {
    if (u.screenshotNote) out.push([`sandbox ${u.url} screenshot`, u.screenshotNote]);
    u.httpRequests?.forEach(r => r.note && out.push([`sandbox ${u.url} request`, r.note]));
  }
  if (c.artifact.kind === "email") for (const f of c.artifact.attachments ?? []) {
    f.analysis.details.forEach(l => out.push([`attachment ${f.name} detail`, l]));
    f.analysis.sandbox?.forEach(l => out.push([`attachment ${f.name} sandbox`, l]));
  }
  return out;
}

/** Chrome stable major on a day: four-weekly up to 152 (2026-08-25), two-weekly from 153 (2026-09-08). */
export function chromeMajorAt(day: string): number {
  const d = Date.parse(`${day.slice(0, 10)}T12:00:00Z`);
  const a152 = Date.parse("2026-08-25T00:00:00Z"), a153 = Date.parse("2026-09-08T00:00:00Z");
  const DAY = 86400000;
  if (d >= a153) return 153 + Math.floor((d - a153) / (14 * DAY));
  if (d >= a152) return 152;
  return 152 - Math.ceil((a152 - d) / (28 * DAY));
}
/** Safari major in a year: a new major each September (Safari 26 in September 2025). */
export function safariMajorAt(day: string): number {
  const y = Number(day.slice(0, 4)), m = Number(day.slice(5, 7));
  return y - 2000 + (m >= 9 && Number(day.slice(8, 10)) >= 15 ? 1 : m >= 10 ? 1 : 0);
}
/**
 * Firefox stable major: four-weekly (144 on 2025-10-14) up to 154, two-weekly from 155 on 2026-09-01
 * (Mozilla SUMO blog, "Firefox new release cadence and what to expect", 2026-08-19; checked 2026-12-13).
 */
export function firefoxMajorAt(day: string): number {
  const d = Date.parse(`${day.slice(0, 10)}T12:00:00Z`);
  const a155 = Date.parse("2026-09-01T00:00:00Z"), DAY = 86400000;
  if (d >= a155) return 155 + Math.floor((d - a155) / (14 * DAY));
  return Math.min(154, 144 + Math.floor((d - Date.parse("2025-10-14T00:00:00Z")) / (28 * DAY)));
}

function browserEra(ua: string, day: string, old: boolean): string | null {
  const chrome = /\b(?:Chrome|Edg|CriOS|EdgA|EdgiOS)\/(\d+)/.exec(ua);
  if (chrome && !/\bOPR\//.test(ua)) {
    const got = Number(chrome[1]), want = chromeMajorAt(day);
    for (const m of ua.matchAll(/\b(Chrome|Edg)\/(\d+)/g)) if (Number(m[2]) !== got) return `${m[1]}/${m[2]} and ${chrome[0]} in one user agent`;
    if ((!old && got < want - 3) || got > want + 1) return `${chrome[0]} on ${day.slice(0, 10)}, when the stable release was ${want}`;
  }
  const safari = /\bVersion\/(\d+)(?:\.\d+)* (?:Mobile\/\S+ )?Safari\//.exec(ua);
  if (safari) {
    const got = Number(safari[1]), want = safariMajorAt(day);
    if ((!old && got < want - 1) || got > want) return `Safari ${safari[1]} on ${day.slice(0, 10)}, when the current release was ${want}`;
  }
  const ff = /\bFirefox\/(\d+)/.exec(ua);
  if (ff) {
    const got = Number(ff[1]), want = firefoxMajorAt(day);
    if ((!old && got < want - 3) || got > want + 1) return `Firefox/${got} on ${day.slice(0, 10)}, when the stable release was ${want}`;
  }
  return null;
}

export function checkWaveA(c: PhishCase, k: PhishKey, report: Report): void {
  const t = c.tools;
  // Rows the key cites as evidence may carry an outdated browser on purpose (an attacker's pinned
  // automation browser); every other row is a normal user and runs a current one.
  const evidence = new Set<string>([...k.indicators.flatMap(i => i.spots)]);

  // G25
  for (const [where, txt] of toolNotes(c)) {
    // Text inside quotes is what a page or file says, not what the tool concludes.
    const m = G25_WORDS.exec(txt.replace(/'[^']*'/g, "''").replace(/"[^"]*"/g, '""'));
    if (m) report("G25", c.id, `${where} draws a conclusion ("${m[0]}"): "${txt.slice(0, 100)}"`);
  }

  // G26
  const rows: { where: string; time: string; ua?: string; spot?: string }[] = [];
  for (const r of t.proxyLogs ?? []) rows.push({ where: `proxy ${r.time}`, time: r.time, ua: r.userAgent, spot: r.spot });
  for (const r of t.signInLog?.rows ?? []) rows.push({ where: `sign-in ${r.time}`, time: r.time, ua: r.userAgent, spot: r.spot });
  for (const r of rows) {
    if (!r.ua) continue;
    const bad = browserEra(r.ua, r.time, !!r.spot && evidence.has(r.spot));
    if (bad) report("G26", c.id, `${r.where}: ${bad}`);
  }

  // G27
  // A session may move to another device or app (that is what a replayed token looks like), but the
  // same browser on the same platform keeps one version inside a session.
  const bySession = new Map<string, Set<string>>();
  for (const r of t.signInLog?.rows ?? []) {
    if (!r.sessionId || !r.clientIp || !r.userAgent) continue;
    const key = `${r.sessionId} ${r.clientIp} ${r.userAgent.replace(/\d+(?:[._]\d+)*/g, "#")}`;
    if (!bySession.has(key)) bySession.set(key, new Set());
    bySession.get(key)!.add(r.userAgent);
  }
  for (const [key, uas] of bySession) if (uas.size > 1) report("G27", c.id, `one browser in session ${key.split(" ").slice(0, 2).join(" ")} with ${uas.size} versions: ${[...uas].map(u => u.slice(-40)).join(" | ")}`);
  const byHostDay = new Map<string, Set<string>>();
  for (const r of t.proxyLogs ?? []) {
    if (!r.userAgent || !r.host) continue;
    const fam = /\bEdg\//.test(r.userAgent) ? "Edge" : /\bChrome\//.test(r.userAgent) ? "Chrome" : null;
    const major = /\bChrome\/(\d+)/.exec(r.userAgent)?.[1];
    if (!fam || !major) continue;
    const k = `${r.host} ${r.time.slice(0, 10)} ${fam}`;
    if (!byHostDay.has(k)) byHostDay.set(k, new Set());
    byHostDay.get(k)!.add(major);
  }
  for (const [k, majors] of byHostDay) if (majors.size > 1) report("G27", c.id, `proxy rows of ${k} carry several majors: ${[...majors].join(", ")}`);

  // G28
  const a = c.artifact;
  if (a.kind === "email" && /mail\.protection\.outlook\.com/i.test(a.gateway?.mxHop ?? "")) {
    const raw = a.rawHeaders;
    const fromTenant = /^Message-ID:\s*\n?\s*<[^>]+\.prod\.outlook\.com>/im.test(raw) && /^X-MS-Exchange-SenderADCheck:/im.test(raw);
    if (fromTenant && !/^Authentication-Results-Original:/im.test(raw)) report("G28", c.id, "message from another Exchange Online tenant without the sender tenant's Authentication-Results-Original line");
  }
  for (const m of t.mailboxSearch?.messages ?? []) {
    const raw = m.rawHeaders;
    if (!/mail\.protection\.outlook\.com/i.test(raw)) continue;
    const fromTenant = /^Message-ID:\s*\n?\s*<[^>]+\.prod\.outlook\.com>/im.test(raw) && /^X-MS-Exchange-SenderADCheck:/im.test(raw) && /^X-MS-Exchange-Organization-MessageDirectionality:\s*Incoming/im.test(raw);
    if (fromTenant && !/^Authentication-Results-Original:/im.test(raw)) report("G28", c.id, `thread message ${m.id} from another Exchange Online tenant without Authentication-Results-Original`);
  }
}
