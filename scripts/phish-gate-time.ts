/**
 * Gate checks for time and sending-software realism (playtest round 2, Wave C: G15, G17, G18, G19).
 * Pure functions over one case and its key; validate-phishing.ts calls checkTimeRealism per case.
 *
 *  G15  No row dated in summer time sits under a winter-time label (and the reverse): proxyTz,
 *       signInLog.tz, endpointEvents.tz and mailboxSearch.tz against each row's date (EU rule:
 *       last Sunday of March to last Sunday of October, 01:00 UTC; NZ rule: last Sunday of
 *       September to first Sunday of April). A label that names both (CET/CEST) or a region
 *       (Europe/Berlin) is DST-aware and passes. Header dates that carry a zone comment
 *       ("+0100 (CET)") must have the offset of that zone on that date.
 *  G17  A weekday written next to a date (quoted "Sent:" lines, Date and Received headers, the mail
 *       client's date, ticket text) is that date's weekday.
 *  G18  FILETIMEs in Outlook Message-IDs, Outlook NextPart boundaries and Thread-Index headers, and
 *       the millisecond stamps of JavaMail Message-IDs and boundaries, sit at the message date:
 *       never after it, a Thread-Index start at most 60 days before it, the others within minutes.
 *       A JavaMail boundary ends in 13 digits (milliseconds), never 10.
 *  G19  A proxy row that opens a host linked in the message is not earlier than that user's delivery row in the
 *       mail search (compared in UTC, each tool in its own time zone).
 */
import type { PhishCase, PhishKey } from "../src/lib/phishing/types";
import { collectCase } from "../src/lib/phishing/collect";
import { parseUrl, registrableDomain } from "../src/lib/phishing/urlTools";

type Report = (code: string, id: string, msg: string) => void;

const MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
const WEEKDAYS = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];
const DAY = 86400000;

/** Sunday on or before the last day of a month, at `hourUtc`. */
function lastSunday(year: number, month: number, hourUtc: number): number {
  const last = new Date(Date.UTC(year, month + 1, 0, hourUtc));
  return last.getTime() - last.getUTCDay() * DAY;
}
function firstSunday(year: number, month: number, hourUtc: number): number {
  const first = new Date(Date.UTC(year, month, 1, hourUtc));
  return first.getTime() + ((7 - first.getUTCDay()) % 7) * DAY;
}
/** EU summer time: last Sunday of March 01:00 UTC to last Sunday of October 01:00 UTC. */
export const euSummer = (utc: number): boolean => {
  const y = new Date(utc).getUTCFullYear();
  return utc >= lastSunday(y, 2, 1) && utc < lastSunday(y, 9, 1);
};
/** New Zealand daylight time: last Sunday of September 02:00 NZST (14:00 UTC the day before) to first Sunday of April 03:00 NZDT (14:00 UTC the day before). */
export const nzSummer = (utc: number): boolean => {
  const y = new Date(utc).getUTCFullYear();
  const end = firstSunday(y, 3, 14) - DAY, start = lastSunday(y, 8, 14) - DAY;
  return utc < end || utc >= start;
};

interface Zone { label: string; offsetMin: (utcGuess: number) => number; season?: { rule: "eu" | "nz"; summer: boolean } }
const EU_WINTER: Record<string, number> = { WET: 0, GMT: 0, CET: 60, EET: 120 };
const EU_SUMMER: Record<string, number> = { WEST: 60, BST: 60, CEST: 120, EEST: 180 };
/** Reads a tool's time-zone label. Returns null for a label it cannot read. */
export function readZone(label: string): Zone | null {
  const l = label.trim();
  const region = /\b(Europe|Pacific|Africa|Asia|America|Australia)\/([A-Za-z_]+)/.exec(l);
  const dual = /\b([A-Z]{3,4})\/([A-Z]{3,5})\b/.exec(l);
  if (region || dual) {
    // A DST-aware label: the offset follows the region's rule.
    const isNz = region?.[2] === "Auckland" || /NZST|NZDT/.test(l);
    if (isNz) return { label: l, offsetMin: u => (nzSummer(u) ? 780 : 720) };
    const std = dual ? EU_WINTER[dual[1]] : undefined;
    const base = std ?? (region?.[1] === "Europe" ? (/London|Dublin|Lisbon/.test(region[2]) ? 0 : /Helsinki|Tallinn|Riga|Vilnius|Kyiv|Athens|Bucharest|Sofia/.test(region[2]) ? 120 : 60) : undefined);
    if (base === undefined) return null;
    return { label: l, offsetMin: u => base + (euSummer(u) ? 60 : 0) };
  }
  const abbr = /^([A-Z]{2,5})\b/.exec(l)?.[1];
  const utcOff = /UTC\s*([+-])\s*(\d{1,2})(?::(\d{2}))?/.exec(l);
  const fixed = utcOff ? (utcOff[1] === "-" ? -1 : 1) * (Number(utcOff[2]) * 60 + Number(utcOff[3] ?? 0)) : /^UTC\b|^GMT\b/.test(l) ? 0 : null;
  if (abbr && abbr in EU_WINTER) return { label: l, offsetMin: () => fixed ?? EU_WINTER[abbr], season: { rule: "eu", summer: false } };
  if (abbr && abbr in EU_SUMMER) return { label: l, offsetMin: () => fixed ?? EU_SUMMER[abbr], season: { rule: "eu", summer: true } };
  if (abbr === "NZST") return { label: l, offsetMin: () => 720, season: { rule: "nz", summer: false } };
  if (abbr === "NZDT") return { label: l, offsetMin: () => 780, season: { rule: "nz", summer: true } };
  if (fixed !== null) return { label: l, offsetMin: () => fixed };
  return null;
}

/** "YYYY-MM-DD HH:MM[:SS]" in a zone, as UTC ms. */
export function toUtc(time: string, zone: Zone): number | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})(?::(\d{2}))?/.exec(time.trim());
  if (!m) return null;
  const wall = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] ?? 0));
  // Two passes: the offset depends on the instant, the instant on the offset.
  let u = wall - zone.offsetMin(wall) * 60000;
  u = wall - zone.offsetMin(u) * 60000;
  return u;
}

/** Every string inside a value, with its path. */
function strings(v: unknown, path: string, out: [string, string][]) {
  if (typeof v === "string") out.push([path, v]);
  else if (Array.isArray(v)) v.forEach((x, i) => strings(x, `${path}[${i}]`, out));
  else if (v && typeof v === "object") for (const [k, x] of Object.entries(v)) strings(x, path ? `${path}.${k}` : k, out);
}

/** Unfolded header fields of a raw block (stops at the body). */
function headerFields(raw: string): { name: string; value: string }[] {
  const out: { name: string; value: string }[] = [];
  for (const l of raw.replace(/\r\n/g, "\n").split("\n")) {
    if (l === "") break;
    if (/^[ \t]/.test(l) && out.length) { out[out.length - 1].value += " " + l.trim(); continue; }
    const m = /^([!-9;-~]+):\s?(.*)$/.exec(l);
    if (m) out.push({ name: m[1], value: m[2] });
  }
  return out;
}
const get = (raw: string, name: string) => headerFields(raw).find(f => f.name.toLowerCase() === name.toLowerCase())?.value;

// FILETIME: 100 ns ticks since 1601-01-01 UTC.
const FT_EPOCH = 11644473600000n;
const ftToMs = (ft: bigint): number => Number(ft / 10000n - FT_EPOCH);
const fmt = (ms: number) => new Date(ms).toISOString().replace(".000Z", "Z");

/** Thread-Index: header time and (when child blocks follow) the time of the last child. Both Outlook (01 d? ..) and Exchange (01 01 d? ..) header forms. */
export function decodeThreadIndex(b64: string): { start: number; last: number } | null {
  let b: Buffer;
  try { b = Buffer.from(b64.replace(/\s+/g, ""), "base64"); } catch { return null; }
  if (b.length < 22 || (b.length - 22) % 5 !== 0 || b[0] !== 1) return null;
  const be = (from: number, n: number) => { let x = 0n; for (let i = 0; i < n; i++) x = (x << 8n) | BigInt(b[from + i]); return x; };
  // Exchange form: reserved 0x01, then the top 40 bits of the FILETIME (which itself starts 0x01).
  // Outlook form: the top 48 bits of the FILETIME, whose first byte is the 0x01.
  const base = b[1] === 1 ? be(1, 5) << 24n : be(0, 6) << 16n;
  const start = ftToMs(base);
  let last = start;
  for (let off = 22; off + 5 <= b.length; off += 5) {
    const v = be(off, 4);
    const code = v >> 31n, d = v & 0x7fffffffn;
    last = ftToMs(base + (code ? d << 23n : d << 18n));
  }
  return { start, last };
}

function parseHeaderDate(v?: string): number | null {
  if (!v) return null;
  const t = Date.parse(v.replace(/\s*\([^)]*\)\s*$/, ""));
  return Number.isNaN(t) ? null : t;
}

export function checkTimeRealism(c: PhishCase, k: PhishKey, report: Report): void {
  const t = c.tools;

  // ── G15: summer rows under winter labels ──
  const tables: [string, string | undefined, string[]][] = [
    ["proxy", t.proxyTz, (t.proxyLogs ?? []).map(r => r.time)],
    ["sign-in log", t.signInLog?.tz, (t.signInLog?.rows ?? []).map(r => r.time)],
    ["endpoint events", t.endpointEvents?.tz, (t.endpointEvents?.rows ?? []).map(r => r.time)],
    ["mail search", t.mailboxSearch?.tz, (t.mailboxSearch?.rows ?? []).map(r => r.time)],
  ];
  for (const [what, label, times] of tables) {
    if (!label || !times.length) continue;
    const z = readZone(label);
    if (!z) { report("G15", c.id, `${what}: time zone label "${label}" cannot be read`); continue; }
    if (!z.season) continue;
    for (const tm of times) {
      const u = toUtc(tm, z);
      if (u === null) continue;
      const summer = z.season.rule === "eu" ? euSummer(u) : nzSummer(u);
      if (summer !== z.season.summer) report("G15", c.id, `${what} row ${tm} is in ${summer ? "summer" : "winter"} time, but the table is labelled "${label}"`);
    }
  }
  // Header dates with a zone comment: "+0100 (CET)".
  const raws: [string, string][] = [];
  if (c.artifact.kind === "email") raws.push(["headers", c.artifact.rawHeaders]);
  if (c.artifact.kind === "email" && c.artifact.gateway?.stamp) raws.push(["stamp", c.artifact.gateway.stamp]);
  t.mailboxSearch?.messages?.forEach(m => raws.push([`thread ${m.id}`, m.rawHeaders]));
  for (const [where, raw] of raws) for (const f of headerFields(raw)) {
    for (const m of f.value.matchAll(/(\d{1,2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2}) ([+-]\d{4}) \(([A-Z]{3,5})\)/g)) {
      const u = Date.parse(`${m[1]} ${m[2]}`);
      const off = (m[2][0] === "-" ? -1 : 1) * (Number(m[2].slice(1, 3)) * 60 + Number(m[2].slice(3)));
      const z = readZone(m[3]);
      if (Number.isNaN(u) || !z?.season) continue;
      const summer = z.season.rule === "eu" ? euSummer(u) : nzSummer(u);
      if (summer !== z.season.summer || z.offsetMin(u) !== off) report("G15", c.id, `${where} ${f.name}: "${m[0]}" names ${m[3]}, which is not the zone in force on that date or not that offset`);
    }
  }

  // ── G17: weekdays next to dates ──
  const texts: [string, string][] = [];
  strings(c, "case", texts);
  strings(k, "key", texts);
  const longDay = "(Mon|Tue|Wed|Thu|Fri|Sat|Sun)(?:day|sday|nesday|rsday|urday)?";
  const monthRe = "(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*";
  const reText = new RegExp(`\\b${longDay},?\\s+(\\d{1,2})\\s+${monthRe}\\.?(?:,?\\s+(\\d{4}))?`, "g");
  const reNum = new RegExp(`\\b(Mon|Tue|Wed|Thu|Fri|Sat|Sun)\\s+(\\d{2})/(\\d{2})/(\\d{4})\\b`, "g");
  for (const [path, s0] of texts) {
    const s = s0.replace(/\s+/g, " ");
    for (const m of s.matchAll(reText)) {
      const y = m[4] ? Number(m[4]) : 2026;
      const d = new Date(Date.UTC(y, MONTHS.indexOf(m[3].toLowerCase()), Number(m[2])));
      if (WEEKDAYS[d.getUTCDay()] !== m[1].toLowerCase()) report("G17", c.id, `${path}: "${m[0]}" but ${d.toISOString().slice(0, 10)} is a ${WEEKDAYS[d.getUTCDay()]}`);
    }
    for (const m of s.matchAll(reNum)) {
      const d = new Date(Date.UTC(Number(m[4]), Number(m[3]) - 1, Number(m[2])));
      if (WEEKDAYS[d.getUTCDay()] !== m[1].toLowerCase()) report("G17", c.id, `${path}: "${m[0]}" (DD/MM/YYYY) but that date is a ${WEEKDAYS[d.getUTCDay()]}`);
    }
  }

  // ── G18: sending-software clocks ──
  const msgs: [string, string][] = [];
  if (c.artifact.kind === "email") msgs.push(["headers", c.artifact.rawHeaders]);
  t.mailboxSearch?.messages?.forEach(m => msgs.push([`thread ${m.id}`, m.rawHeaders]));
  for (const [where, raw] of msgs) {
    const date = parseHeaderDate(get(raw, "Date"));
    if (date === null) continue;
    const near = (ms: number, what: string, beforeMin: number, afterMin: number) => {
      if (ms > date + afterMin * 60000) report("G18", c.id, `${where}: ${what} is ${fmt(ms)}, after the Date header (${fmt(date)})`);
      else if (ms < date - beforeMin * 60000) report("G18", c.id, `${where}: ${what} is ${fmt(ms)}, more than ${beforeMin >= 1440 ? `${beforeMin / 1440} days` : `${beforeMin} minutes`} before the Date header (${fmt(date)})`);
    };
    const mid = get(raw, "Message-ID") ?? "";
    const om = /<[0-9a-f]{4}([0-9a-f]{8})\$([0-9a-f]{8})\$[0-9a-f]{8}\$@/i.exec(mid);
    if (om) near(ftToMs((BigInt(`0x${om[1]}`) << 32n) | BigInt(`0x${om[2]}`)), "the Outlook Message-ID FILETIME", 10, 5);
    const jm = /<(\d{13})\.\d+\./.exec(mid);
    if (jm) near(Number(jm[1]), "the JavaMail Message-ID time", 10, 5);
    const ct = get(raw, "Content-Type") ?? "";
    const nb = /----=_NextPart_\d{3}_[0-9A-F]{4}_([0-9A-F]{8})\.([0-9A-F]{8})/i.exec(ct);
    if (nb) near(ftToMs((BigInt(`0x${nb[1]}`) << 32n) | BigInt(`0x${nb[2]}`)), "the Outlook boundary FILETIME", 10, 5);
    const jb = /----=_Part_\d+_\d+\.(\d+)/.exec(ct);
    if (jb) {
      if (jb[1].length !== 13) report("G18", c.id, `${where}: JavaMail boundary ends in ${jb[1].length} digits; JavaMail writes milliseconds (13 digits)`);
      else near(Number(jb[1]), "the JavaMail boundary time", 10, 5);
    }
    const ti = get(raw, "Thread-Index");
    if (ti) {
      const d = decodeThreadIndex(ti);
      if (!d) report("G18", c.id, `${where}: Thread-Index "${ti}" does not decode (22 bytes plus 5 per reply, starting 0x01)`);
      else {
        near(d.start, "the Thread-Index start", 60 * 1440, 5);
        if (d.last !== d.start) near(d.last, "the Thread-Index last reply", 120, 120);
      }
    }
  }

  // ── G19: no click on a lure domain before the user's delivery ──
  const mb = t.mailboxSearch, px = t.proxyLogs;
  if (mb?.rows.length && px?.length && t.proxyTz) {
    const zm = readZone(mb.tz), zp = readZone(t.proxyTz);
    if (zm && zp) {
      const org = registrableDomain(c.org.domain);
      // Hosts of the links in the message: a row to the same host is a click on one of them.
      const lure = new Set(collectCase(c).urls.map(u => parseUrl(u.url)).filter(p => p && !p.isIp && p.registrable !== org).map(p => p!.host.toLowerCase()));
      const subj = c.artifact.kind === "email" ? c.artifact.subject.trim().toLowerCase() : null;
      const local = (u: string) => u.toLowerCase().replace(/@.*/, "");
      const deliveries = new Map<string, number[]>();
      for (const r of mb.rows) {
        if (subj && r.subject.trim().toLowerCase() !== subj) continue;
        const u = toUtc(r.time, zm);
        if (u !== null) deliveries.set(local(r.recipient), [...(deliveries.get(local(r.recipient)) ?? []), u]);
      }
      for (const r of px) {
        const host = parseUrl(r.url);
        if (!host || host.isIp || !lure.has(host.host.toLowerCase())) continue;
        const got = deliveries.get(local(r.user));
        const click = toUtc(r.time, zp);
        if (!got?.length || click === null) continue;
        // The delivery that carried the link: the latest one before the click, within three days.
        const before = got.filter(u => u <= click && click - u <= 3 * DAY);
        const sameDayAfter = got.some(u => u > click && u - click < DAY);
        if (!before.length && sameDayAfter) report("G19", c.id, `proxy ${r.time} (${t.proxyTz}) ${r.user} opens ${host.host} before that user's delivery row in the mail search`);
      }
    }
  }
}
