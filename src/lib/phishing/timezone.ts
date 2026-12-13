/**
 * Time zones (R4 playtest, Tal 2026-12-12): every time the learner reads is shown in ONE clearly
 * labelled zone, the organisation's local time. Raw records keep their native zone (a proxy that logs
 * UTC, a header stamped -0800); the page converts them for display and keeps the logged value next to
 * the converted one, so nobody has to convert in their head. Pure and isomorphic: the Tools panel and
 * the gate (phish-gate-time.ts) both use it.
 */

const DAY = 86400000;
function lastSunday(year: number, month: number, hourUtc: number): number {
  const last = new Date(Date.UTC(year, month + 1, 0, hourUtc));
  return last.getTime() - last.getUTCDay() * DAY;
}
function firstSunday(year: number, month: number, hourUtc: number): number {
  const first = new Date(Date.UTC(year, month, 1, hourUtc));
  return first.getTime() + ((7 - first.getUTCDay()) % 7) * DAY;
}
function nthSunday(year: number, month: number, n: number, hourUtc: number): number {
  return firstSunday(year, month, hourUtc) + (n - 1) * 7 * DAY;
}
/** EU summer time: last Sunday of March 01:00 UTC to last Sunday of October 01:00 UTC. */
export const euSummer = (utc: number): boolean => {
  const y = new Date(utc).getUTCFullYear();
  return utc >= lastSunday(y, 2, 1) && utc < lastSunday(y, 9, 1);
};
/** New Zealand daylight time: last Sunday of September to first Sunday of April (02:00/03:00 local). */
export const nzSummer = (utc: number): boolean => {
  const y = new Date(utc).getUTCFullYear();
  const end = firstSunday(y, 3, 14) - DAY, start = lastSunday(y, 8, 14) - DAY;
  return utc < end || utc >= start;
};
/** South-east Australia daylight time: first Sunday of October to first Sunday of April (16:00 UTC the day before). */
export const auSummer = (utc: number): boolean => {
  const y = new Date(utc).getUTCFullYear();
  const end = firstSunday(y, 3, 16) - DAY, start = firstSunday(y, 9, 16) - DAY;
  return utc < end || utc >= start;
};
/** US and Canada (Eastern) daylight time: second Sunday of March 07:00 UTC to first Sunday of November 06:00 UTC. */
export const naSummer = (utc: number): boolean => {
  const y = new Date(utc).getUTCFullYear();
  return utc >= nthSunday(y, 2, 2, 7) && utc < firstSunday(y, 10, 6);
};

export interface Zone { label: string; offsetMin: (utcGuess: number) => number; season?: { rule: "eu" | "nz" | "au" | "na"; summer: boolean } }
const EU_WINTER: Record<string, number> = { WET: 0, GMT: 0, CET: 60, EET: 120 };
const EU_SUMMER: Record<string, number> = { WEST: 60, BST: 60, CEST: 120, EEST: 180 };

/** Reads a tool's time-zone label ("CET (UTC+1)", "UTC", "CET/CEST (Europe/Berlin)", "NZDT (UTC+13)"). Null when unreadable. */
export function readZone(label: string): Zone | null {
  const l = label.trim();
  const region = /\b(Europe|Pacific|Africa|Asia|America|Australia)\/([A-Za-z_]+)/.exec(l);
  const dual = /\b([A-Z]{3,4})\/([A-Z]{3,5})\b/.exec(l);
  if (region || dual) {
    const isNz = region?.[2] === "Auckland" || /NZST|NZDT/.test(l);
    if (isNz) return { label: l, offsetMin: u => (nzSummer(u) ? 780 : 720) };
    if (region?.[1] === "Australia" || /AEST|AEDT/.test(l)) return { label: l, offsetMin: u => (auSummer(u) ? 660 : 600) };
    if (region?.[1] === "America" || /\bEST\/EDT\b/.test(l)) return { label: l, offsetMin: u => (naSummer(u) ? -240 : -300) };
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
  if (abbr === "AEST") return { label: l, offsetMin: () => 600, season: { rule: "au", summer: false } };
  if (abbr === "AEDT") return { label: l, offsetMin: () => 660, season: { rule: "au", summer: true } };
  if (abbr === "EST") return { label: l, offsetMin: () => -300, season: { rule: "na", summer: false } };
  if (abbr === "EDT") return { label: l, offsetMin: () => -240, season: { rule: "na", summer: true } };
  if (fixed !== null) return { label: l, offsetMin: () => fixed };
  return null;
}

/** "YYYY-MM-DD HH:MM[:SS]" in a zone, as UTC ms. */
export function toUtc(time: string, zone: Zone): number | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})(?::(\d{2}))?/.exec(time.trim());
  if (!m) return null;
  const wall = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] ?? 0));
  let u = wall - zone.offsetMin(wall) * 60000;
  u = wall - zone.offsetMin(u) * 60000;
  return u;
}

/** The organisation's local zone: the one zone every time in a case is shown in. */
export interface CaseZone {
  /** Standard and summer abbreviations, the base offset in minutes and the DST rule. */
  std: string; dst?: string; base: number; rule?: (utc: number) => boolean;
}
const COUNTRY_ZONE: Record<string, CaseZone> = {
  "United Kingdom": { std: "GMT", dst: "BST", base: 0, rule: euSummer },
  Ireland: { std: "GMT", dst: "IST", base: 0, rule: euSummer },
  Portugal: { std: "WET", dst: "WEST", base: 0, rule: euSummer },
  Finland: { std: "EET", dst: "EEST", base: 120, rule: euSummer },
  Estonia: { std: "EET", dst: "EEST", base: 120, rule: euSummer },
  Latvia: { std: "EET", dst: "EEST", base: 120, rule: euSummer },
  Lithuania: { std: "EET", dst: "EEST", base: 120, rule: euSummer },
  Bulgaria: { std: "EET", dst: "EEST", base: 120, rule: euSummer },
  Romania: { std: "EET", dst: "EEST", base: 120, rule: euSummer },
  Greece: { std: "EET", dst: "EEST", base: 120, rule: euSummer },
  "New Zealand": { std: "NZST", dst: "NZDT", base: 720, rule: nzSummer },
  Australia: { std: "AEST", dst: "AEDT", base: 600, rule: auSummer },
  Canada: { std: "EST", dst: "EDT", base: -300, rule: naSummer },
  "United States": { std: "EST", dst: "EDT", base: -300, rule: naSummer },
  Singapore: { std: "SGT", base: 480 },
  "Hong Kong": { std: "HKT", base: 480 },
  "South Africa": { std: "SAST", base: 120 },
  // Round 8: Iceland keeps UTC+0 all year (no summer time), written GMT as the local clocks show it.
  Iceland: { std: "GMT", base: 0 },
};
const CENTRAL: CaseZone = { std: "CET", dst: "CEST", base: 60, rule: euSummer };
export const caseZone = (org?: { country?: string }): CaseZone => COUNTRY_ZONE[org?.country ?? ""] ?? CENTRAL;
/**
 * R6 (gate G41): the countries that really keep Central European Time. caseZone falls back to CET for any
 * name it does not know, so a new country must be added either to COUNTRY_ZONE or here, never left to the
 * fallback by accident.
 */
export const CET_COUNTRIES: ReadonlySet<string> = new Set(["Austria", "Belgium", "Croatia", "Czechia", "Denmark", "France", "Germany", "Hungary", "Italy", "Luxembourg", "Netherlands", "Norway", "Poland", "Slovakia", "Slovenia", "Spain", "Sweden", "Switzerland"]);
export const zoneKnown = (country?: string): boolean => !!country && (country in COUNTRY_ZONE || CET_COUNTRIES.has(country));

const summer = (z: CaseZone, utc: number) => !!(z.dst && z.rule?.(utc));
export const zoneOffset = (z: CaseZone, utc: number): number => z.base + (summer(z, utc) ? 60 : 0);
export const zoneAbbr = (z: CaseZone, utc: number): string => (summer(z, utc) ? z.dst! : z.std);
const off = (min: number) => `UTC${min < 0 ? "-" : "+"}${Math.floor(Math.abs(min) / 60)}${Math.abs(min) % 60 ? `:${String(Math.abs(min) % 60).padStart(2, "0")}` : ""}`;
/** "CET (UTC+1)" at the given instant (the report day by default). */
export function zoneLabel(z: CaseZone, utc = Date.UTC(2026, 11, 8, 12)): string {
  return `${zoneAbbr(z, utc)} (${off(zoneOffset(z, utc))})`;
}
const pad = (n: number) => String(n).padStart(2, "0");
/** UTC ms as "YYYY-MM-DD HH:MM[:SS]" local time of the case zone. */
export function fmtLocal(utc: number, z: CaseZone, seconds = true): string {
  const d = new Date(utc + zoneOffset(z, utc) * 60000);
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}${seconds ? `:${pad(d.getUTCSeconds())}` : ""}`;
}

/**
 * A logged row time ("YYYY-MM-DD HH:MM[:SS]" in the tool's zone `srcTz`) shown in the case zone.
 * `logged` is set when the tool logs in another zone: the page shows it next to the converted time.
 */
export function showTime(time: string, srcTz: string | undefined, z: CaseZone): { shown: string; logged?: string; summer?: string } {
  const src = srcTz ? readZone(srcTz) : null;
  const utc = src ? toUtc(time, src) : null;
  if (utc === null) return { shown: time };
  const seconds = /:\d{2}:\d{2}/.test(time);
  const shown = fmtLocal(utc, z, seconds);
  const abbr = zoneAbbr(z, utc);
  const out: { shown: string; logged?: string; summer?: string } = { shown };
  if (abbr !== z.std) out.summer = abbr;
  if (shown !== time.trim()) out.logged = `${time.trim()} ${srcTz!.replace(/\s*\(.*\)$/, "").trim()}`;
  return out;
}

const MON = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
/** UTC ms as "YYYY-MM-DD HH:MM:SS ABBR" in a place's zone label ("CET/CEST (Europe/Amsterdam)"), or null when unreadable. */
export function fmtInZone(utc: number, tz: string): string | null {
  const z = readZone(tz);
  if (!z) return null;
  const offMin = z.offsetMin(utc);
  const d = new Date(utc + offMin * 60000);
  const dual = /\b([A-Z]{3,4})\/([A-Z]{3,5})\b/.exec(tz);
  const abbr = dual ? (offMin === (EU_WINTER[dual[1]] ?? NaN) ? dual[1] : dual[2]) : (/^([A-Z]{2,5})\b/.exec(tz.trim())?.[1] ?? "");
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}${abbr ? ` ${abbr}` : ""}`;
}

/** RFC 5322 date ("Tue, 8 Dec 2026 13:06:15 +0000 (UTC)") as UTC ms, or null. */
export function parseMailDate(v: string): number | null {
  const m = /(\d{1,2})\s+([A-Za-z]{3})\s+(\d{4})\s+(\d{1,2}):(\d{2})(?::(\d{2}))?\s*([+-]\d{4})/.exec(v);
  if (!m) return null;
  const mon = MON.indexOf(m[2].toLowerCase());
  if (mon < 0) return null;
  const sign = m[7][0] === "-" ? -1 : 1;
  const offMin = sign * (Number(m[7].slice(1, 3)) * 60 + Number(m[7].slice(3)));
  return Date.UTC(+m[3], mon, +m[1], +m[4], +m[5], +(m[6] ?? 0)) - offMin * 60000;
}

/** Every dated header of a raw block, top to bottom: the Date header and each Received hop. */
export function headerTimes(raw: string): { header: string; host?: string; logged: string; utc: number }[] {
  const out: { header: string; host?: string; logged: string; utc: number }[] = [];
  const fields: { name: string; value: string }[] = [];
  for (const line of raw.replace(/\r\n/g, "\n").split("\n")) {
    if (line === "") break;
    if (/^[ \t]/.test(line) && fields.length) { fields[fields.length - 1].value += " " + line.trim(); continue; }
    const m = /^([!-9;-~]+):\s?(.*)$/.exec(line);
    if (m) fields.push({ name: m[1], value: m[2] });
  }
  for (const f of fields) {
    if (/^Received$/i.test(f.name)) {
      const date = f.value.includes(";") ? f.value.slice(f.value.lastIndexOf(";") + 1).trim() : "";
      const utc = parseMailDate(date);
      const host = /\bby\s+(\S+)/i.exec(f.value)?.[1];
      if (utc !== null) out.push({ header: "Received", host, logged: date.replace(/\s+/g, " "), utc });
    } else if (/^Date$/i.test(f.name)) {
      const utc = parseMailDate(f.value);
      if (utc !== null) out.push({ header: "Date", logged: f.value.trim(), utc });
    }
  }
  return out;
}
