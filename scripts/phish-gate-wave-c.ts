/**
 * Gate checks for the audit and server logs added in the round-4 playtest, wave C (Tal 2026-12-12).
 * Called by validate-phishing.ts for every case that has tools.auditLogs.
 *
 *  A1  a JSON record parses; a syslog line starts with a timestamp, a host and a program.
 *  A2  values carry over: the row's user (local part) and address appear in the record itself.
 *  A3  the record's own timestamp is the row's time (converted from the record's zone to the column's).
 *  A4  rows of one log are in time order.
 *  A5  the record names no conclusion (G2 and G16 words), outside quoted values that a product copies
 *      from the message itself (a subject line).
 */
import type { PhishCase } from "../src/lib/phishing/types";
import { readZone, toUtc } from "../src/lib/phishing/timezone";

type Report = (code: string, id: string, msg: string) => void;

const SYSLOG = /^(?:(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))|([A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2})) (\S+) ([\w./-]+)(?:\[\d+\])?: /;
const TIME_KEYS = ["CreationTime", "eventTime", "@timestamp", "created_at", "timestamp", "TimeGenerated"];
const CONCLUSION = /\b(malicious|phishing|attacker|stolen|compromised|suspicious|fraud\w*|fake|spoof\w*|impersonat\w*|lure|victim)\b/i;

/** The record's own instant in UTC ms, when it carries one we can read. */
function recordUtc(raw: string, format: "json" | "syslog", columnTz: string): number | null {
  if (format === "json") {
    let o: Record<string, unknown>;
    try { o = JSON.parse(raw); } catch { return null; }
    for (const k of TIME_KEYS) {
      const v = o[k];
      if (typeof v === "number") return v > 1e12 ? v : v * 1000;
      if (typeof v === "string") {
        // Purview CreationTime has no zone and is UTC.
        const iso = /Z|[+-]\d{2}:\d{2}$/.test(v) ? v : `${v}Z`;
        const t = Date.parse(iso);
        if (!Number.isNaN(t)) return t;
      }
    }
    return null;
  }
  const m = SYSLOG.exec(raw);
  if (!m) return null;
  if (m[1]) return Date.parse(m[1]);
  // A BSD syslog stamp has no year and no zone: the server writes its own local time, the column's zone.
  const z = readZone(columnTz);
  const d = new Date(`${m[2]} 2026 00:00:00 UTC`);
  if (!z || Number.isNaN(d.getTime())) return null;
  const [hh, mm, ss] = m[2].slice(7).split(":").map(Number);
  const wall = `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, "0")}-${String(d.getUTCDate()).padStart(2, "0")} ${String(hh).padStart(2, "0")}:${String(mm).padStart(2, "0")}:${String(ss).padStart(2, "0")}`;
  return toUtc(wall, z);
}

export function checkWaveC(c: PhishCase, report: Report): void {
  for (const l of c.tools.auditLogs ?? []) {
    const z = readZone(l.tz);
    if (!z) report("A3", c.id, `audit log ${l.source}: time zone "${l.tz}" cannot be read`);
    let prev = -Infinity;
    for (const r of l.rows) {
      const where = `audit ${l.source} ${r.time}`;
      if (l.format === "json") { try { JSON.parse(r.raw); } catch { report("A1", c.id, `${where}: the record is not valid JSON`); } }
      else if (!SYSLOG.test(r.raw)) report("A1", c.id, `${where}: the line does not start with a timestamp, a host and a program`);
      const low = r.raw.toLowerCase();
      if (r.user && !low.includes(r.user.toLowerCase().replace(/@.*$/, ""))) report("A2", c.id, `${where}: the record does not name the row's account ${r.user}`);
      if (r.ip && !r.raw.includes(r.ip)) report("A2", c.id, `${where}: the record does not carry the row's address ${r.ip}`);
      const rowUtc = z ? toUtc(r.time, z) : null;
      const recUtc = recordUtc(r.raw, l.format, l.tz);
      if (rowUtc !== null && recUtc !== null && Math.abs(rowUtc - recUtc) >= 1000) report("A3", c.id, `${where}: the record's own time is ${new Date(recUtc).toISOString()}, not the row's time`);
      if (rowUtc !== null) { if (rowUtc < prev) report("A4", c.id, `${where}: out of time order`); prev = rowUtc; }
      const bare = r.raw.replace(/\\"/g, "").replace(/"(?:Subject|subject|ItemSubject|title)"\s*:\s*"[^"]*"/g, "");
      const m = CONCLUSION.exec(`${r.event} ${bare}`);
      if (m) report("A5", c.id, `${where}: names a conclusion ("${m[0]}")`);
    }
  }
}
