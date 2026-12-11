/**
 * What the browser gets for a case (W2-1, Tal 2026-12-11, option B). Isomorphic and pure: the
 * [id] page, the list page, the play pack and the gate all call it, so they see exactly what
 * ships.
 *
 *  - Beginner and intermediate: our gateway's stamp (Authentication-Results, Received-SPF, its
 *    ARC set) is merged into the raw headers right above our MX hop, the way it was stamped.
 *  - Advanced and expert: the stamp stays on the server (the debrief shows it after grading).
 *  - The `gateway` object itself never ships: `mxHop` would point at the sending IP.
 *  - Header spots that do not exist in the shipped headers are dropped.
 */
import type { EmailArtifact, Level, PhishCase } from "./types";

export const STAMP_SHOWN_LEVELS: readonly Level[] = ["beginner", "intermediate"];
export const stampShownAt = (level: Level): boolean => STAMP_SHOWN_LEVELS.includes(level);

/** Index of the line where the header field that contains `needle` starts (folded lines included), or -1. */
export function fieldStart(raw: string, name: string, needle: string): number {
  const lines = raw.split("\n");
  let start = -1;
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i];
    if (l === "") break; // the body starts
    if (!/^[ \t]/.test(l)) start = new RegExp(`^${name}:`, "i").test(l) ? i : -1;
    if (start >= 0 && l.includes(needle)) return start;
  }
  return -1;
}

/** The stamp split into whole header fields (a field keeps its folded lines). */
function stampFields(stamp: string): { name: string; lines: string[] }[] {
  const out: { name: string; lines: string[] }[] = [];
  for (const l of stamp.replace(/\r\n/g, "\n").replace(/\n+$/, "").split("\n")) {
    if (/^[ \t]/.test(l) && out.length) out[out.length - 1].lines.push(l);
    else out.push({ name: (/^([^:]+):/.exec(l)?.[1] ?? "").toLowerCase(), lines: [l] });
  }
  return out;
}

/** Index of the first line after the header field that starts at `start` (its folded lines included). */
function fieldEnd(lines: string[], start: number): number {
  let i = start + 1;
  while (i < lines.length && lines[i] !== "" && /^[ \t]/.test(lines[i])) i++;
  return i;
}

/**
 * The raw headers with our gateway's stamp where the gateway really writes it. Null when the hop is not found.
 *  - Exchange Online, Postfix and rspamd: the whole stamp right above our MX hop's Received header.
 *  - Gmail (authserv-id mx.google.com): Received-SPF and Authentication-Results right BELOW the
 *    mx.google.com Received line, and the google.com ARC set above Return-Path (Gmail adds the
 *    ARC set after delivery, above the Return-Path it writes), the way "Show original" lists them.
 */
export function mergeStamp(raw: string, gateway: NonNullable<EmailArtifact["gateway"]>): string | null {
  if (!gateway.stamp) return raw;
  const at = fieldStart(raw, "Received", gateway.mxHop);
  if (at < 0) return null;
  const lines = raw.split("\n");
  const fields = stampFields(gateway.stamp);
  const gmail = (gateway.authservId ?? "").toLowerCase() === "mx.google.com" || /\bby mx\.google\.com\b/.test(gateway.mxHop);
  if (!gmail) return [...lines.slice(0, at), ...fields.flatMap(f => f.lines), ...lines.slice(at)].join("\n");
  const arc = fields.filter(f => f.name.startsWith("arc-")).flatMap(f => f.lines);
  const below = [
    ...fields.filter(f => f.name === "received-spf"),
    ...fields.filter(f => f.name === "authentication-results"),
    ...fields.filter(f => !f.name.startsWith("arc-") && f.name !== "received-spf" && f.name !== "authentication-results"),
  ].flatMap(f => f.lines);
  const end = fieldEnd(lines, at);
  // Return-Path directly above the mx.google.com hop (Gmail writes it there); else the ARC set goes above the hop.
  let rp = at - 1;
  while (rp >= 0 && /^[ \t]/.test(lines[rp])) rp--;
  const arcAt = rp >= 0 && /^Return-Path:/i.test(lines[rp]) ? rp : at;
  return [...lines.slice(0, arcAt), ...arc, ...lines.slice(arcAt, end), ...below, ...lines.slice(end)].join("\n");
}

export function clientCase(c: PhishCase): PhishCase {
  const a = c.artifact;
  if (a.kind !== "email") return c;
  const { gateway, stampView: _authored, ...rest } = a;
  void _authored;
  const show = !!gateway?.stamp && stampShownAt(c.level);
  const raw = show ? (mergeStamp(a.rawHeaders, gateway!) ?? a.rawHeaders) : a.rawHeaders;
  const headerSpots = a.headerSpots?.filter(h => {
    const at = raw.search(new RegExp(`^${h.header}:`, "im"));
    return at >= 0 && raw.slice(at).includes(h.match);
  });
  const out: EmailArtifact = { ...rest, rawHeaders: raw, stampView: show ? "shown" : "hidden" };
  if (headerSpots) out.headerSpots = headerSpots;
  else delete out.headerSpots;
  return { ...c, artifact: out };
}

/** The card data of the list page (no artifact, no tools). */
export interface PhishCaseSummary { id: string; title: string; channel: PhishCase["channel"]; level: Level; org: string; brief: string }
