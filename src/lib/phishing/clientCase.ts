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

/** The raw headers with the stamp inserted right above our MX hop's Received header. Null when the hop is not found. */
export function mergeStamp(raw: string, gateway: NonNullable<EmailArtifact["gateway"]>): string | null {
  if (!gateway.stamp) return raw;
  const at = fieldStart(raw, "Received", gateway.mxHop);
  if (at < 0) return null;
  const lines = raw.split("\n");
  const stamp = gateway.stamp.replace(/\r\n/g, "\n").replace(/\n+$/, "").split("\n");
  return [...lines.slice(0, at), ...stamp, ...lines.slice(at)].join("\n");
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
