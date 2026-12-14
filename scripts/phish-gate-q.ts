/**
 * Gate checks for wave Q (Tal 2026-12-14: "the moment a tool says suspicious, you already know the scenario's verdict
 * for sure"). Called by validate-phishing.ts. The practice case (how-it-works) is exempt, as for G69 and G70.
 *
 *  G73  an engine's label never decides a case. A case is "flagged" when any reputation row of a domain or IP, or any
 *       hash lookup line, carries a suspicious or malicious label. At every level, and across the catalogue, the share
 *       of flagged malicious cases and the share of flagged non-malicious cases differ by at most 15 points; the same
 *       holds for the stronger "malicious" label on its own.
 *  G74  no verdict words in tool data: the URL tool and sandbox, WHOIS and reputation notes, categories, proxy, sign-in,
 *       endpoint, mail search and audit rows, Records, attachment analysis, the ticket and the arrival line never say
 *       suspicious, malicious, phishing, fraud, scam, credential harvesting, fake, spoofed, look-alike, typosquat,
 *       impersonating, "newly registered", "in abuse reports" or "after user reports". Two kinds of wording are allowed:
 *        - a hash lookup line ("Hash lookup ...: Kestrel suspicious"), which is an engine label and counts under G73;
 *        - a real product name in PRODUCT_TERMS (a proxy category, a Defender alert title), and only where a
 *          non-malicious case at the same level shows the same term, so the term alone cannot decide.
 */
import type { PhishCase, PhishKey } from "../src/lib/phishing/types";

type Report = (code: string, id: string, msg: string) => void;

export const VERDICT_WORDS = /\b(suspicious|malicious|malware|phish\w*|fraud\w*|scam\w*|credential[ -]harvest\w*|fake[sd]?|spoof\w*|look-?alikes?|typo-?squat\w*|impersonat\w*|newly registered|in abuse reports|after (?:user )?reports|trojan|stealer|ransomware|attacker\w*)\b/i;

/** Real product wording that contains a verdict word. Allowed only where a non-malicious case at that level shows it too. */
export const PRODUCT_TERMS: RegExp[] = [
  /Newly Registered Domains?/,                       // secure web gateway URL category
  /Suspicious process executed PowerShell command/,  // Microsoft Defender for Endpoint alert title
];

/** A hash lookup runs to the end of its line: "Hash lookup (ZIP): ... ; Kestrel: suspicious; ...". */
const HASH_LINE = /Hash lookup.*$/g;

function strings(v: unknown, path: string, out: { path: string; s: string }[]): void {
  if (typeof v === "string") { out.push({ path, s: v }); return; }
  if (Array.isArray(v)) { v.forEach((x, i) => strings(x, `${path}[${i}]`, out)); return; }
  if (v && typeof v === "object") for (const [k, x] of Object.entries(v)) {
    if (k === "verdict" || k === "spot" || k === "urlSpot") continue; // the label field is G73's; spot ids are neutral
    strings(x, `${path}.${k}`, out);
  }
}

/** Every string of tool data in a case, with where it sits. */
export function toolStrings(c: PhishCase): { path: string; s: string }[] {
  const out: { path: string; s: string }[] = [];
  strings(c.tools, "tools", out);
  strings(c.brief, "brief", out);
  const a = c.artifact;
  if (a.kind === "email") strings(a.attachments?.map(x => x.analysis) ?? [], "attachments", out);
  if (a.kind === "web") strings(a.arrivedFrom, "arrivedFrom", out);
  return out;
}

const LABELS = /\b(suspicious|malicious|detected)\b/i;
/** Engine labels shown in a case: reputation rows and hash lookup lines. */
export function engineLabels(c: PhishCase): { flagged: boolean; maliciousLabel: boolean } {
  const reps = [...c.tools.domains.flatMap(d => d.reputation), ...(c.tools.ips ?? []).flatMap(i => i.reputation)];
  let flagged = reps.some(r => r.verdict === "suspicious" || r.verdict === "malicious");
  let maliciousLabel = reps.some(r => r.verdict === "malicious");
  for (const { s } of toolStrings(c)) for (const m of s.match(HASH_LINE) ?? []) {
    const after = m.replace(/^Hash lookup[^:]*:/, "");
    if (LABELS.test(after)) flagged = true;
    if (/\b(malicious|detected)\b/i.test(after)) maliciousLabel = true;
  }
  return { flagged, maliciousLabel };
}

const LEVELS = ["beginner", "intermediate", "advanced", "expert"] as const;

/** Per level and overall: flagged share among malicious vs non-malicious cases (rounded percentages). */
export function labelShares(cases: PhishCase[], keys: PhishKey[]): { level: string; mal: [number, number]; non: [number, number]; malLabel: [number, number] }[] {
  const verdict = new Map(keys.map(k => [k.id, k.verdict]));
  const rows = cases.filter(c => verdict.has(c.id)).map(c => ({ c, mal: verdict.get(c.id) === "malicious", ...engineLabels(c) }));
  return [...LEVELS, "all"].map(level => {
    const set = rows.filter(r => level === "all" || r.c.level === level);
    const m = set.filter(r => r.mal), n = set.filter(r => !r.mal);
    return {
      level,
      mal: [m.filter(r => r.flagged).length, m.length],
      non: [n.filter(r => r.flagged).length, n.length],
      malLabel: [m.filter(r => r.maliciousLabel).length, n.filter(r => r.maliciousLabel).length],
    };
  });
}

const pct = (a: number, b: number) => (b ? (100 * a) / b : 0);

// ── G73 ──────────────────────────────────────────────────────────────────────
export function checkQLabels(cases: PhishCase[], keys: PhishKey[], report: Report, maxGap = 15): void {
  const verdict = new Map(keys.map(k => [k.id, k.verdict]));
  for (const s of labelShares(cases, keys)) {
    const [fm, m] = s.mal, [fn, n] = s.non;
    if (!m || !n) continue;
    const gap = Math.abs(pct(fm, m) - pct(fn, n));
    if (gap > maxGap)
      report("G73", `level ${s.level}`, `engine labels lean: suspicious or malicious shown on ${fm}/${m} malicious and ${fn}/${n} non-malicious cases (${Math.round(gap)} points apart, at most ${maxGap})`);
    const [lm, ln] = s.malLabel;
    const nonCount = cases.filter(c => (s.level === "all" || c.level === s.level) && verdict.has(c.id) && verdict.get(c.id) !== "malicious").length;
    const gapM = Math.abs(pct(lm, m) - pct(ln, nonCount));
    if (gapM > maxGap)
      report("G73", `level ${s.level}`, `the "malicious" engine label leans: ${lm}/${m} malicious and ${ln}/${nonCount} non-malicious cases`);
  }
}

// ── G74 ──────────────────────────────────────────────────────────────────────
export function checkQToolWords(cases: PhishCase[], keys: PhishKey[], report: Report): void {
  const verdict = new Map(keys.map(k => [k.id, k.verdict]));
  // Which product terms each level shows on a non-malicious case.
  const okAt = new Map<string, Set<number>>();
  for (const c of cases) {
    if (!verdict.has(c.id) || verdict.get(c.id) === "malicious") continue;
    const set = okAt.get(c.level) ?? new Set<number>();
    for (const { s } of toolStrings(c)) PRODUCT_TERMS.forEach((t, i) => { if (t.test(s)) set.add(i); });
    okAt.set(c.level, set);
  }
  for (const c of cases) {
    if (!verdict.has(c.id)) continue;
    for (const { path, s } of toolStrings(c)) {
      let rest = s.replace(HASH_LINE, " ");
      PRODUCT_TERMS.forEach((t, i) => {
        if (!t.test(rest)) return;
        if (okAt.get(c.level)?.has(i)) rest = rest.replace(new RegExp(t.source, "g"), " ");
        else report("G74", c.id, `${path}: "${rest.match(t)?.[0]}" is a real product term, but no non-malicious ${c.level} case shows it, so it decides the case; neutralise it or add the same term to a non-malicious case at this level`);
      });
      const m = rest.match(VERDICT_WORDS);
      if (m) report("G74", c.id, `${path}: tool data says "${m[0]}" ("${s.length > 120 ? s.slice(0, 120) + "..." : s}"); write the fact instead (a date, an owner, a host, a count, what the page asked for)`);
    }
  }
}
