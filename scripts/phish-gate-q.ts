/**
 * Gate checks for wave Q (Tal 2026-12-14: "the moment a tool says suspicious, you already know the scenario's verdict
 * for sure"). Called by validate-phishing.ts. The practice case (how-it-works) is exempt, as for G69 and G70.
 *
 *  G73  retired in wave S (Tal 2026-12-14: remove verdict labels from the engines entirely). Its intent lives on in G80.
 *  G80  no engine row carries a verdict label. A reputation row is an engine name and, at most, a factual note; no
 *       note and no hash lookup line says malicious, suspicious, clean, unrated, detected, harmless, safe, risky or
 *       a risk level. Every domain shows its categories, first seen and last seen; every IP its category and the
 *       number of domains on it. (A DNS-only name, an SPF include with no A, MX or registration, is exempt.)
 *  G74  no verdict words in tool data: the URL tool and sandbox, WHOIS and reputation notes, categories, proxy, sign-in,
 *       endpoint, mail search and audit rows, Records, attachment analysis, the ticket and the arrival line never say
 *       suspicious, malicious, phishing, fraud, scam, credential harvesting, fake, spoofed, look-alike, typosquat,
 *       impersonating, "newly registered", "in abuse reports" or "after user reports". Two kinds of wording are allowed:
 *        - a hash lookup line ("Hash lookup ...: first submitted ..."), which G80 reads;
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

/** Verdict labels an engine row could carry (G80). */
export const ENGINE_LABELS = /\b(malicious|suspicious|clean|unrated|undetected|detected|harmless|benign|safe|unsafe|risky|trusted|untrusted|(?:low|medium|high) risk|risk score)\b/i;

const LEVELS = ["beginner", "intermediate", "advanced", "expert"] as const;
void LEVELS;

// ── G80 (replaces G73) ───────────────────────────────────────────────────────
export function checkQLabels(cases: PhishCase[], _keys: PhishKey[], report: Report): void {
  for (const c of cases) {
    const rows = [
      ...c.tools.domains.map(d => ({ where: d.domain, rows: d.reputation })),
      ...(c.tools.ips ?? []).map(i => ({ where: i.ip, rows: i.reputation })),
    ];
    for (const { where, rows: rs } of rows) for (const r of rs) {
      const extra = Object.keys(r).filter(k => k !== "engine" && k !== "note");
      if (extra.length) report("G80", c.id, `${where} ${r.engine}: the engine row carries ${extra.join(", ")}; an engine row is its name and a factual note only`);
      const m = r.note?.match(ENGINE_LABELS);
      if (m) report("G80", c.id, `${where} ${r.engine}: the note says "${m[0]}", a verdict label; write the fact (a category, a date, a count)`);
    }
    for (const { path, s } of toolStrings(c)) for (const line of s.match(HASH_LINE) ?? []) {
      const m = line.match(ENGINE_LABELS);
      if (m) report("G80", c.id, `${path}: the hash lookup says "${m[0]}"; write when and how often the file was seen`);
    }
    for (const d of c.tools.domains) {
      const dnsOnly = !d.a && !d.mx && !d.registered && !d.cert && !d.cname;
      if (dnsOnly) continue;
      if (!d.categories?.length) report("G80", c.id, `${d.domain}: no categories`);
      if (!d.firstSeen || !d.lastSeen) report("G80", c.id, `${d.domain}: first seen and last seen are both shown`);
      if (d.firstSeen && d.registered && /^\d{4}-\d\d-\d\d$/.test(d.registered) && d.firstSeen < d.registered) report("G80", c.id, `${d.domain}: first seen ${d.firstSeen} before it was registered (${d.registered})`);
      if (d.firstSeen && d.lastSeen && d.lastSeen < d.firstSeen) report("G80", c.id, `${d.domain}: last seen before first seen`);
    }
    for (const i of c.tools.ips ?? []) {
      if (!i.category) report("G80", c.id, `${i.ip}: no category`);
      if (typeof i.sharedDomains !== "number") report("G80", c.id, `${i.ip}: the number of domains on the address is shown`);
    }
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
