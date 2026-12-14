/**
 * Gate checks for wave P (Tal 2026-12-14: "I want them to reach it on their own"). Called by validate-phishing.ts.
 * No case, at any level, may be decided from the visible artifact and the ticket alone; the verdict needs a tool.
 *
 *  G69  every key names tool evidence as what decides it.
 *        - malicious: at least one `decides` indicator has a spot that is a tool row (proxy, sign-in, endpoint,
 *          mail search, record, audit row, WHOIS block, message trace) or a header line. A case whose only
 *          deciding indicators sit on the artifact fails. (levelRule L1 to L5 now run at every level too.)
 *        - legitimate and spam: at least one clear has a spot that is a tool row or a header line.
 *  G70  the visible artifact of a malicious case reads like something the real sender could have sent: no
 *       misspelled wordmark (brandmark `text` override), no link whose visible text is an address on another host
 *       than its target, no plain-HTTP or raw-IP address in the address bar or a link, and none of the textbook
 *       phrases no real brand writes ("Dear user", "Kindly", "Final notice", "do the needful"...).
 *  G71  "looks like a courier or bank text" is not a verdict: at beginner and intermediate, as at advanced and
 *       expert, at least 40% of the listed cases are not malicious.
 *  G72  the ticket stays neutral: no case title, glossary term, glossary definition (plain or deep) or general
 *       help line (worksheet meanings, proxy, ARC, no-link hint) names an attack type or leans toward a verdict (smishing, phishing, scam, spoof, abuse, lure, fake, good sign...).
 */
import { spotPlaces } from "../src/lib/phishing/levelRule";
import { ARC_LINE, AUTH_MEANING, NO_LINK_HINT, PHISH_GLOSSARY, PROXY_HELP } from "../src/lib/phishing/guidance";
import type { Block, Inline, PhishCase, PhishKey } from "../src/lib/phishing/types";

type Report = (code: string, id: string, msg: string) => void;

const toolSpot = (places: Map<string, string>, sp: string) => places.get(sp) === "row" || places.get(sp) === "header";

// ── G69 ──────────────────────────────────────────────────────────────────────
export function checkPToolDecides(c: PhishCase, k: PhishKey, report: Report): void {
  const places = spotPlaces(c);
  if (k.verdict === "malicious") {
    const deciding = k.indicators.filter(i => i.decides);
    if (!deciding.length) { report("G69", c.id, "no indicator is marked decides: name the tool evidence the verdict rests on"); return; }
    if (!deciding.some(i => i.spots.some(sp => toolSpot(places, sp))))
      report("G69", c.id, `the deciding indicators (${deciding.map(i => i.type).join(", ")}) sit only on the artifact; at least one must have a tool row, WHOIS block or header line as a spot`);
    return;
  }
  const clears = k.clears ?? [];
  if (!clears.some(cl => cl.spots.some(sp => toolSpot(places, sp))))
    report("G69", c.id, `${k.verdict} key: no clear has a tool row, WHOIS block or header line as a spot, so the look alone would decide it`);
}

// ── G70 ──────────────────────────────────────────────────────────────────────
/** Phrases no real brand or colleague writes; on the artifact of a malicious case they decide it without a tool. */
export const TEXTBOOK_PHRASES = /\b(dear (?:valued )?(?:user|customer|member|client|account holder|page admin)|kindly (?:verify|upgrade|click|update|login|log in)|do the needful|final (?:notice|warning|reminder)|loose access|verify you account|community standard's)\b/i;

const inlText = (inl: Inline[] = []) => inl.map(i => (typeof i === "string" ? i : i.text)).join("");
function* links(blocks: Block[]): Generator<{ text: string; href: string }> {
  for (const b of blocks) {
    const fromInl = (inl: Inline[] = []) => inl.filter((i): i is Extract<Inline, { t: "link" }> => typeof i !== "string" && i.t === "link").map(i => ({ text: i.text, href: i.href }));
    if (b.t === "p" || b.t === "h" || b.t === "small") yield* fromInl(b.inl);
    else if (b.t === "hero") { yield* fromInl(b.inl); yield* fromInl(b.sub); }
    else if (b.t === "list") for (const it of b.items) yield* fromInl(it);
    else if (b.t === "table") for (const r of b.rows) for (const cell of r) yield* fromInl(cell);
    else if (b.t === "button") yield { text: b.text, href: b.href };
    else if (b.t === "footerlinks") for (const l of b.links) yield { text: l.text, href: l.href };
    else if (b.t === "popup") yield* links(b.body);
  }
}
function blockTexts(blocks: Block[]): string[] {
  const out: string[] = [];
  for (const b of blocks) {
    if (b.t === "p" || b.t === "h" || b.t === "small") out.push(inlText(b.inl));
    else if (b.t === "hero") out.push(`${inlText(b.inl)} ${inlText(b.sub)}`);
    else if (b.t === "list") out.push(...b.items.map(inlText));
    else if (b.t === "table") out.push(...b.rows.flatMap(r => r.map(inlText)));
    else if (b.t === "banner" || b.t === "button") out.push(b.text);
    else if (b.t === "popup") out.push(b.title, ...blockTexts(b.body));
  }
  return out;
}
const hostOf = (u: string): string | null => { try { return new URL(u).hostname.toLowerCase(); } catch { return null; } };
const IP_HOST = /^\d{1,3}(?:\.\d{1,3}){3}$/;

export function checkPArtifact(c: PhishCase, k: PhishKey, report: Report): void {
  if (k.verdict !== "malicious") return;
  const a = c.artifact;
  const blocks: Block[] = a.kind === "sms" ? [] : a.body;
  const texts: string[] = a.kind === "sms" ? a.messages.filter(m => m.from === "them").map(m => inlText(m.inl)) : blockTexts(blocks);
  if (a.kind === "email") texts.push(a.subject, a.fromName);
  const allLinks = a.kind === "sms"
    ? a.messages.flatMap(m => m.inl.filter((i): i is Extract<Inline, { t: "link" }> => typeof i !== "string" && i.t === "link").map(i => ({ text: i.text, href: i.href })))
    : [...links(blocks)];
  // Misspelled wordmark.
  const marks = (bl: Block[]): Block[] => bl.flatMap(b => (b.t === "popup" ? marks(b.body) : [b]));
  for (const b of marks(blocks)) if (b.t === "brandmark" && b.text) report("G70", c.id, `the wordmark is drawn as "${b.text}" instead of the brand's own name: a misspelled logo decides the case without a tool`);
  // Visible address text that differs from the target host.
  for (const l of allLinks) {
    const shown = /^https?:\/\//i.test(l.text.trim()) ? hostOf(l.text.trim()) : null;
    const real = hostOf(l.href);
    if (shown && real && shown !== real) report("G70", c.id, `a link shows ${shown} but goes to ${real}: a hover decides it; let the link show its own address or use a button`);
    if (/^http:\/\//i.test(l.href)) report("G70", c.id, `a link goes to plain HTTP (${l.href}): put the page on TLS, as kits do`);
    if (real && IP_HOST.test(real)) report("G70", c.id, `a link goes to a raw IP address (${real})`);
  }
  if (a.kind === "web") {
    if (/^http:\/\//i.test(a.url) || !a.secure) report("G70", c.id, `the address bar shows a page without TLS (${a.url})`);
    const h = hostOf(a.url);
    if (h && IP_HOST.test(h)) report("G70", c.id, `the address bar shows a raw IP address (${h})`);
  }
  for (const t of texts) { const m = TEXTBOOK_PHRASES.exec(t); if (m) report("G70", c.id, `the artifact says "${m[0]}", wording no real sender uses`); }
}

// ── G71 ──────────────────────────────────────────────────────────────────────
export function checkPLevelMix(cases: PhishCase[], keys: PhishKey[], report: Report): void {
  const verdict = (id: string) => keys.find(k => k.id === id)?.verdict;
  for (const lv of ["beginner", "intermediate"] as const) {
    const at = cases.filter(c => c.level === lv);
    if (!at.length) continue;
    const benign = at.filter(c => verdict(c.id) && verdict(c.id) !== "malicious").length;
    if (benign / at.length < 0.4) report("G71", lv, `only ${benign} of ${at.length} ${lv} cases are not malicious; at least 40% are, so a look alone is never the verdict`);
  }
}

// ── G72 ──────────────────────────────────────────────────────────────────────
/** Words that name an attack type or lean toward a verdict. */
export const TICKET_LEAN = /\b(smish\w*|phish\w*|vish\w*|quish\w*|scam\w*|spoof\w*|abus\w*|lure\w*|fake\w*|fraud\w*|malicious|attack\w*|suspicious|takeover|hijack\w*|impersonat\w*|forged|good sign|bad sign|proves nothing|is asking for|stolen|steal\w*|unknown number)\b/i;
export function checkPTicket(cases: PhishCase[], report: Report): void {
  for (const c of cases) { const m = TICKET_LEAN.exec(c.title); if (m) report("G72", c.id, `the case title "${c.title}" says "${m[0]}"`); }
  for (const [i, line] of [NO_LINK_HINT, ARC_LINE, PROXY_HELP, ...AUTH_MEANING].entries()) {
    const m = TICKET_LEAN.exec(line);
    if (m) report("G72", `help line ${i + 1}`, `"${line.slice(0, 60)}..." says "${m[0]}"; help lines explain fields, never name an attack type`);
  }
  for (const g of PHISH_GLOSSARY) {
    for (const [what, txt] of [["term", g.term], ["definition", g.def], ["deep definition", g.deep ?? ""]] as const) {
      // Field values written in capitals (CAT:SPOOF, CAT:PHSH) are data, not wording.
      const m = TICKET_LEAN.exec(txt.replace(/\b[A-Z]{3,}\b/g, ""));
      if (m) report("G72", `glossary "${g.term}"`, `the ${what} says "${m[0]}"; terms in a case say what a thing is, never what it means for a verdict`);
    }
  }
}
