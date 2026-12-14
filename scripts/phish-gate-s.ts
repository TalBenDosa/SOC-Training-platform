/**
 * Gate checks for wave S (Tal 2026-12-14: "learners must reach the verdict on their own"; round 12 found a pattern
 * tell and records that disagreed with each other). Called by validate-phishing.ts. The practice case (how-it-works)
 * is exempt, as for G69 and G70.
 *
 *  G79  the domain-versus-footer pattern never decides. A mail or page "shows the pattern" when it sits on one
 *       registrable domain (the From address, or the page's address bar) while its footer links (a footer links row,
 *       or a link in the small print) go to another. Real brands do this too (a notifications domain, a payment or
 *       checkout domain, an email service's unsubscribe host). Among mail and web cases, at beginner and intermediate
 *       the share of malicious cases that show it and the share of non-malicious cases that show it differ by at most
 *       15 points (as G73 measured engine labels), and a level where a malicious case shows it has a non-malicious
 *       case that shows it too. At advanced, expert and across the set the malicious share may not exceed the
 *       non-malicious share by more than 15 points (the reverse lean there is an open item for Tal, CASE-DESIGN 25).
 *  G81  the domain lookup and the proxy file a host under the same category: every proxy row's category is one of the
 *       categories the domain lookup gives that host (its own entry, or its registrable domain's).
 *  G82  a domain lookup shows the certificate of the name looked up: an entry's certificate covers that name (subject
 *       or a SAN, a wildcard counting for one label).
 *  G83  the mail client's first-contact tip ("You don't often get email from ...") never decides: it appears on a
 *       malicious case only where a non-malicious case at the same level shows it too.
 *  G84  label and action examples tell no case's story: no indicator example or help line (header-syntax examples of
 *       the Authentication family aside), action text or pick-line shares a run of five words (four of them not stop
 *       words, and not the action's own label) with the visible content of exactly one case.
 *  G85  the glossary shows only what a case uses: no term is shown on a case where its only match is a phrase the
 *       term does not define (checked for the terms listed in GLOSSARY_FALSE_FRIENDS).
 *  G86  where our tenant wraps links with Safe Links (the message's X-MS-Exchange-AtpMessageProperties lists SL), a
 *       proxy row that opens a link of that message follows the same user's request to the Safe Links wrapper
 *       (*.safelinks.protection.outlook.com) whose Location is that link: a click goes through the wrapper first.
 */
import { ACTION_WHEN, INDICATOR_TYPES, RESPONSE_ACTIONS, type Block, type PhishCase, type PhishKey } from "../src/lib/phishing/types";
import { caseGlossary, glossaryHay } from "../src/lib/phishing/guidance";
import { registrableDomain } from "../src/lib/phishing/urlTools";

type Report = (code: string, id: string, msg: string) => void;

const hostOf = (u: string): string => { try { return new URL(u).host.toLowerCase(); } catch { return ""; } };

/** Footer hrefs: a footer links row, and links in the small print. */
export function footerHrefs(blocks: Block[]): string[] {
  const out: string[] = [];
  for (const b of blocks) {
    if (b.t === "footerlinks") b.links.forEach(l => out.push(l.href));
    else if (b.t === "small") { for (const i of b.inl) if (typeof i !== "string" && i.t === "link") out.push(i.href); }
    else if (b.t === "popup") out.push(...footerHrefs(b.body));
  }
  return out;
}

/** The registrable domain a mail or page sits on, and whether its footer links go elsewhere. */
export function footerPattern(c: PhishCase): { origin: string; other: string[] } | null {
  const a = c.artifact;
  let origin = "";
  if (a.kind === "email") origin = registrableDomain(a.fromAddress.split("@")[1] ?? "");
  else if (a.kind === "web") origin = registrableDomain(hostOf(a.url));
  else return null;
  const other = [...new Set(footerHrefs(a.body).map(h => registrableDomain(hostOf(h))).filter(h => h && h !== origin))];
  return { origin, other };
}

const LEVELS = ["beginner", "intermediate", "advanced", "expert", "all"] as const;
const pct = (a: number, b: number) => (b ? (100 * a) / b : 0);

export function footerShares(cases: PhishCase[], keys: PhishKey[]): { level: string; mal: [number, number]; non: [number, number] }[] {
  const verdict = new Map(keys.map(k => [k.id, k.verdict]));
  const rows = cases.filter(c => verdict.has(c.id) && c.channel !== "sms").map(c => ({ c, mal: verdict.get(c.id) === "malicious", shows: (footerPattern(c)?.other.length ?? 0) > 0 }));
  return LEVELS.map(level => {
    const set = rows.filter(r => level === "all" || r.c.level === level);
    const m = set.filter(r => r.mal), n = set.filter(r => !r.mal);
    return { level, mal: [m.filter(r => r.shows).length, m.length], non: [n.filter(r => r.shows).length, n.length] };
  });
}

// ── G79 ──────────────────────────────────────────────────────────────────────
export function checkSFooterPattern(cases: PhishCase[], keys: PhishKey[], report: Report, maxGap = 15): void {
  for (const s of footerShares(cases, keys)) {
    const [fm, m] = s.mal, [fn, n] = s.non;
    if (!m || !n) continue;
    if (fm && !fn) report("G79", `level ${s.level}`, `${fm} malicious mail or web case(s) sit on one domain with footer links to another, and no non-malicious case does`);
    const both = s.level === "beginner" || s.level === "intermediate";
    const gap = both ? Math.abs(pct(fm, m) - pct(fn, n)) : pct(fm, m) - pct(fn, n);
    if (gap > maxGap) report("G79", `level ${s.level}`, `the domain-versus-footer pattern leans: ${fm}/${m} malicious and ${fn}/${n} non-malicious cases (${Math.round(gap)} points apart, at most ${maxGap})`);
  }
}

// ── G81 ──────────────────────────────────────────────────────────────────────
export function checkSCategories(cases: PhishCase[], report: Report): void {
  for (const c of cases) {
    const byName = new Map(c.tools.domains.map(d => [d.domain.toLowerCase(), d]));
    for (const r of c.tools.proxyLogs ?? []) {
      if (!r.category) continue;
      const h = hostOf(r.url) || (r.url.split(":")[0] ?? "").toLowerCase();
      const d = byName.get(h) ?? byName.get(registrableDomain(h));
      if (!d?.categories?.length) continue;
      const own = d.categories.map(x => x.toLowerCase());
      if (!own.includes(r.category.toLowerCase()))
        report("G81", c.id, `proxy row ${r.spot ?? r.time} files ${h} as "${r.category}", the domain lookup (${d.domain}) as "${d.categories.join(", ")}"`);
    }
  }
}

// ── G82 ──────────────────────────────────────────────────────────────────────
const covers = (name: string, pattern: string) => {
  const n = name.toLowerCase(), p = pattern.toLowerCase().replace(/^cn=/, "");
  if (p === n) return true;
  if (p.startsWith("*.")) { const rest = p.slice(2); return n.endsWith(`.${rest}`) && n.split(".").length === rest.split(".").length + 1; }
  return false;
};
export function checkSCertName(cases: PhishCase[], report: Report): void {
  for (const c of cases) for (const d of c.tools.domains) {
    if (!d.cert) continue;
    const names = [...d.cert.san, ...(d.cert.subject.match(/CN=([^,\s]+)/i)?.slice(1) ?? [])];
    if (!names.some(n => covers(d.domain, n))) report("G82", c.id, `the lookup for ${d.domain} shows a certificate for ${d.cert.san.join(", ")}; show that certificate on the name it was issued for`);
  }
}

// ── G83 ──────────────────────────────────────────────────────────────────────
const FIRST_CONTACT = /don't often get email from/i;
export function checkSFirstContact(cases: PhishCase[], keys: PhishKey[], report: Report): void {
  const verdict = new Map(keys.map(k => [k.id, k.verdict]));
  const shows = (c: PhishCase) => c.artifact.kind === "email" && (c.artifact.clientBanners ?? []).some(b => FIRST_CONTACT.test(b.text));
  const okAt = new Set(cases.filter(c => verdict.has(c.id) && verdict.get(c.id) !== "malicious" && shows(c)).map(c => c.level));
  for (const c of cases) if (verdict.get(c.id) === "malicious" && shows(c) && !okAt.has(c.level))
    report("G83", c.id, `the first-contact tip shows on a malicious ${c.level} case and on no non-malicious ${c.level} case, so it decides`);
}

// ── G84 ──────────────────────────────────────────────────────────────────────
const STOP = new Set("the a an of to and or in on for is it at by with from that this as be are was its their his her you your".split(" "));
const words = (t: string) => t.toLowerCase().replace(/[^a-z0-9@. ]+/g, " ").split(/\s+/).filter(Boolean);
export function exampleEchoes(cases: PhishCase[], n = 5): { source: string; run: string; caseId: string }[] {
  const grams = new Map<string, Set<string>>();
  for (const c of cases) {
    const w = words(JSON.stringify({ b: c.brief, a: c.artifact, t: c.tools }));
    for (let i = 0; i + n <= w.length; i++) {
      const g = w.slice(i, i + n);
      if (g.filter(x => !STOP.has(x)).length < n - 1) continue;
      const k = g.join(" ");
      if (!grams.has(k)) grams.set(k, new Set());
      grams.get(k)!.add(c.id);
    }
  }
  const texts: [string, string][] = [];
  for (const [k, v] of Object.entries(INDICATOR_TYPES)) {
    if (v.family !== "Authentication") texts.push([`indicator ${k} example`, v.example ?? ""]);
    texts.push([`indicator ${k} help`, v.help]);
  }
  // An action's label names the control (a carrier's "port-out and SIM change lock"); the cases may name it too.
  // The label itself is not checked, and its own words are not counted in the action's text and pick-line.
  const own = new Map<string, string>();
  for (const [k, v] of Object.entries(RESPONSE_ACTIONS)) { texts.push([`action ${k} text`, v.does ?? ""]); own.set(`action ${k} text`, v.label); }
  for (const [k, v] of Object.entries(ACTION_WHEN)) { texts.push([`action ${k} pick-line`, String(v ?? "")]); own.set(`action ${k} pick-line`, RESPONSE_ACTIONS[k as keyof typeof RESPONSE_ACTIONS]?.label ?? ""); }
  const out: { source: string; run: string; caseId: string }[] = [];
  for (const [source, t] of texts) {
    const w = words(t);
    const label = ` ${words(own.get(source) ?? "").join(" ")} `;
    for (let i = 0; i + n <= w.length; i++) {
      const k = w.slice(i, i + n).join(" ");
      if (label.includes(` ${k} `)) continue;
      const ids = grams.get(k);
      if (ids?.size === 1) { out.push({ source, run: k, caseId: [...ids][0] }); break; }
    }
  }
  return out;
}
export function checkSExamples(cases: PhishCase[], report: Report): void {
  for (const e of exampleEchoes(cases.filter(c => c.id !== "how-it-works")))
    report("G84", e.caseId, `${e.source} repeats "${e.run}" from this case only; write an example no case tells`);
}

// ── G85 ──────────────────────────────────────────────────────────────────────
/** Terms whose words also turn up in ordinary text; the phrase on the right is the use the term defines. */
export const GLOSSARY_FALSE_FRIENDS: { term: string; uses: RegExp }[] = [
  { term: "eSIM, port-out and SIM change lock", uses: /\bport-out\b|\beSIM\b|SIM (?:change|swap) (?:lock|request)|SIM swap/i },
];
export function checkSGlossary(cases: PhishCase[], report: Report): void {
  for (const c of cases) {
    const hay = Object.values(glossaryHay(c)).join("\n");
    for (const g of caseGlossary(c)) {
      const f = GLOSSARY_FALSE_FRIENDS.find(x => x.term === g.term);
      if (f && !f.uses.test(hay)) report("G85", c.id, `the glossary shows "${g.term}" but the case never uses it`);
    }
  }
}

// ── G86 ──────────────────────────────────────────────────────────────────────
const SAFE_LINKS = /^https:\/\/[a-z0-9]+\.safelinks\.protection\.outlook\.com\//i;
const wrapsLinks = (raw: string) => /^X-MS-Exchange-AtpMessageProperties:[^\n]*\bSL\b/m.test(raw);
function blockHrefs(blocks: Block[]): string[] {
  const out: string[] = [];
  const inl = (xs: unknown[]) => xs.forEach(i => { if (i && typeof i === "object" && (i as { t?: string }).t === "link") out.push((i as { href: string }).href); });
  for (const b of blocks) {
    if ("inl" in b && Array.isArray(b.inl)) inl(b.inl);
    if (b.t === "button") out.push(b.href);
    if (b.t === "footerlinks") b.links.forEach(l => out.push(l.href));
    if (b.t === "popup") out.push(...blockHrefs(b.body));
  }
  return out;
}
export function checkSSafeLinks(cases: PhishCase[], report: Report): void {
  for (const c of cases) {
    const links = new Set<string>();
    const a = c.artifact;
    if (a.kind === "email" && wrapsLinks(a.rawHeaders)) blockHrefs(a.body).forEach(h => links.add(h));
    for (const m of c.tools.mailboxSearch?.messages ?? [])
      if (wrapsLinks(m.rawHeaders)) (m.body.match(/https?:\/\/[^\s"'<>)]+/g) ?? []).forEach(u => links.add(u.replace(/[.,;:]+$/, "")));
    if (!links.size) continue;
    const rows = c.tools.proxyLogs ?? [];
    for (const r of rows) {
      if (!links.has(r.url)) continue;
      const wrapped = rows.some(w => SAFE_LINKS.test(w.url) && w.user === r.user && w.location === r.url && w.time <= r.time);
      if (!wrapped) report("G86", c.id, `the proxy row at ${r.time} (${r.user}) opens a link of a message our Safe Links wraps, but no request to the wrapper comes before it`);
    }
  }
}
