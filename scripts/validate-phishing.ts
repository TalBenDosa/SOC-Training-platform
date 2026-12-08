/**
 * Gate for /phishing cases: npx tsx scripts/validate-phishing.ts
 * Mechanical checks only (soc-phishing-lead does the professional review).
 */
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { PHISH_CASES } from "../src/lib/phishing/cases";
import { INDICATOR_TYPES, RESPONSE_ACTIONS, type Block, type Inline, type PhishCase, type PhishKey } from "../src/lib/phishing/types";
import { collectCase } from "../src/lib/phishing/collect";
import { parseHeaders } from "../src/lib/phishing/headers";
import { parseUrl, registrableDomain } from "../src/lib/phishing/urlTools";

// keys/index.ts imports "server-only", which throws outside React Server; load keys directly.
const keyDir = join(__dirname, "../src/lib/phishing/keys");
async function loadKeys(): Promise<PhishKey[]> {
  const out: PhishKey[] = [];
  for (const f of readdirSync(keyDir).filter(f => f.endsWith(".ts") && f !== "index.ts")) {
    const mod = await import(join(keyDir, f));
    for (const v of Object.values(mod)) if (v && typeof v === "object" && "verdict" in (v as object)) out.push(v as PhishKey);
  }
  return out;
}

const errors: string[] = [];
const warns: string[] = [];
const err = (id: string, m: string) => errors.push(`${id}: ${m}`);

function spotsOf(c: PhishCase): Map<string, string> {
  const m = new Map<string, string>();
  const add = (id: string | undefined, label: string) => {
    if (!id) return;
    if (m.has(id)) err(c.id, `duplicate spot id "${id}"`);
    m.set(id, label);
  };
  const inl = (xs: Inline[]) => xs.forEach(i => { if (typeof i !== "string" && (i.t === "spot" || i.t === "link")) add(i.spot, i.text); });
  const blocks = (bs: Block[]) => bs.forEach(b => {
    if (b.t === "p" || b.t === "h" || b.t === "small") inl(b.inl);
    else if (b.t === "list") b.items.forEach(inl);
    else if (b.t === "table") b.rows.forEach(r => r.forEach(inl));
    else if (b.t === "form") { add(b.spot, "form"); b.fields.forEach(f => add(f.spot, f.label)); }
    else if ("spot" in b) add(b.spot, b.t);
  });
  const a = c.artifact;
  if (a.kind === "email") {
    add(a.fromSpot, "from"); add(a.replyToSpot, "reply-to"); add(a.dateSpot, "date"); add(a.subjectSpot, "subject");
    a.clientBanners?.forEach(b => add(b.spot, "banner")); a.attachments?.forEach(x => add(x.spot, x.name)); blocks(a.body);
  } else if (a.kind === "web") { add(a.urlSpot, "url"); blocks(a.body); }
  else { add(a.senderSpot, "sender"); a.messages.forEach(m => inl(m.inl)); }
  return m;
}

const ANSWER_WORDS = /\b(phish(ing)?|scam|fake|fraud(ulent)?|malicious|spoof(ed)?|legit(imate)?|spam|benign|look-?alike|typosquat|smish(ing)?|quish(ing)?|BEC)\b/i;

(async () => {
  const keys = await loadKeys();
  const keyById = new Map(keys.map(k => [k.id, k]));
  const hashes = new Map<string, string>();
  if (!PHISH_CASES.length) warns.push("no cases registered yet");

  for (const c of PHISH_CASES) {
    const k = keyById.get(c.id);
    if (!k) { err(c.id, "no answer key"); continue; }
    if (!/^[a-z0-9]+(-[a-z0-9]+)*$/.test(c.id)) err(c.id, "id is not kebab-case");
    if (ANSWER_WORDS.test(c.title)) err(c.id, `title gives the answer away: "${c.title}"`);
    if (ANSWER_WORDS.test(c.brief)) warns.push(`${c.id}: brief uses an answer word (check it is the user's own words): "${c.brief.match(ANSWER_WORDS)?.[0]}"`);
    if (ANSWER_WORDS.test(c.id)) err(c.id, "id gives the answer away");
    const spots = spotsOf(c);
    for (const id of spots.keys()) if (ANSWER_WORDS.test(id)) err(c.id, `spot id "${id}" gives the answer away`);

    // Key ↔ case
    const keySpots = new Set<string>();
    for (const ind of k.indicators) {
      if (!INDICATOR_TYPES[ind.type]) err(c.id, `unknown indicator type ${ind.type}`);
      if (!ind.spots.length) err(c.id, `indicator ${ind.type} has no spots`);
      for (const s of ind.spots) { keySpots.add(s); if (!spots.has(s)) err(c.id, `indicator ${ind.type} points at missing spot "${s}"`); }
      if (!ind.explain || ind.explain.length < 40) err(c.id, `indicator ${ind.type} explanation too thin`);
    }
    for (const d of k.decoys ?? []) {
      if (!spots.has(d.spot)) err(c.id, `decoy points at missing spot "${d.spot}"`);
      if (keySpots.has(d.spot)) err(c.id, `spot "${d.spot}" is both an indicator and a decoy`);
    }
    for (const a of [...k.actions.required, ...k.actions.wrong]) if (!RESPONSE_ACTIONS[a]) err(c.id, `unknown action ${a}`);
    if (k.actions.required.some(a => k.actions.wrong.includes(a))) err(c.id, "an action is both required and wrong");
    if (k.verdict === "malicious" && !k.indicators.some(i => i.weight === "required")) err(c.id, "malicious case with no required indicator");
    const benignSpots = [...spots.keys()].filter(s => !keySpots.has(s)).length;
    if (benignSpots < Math.ceil(keySpots.size * 0.6)) warns.push(`${c.id}: only ${benignSpots} benign spots for ${keySpots.size} indicator spots (the spots alone may give the answer)`);

    // Tools cover every URL and domain
    const { urls, qrs } = collectCase(c);
    const toolUrls = new Set(c.tools.urls.map(u => u.url));
    const domains = new Set(c.tools.domains.map(d => d.domain.toLowerCase()));
    for (const u of [...urls.map(x => x.url), ...qrs.filter(q => /^https?:/.test(q))]) {
      if (!toolUrls.has(u)) err(c.id, `URL not in tools.urls: ${u}`);
      const p = parseUrl(u);
      if (!p) { err(c.id, `unparseable URL ${u}`); continue; }
      if (!p.isIp && !domains.has(p.host.toLowerCase()) && !domains.has(p.registrable)) err(c.id, `domain not in tools.domains: ${p.host}`);
    }
    for (const u of c.tools.urls) for (const r of u.redirects ?? []) {
      const p = parseUrl(r.url);
      if (p && !p.isIp && !domains.has(p.host.toLowerCase()) && !domains.has(p.registrable)) warns.push(`${c.id}: redirect host not in tools.domains: ${p.host}`);
    }
    for (const d of c.tools.domains) {
      if (d.registered && d.registered !== "unknown" && !/^\d{4}-\d{2}-\d{2}/.test(d.registered)) err(c.id, `bad WHOIS date ${d.registered}`);
      if (d.cert && d.registered && /^\d{4}/.test(d.registered) && d.cert.notBefore.slice(0, 10) < d.registered.slice(0, 10) && registrableDomain(d.domain) === d.domain)
        err(c.id, `${d.domain}: certificate issued before the domain was registered`);
      if (!d.reputation.length) err(c.id, `${d.domain}: no reputation rows`);
    }

    // Email specifics
    const a = c.artifact;
    if (a.kind === "email") {
      const h = parseHeaders(a.rawHeaders);
      if (!h.get("From")) err(c.id, "raw headers have no From");
      if (!h.get("Message-ID")) err(c.id, "raw headers have no Message-ID");
      if (!h.received.length) err(c.id, "raw headers have no Received hops");
      const fromHdr = h.get("From") ?? "";
      if (!fromHdr.toLowerCase().includes(a.fromAddress.toLowerCase())) err(c.id, `From header (${fromHdr}) does not match the shown sender ${a.fromAddress}`);
      if (a.replyTo && !(h.get("Reply-To") ?? "").toLowerCase().includes(a.replyTo.toLowerCase())) err(c.id, "Reply-To shown but not in raw headers");
      if (!a.replyTo && h.get("Reply-To") && !(h.get("Reply-To") ?? "").toLowerCase().includes(a.fromAddress.toLowerCase())) warns.push(`${c.id}: raw headers carry a Reply-To the message view does not show`);
      for (const att of a.attachments ?? []) {
        if (!/^[0-9a-f]{64}$/.test(att.sha256)) err(c.id, `${att.name}: SHA-256 is not 64 lowercase hex`);
        if (hashes.has(att.sha256)) err(c.id, `${att.name}: hash reused from ${hashes.get(att.sha256)}`);
        hashes.set(att.sha256, c.id);
      }
    }
    // No em dashes anywhere in shipped or key text
    const text = JSON.stringify(c) + JSON.stringify(k);
    if (text.includes("—")) err(c.id, "contains an em dash");
  }
  for (const k of keys) if (!PHISH_CASES.some(c => c.id === k.id)) err(k.id, "key without a registered case");

  // The client bundle must never import the keys.
  const casesDir = join(__dirname, "../src/lib/phishing/cases");
  for (const f of readdirSync(casesDir)) {
    const s = readFileSync(join(casesDir, f), "utf8");
    if (/from\s+["'][^"']*keys/.test(s)) err(f, "a case file imports from keys/");
  }
  const keysIndex = readFileSync(join(keyDir, "index.ts"), "utf8");
  if (!keysIndex.includes('import "server-only"')) errors.push("keys/index.ts must import \"server-only\"");

  for (const w of warns) console.log(`warn  ${w}`);
  for (const e of errors) console.log(`FAIL  ${e}`);
  console.log(errors.length ? `\n${errors.length} blocking problem(s) in ${PHISH_CASES.length} cases.` : `\nPASS: ${PHISH_CASES.length} cases, ${keys.length} keys.`);
  process.exit(errors.length ? 1 : 0);
})();
