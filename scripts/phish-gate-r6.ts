/**
 * Gate checks from the round-6 playtest (2026-12-13). Called by validate-phishing.ts.
 * Each check guards a defect class the testers found, so it cannot come back.
 *
 *  G34   base rate and twins: at expert at least 40% of the cases are not malicious and every channel has
 *        one, so "it looks phishy" stops deciding. An expert legitimate or spam key has the shape of a twin:
 *        at least two clears, every clear proven by a tool spot (a header line, a tool row, a WHOIS block or
 *        the message trace), and at least four decoys with two or more on the artifact.
 *  G34b  neutral tickets: no brief cites the security training (it became a tell of the legitimate cases),
 *        and no expert brief narrates a failure the learner should find in the tools ("nothing played",
 *        "never joined", "kept waiting").
 *  G35   countable facts have a spot: a key with mass_recipients in a case with a message trace lists the
 *        trace spot; a malicious case whose trace shows 8 or more recipients has a mass_recipients finding there.
 *  G36   the same fact on adjacent spots: (a) an SMS sender finding that sits on the thread sender also sits on
 *        the sender prefix of a message, and the reverse; (b) a finding on the Reply-To line also sits on the
 *        Reply-To header spot, and the reverse; (c) a link finding proven by a proxy row of that link (or of a
 *        hop in its redirect chain) also sits on the link itself.
 *  G37   the saved source of a web page does not print the ASCII (punycode) host when the address bar shows
 *        the name in Unicode: the source is read before any tool, so it would hand over the decode.
 *  G38   the play pack lists a web artifact's address bar before its ASCII url (scripts/phish-playpack.ts).
 *  G39   no AWS access key id literal (AKIA/ASIA + 16) in the phishing sources, and no "EXAMPLE" placeholder key:
 *        a key id is joined at run time (["ASIA", "<16 base32>"].join("")) so secret scanning and push
 *        protection never see a contiguous key-shaped string, and the analyst never sees a documentation value.
 *  G40   proxy byte counts: two users fetching the same page (same host and path, status 200, over 1 KB) do not
 *        get the very same byte count (pages carry the user's address, cookies and compression differ).
 *  G41   every organisation country has a time zone on purpose (COUNTRY_ZONE or CET_COUNTRIES in timezone.ts).
 *  G42   the glossary advanced and expert see (deep ?? def) says what a term is, never what it means for a verdict.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { Block, Inline, PhishCase, PhishKey } from "../src/lib/phishing/types";
import { INDICATOR_TYPES } from "../src/lib/phishing/types";
import { spotPlaces } from "../src/lib/phishing/levelRule";
import { addressBarText, parseUrl } from "../src/lib/phishing/urlTools";
import { zoneKnown } from "../src/lib/phishing/timezone";
import { PHISH_GLOSSARY } from "../src/lib/phishing/guidance";
import { readdirSync } from "node:fs";

type Report = (code: string, id: string, msg: string) => void;

export function checkR6Set(cases: PhishCase[], keys: PhishKey[], report: Report): void {
  const exp = cases.filter(c => c.level === "expert");
  const verdict = (id: string) => keys.find(k => k.id === id)?.verdict;
  const benign = exp.filter(c => verdict(c.id) && verdict(c.id) !== "malicious");
  if (exp.length && benign.length / exp.length < 0.4) report("G34", "expert", `only ${benign.length} of ${exp.length} expert cases are not malicious; at least 40% are`);
  for (const ch of ["email", "sms", "web"] as const) {
    if (exp.some(c => c.channel === ch) && !benign.some(c => c.channel === ch)) report("G34", "expert", `no expert ${ch} case is legitimate or spam`);
  }
}

const TRAINING = /\b(?:security|awareness|phishing) training\b|\bexamples? from the training\b/i;
const FAILURE_STORY = /\b(?:nothing (?:played|happened|loaded)|never joined|kept waiting|did not (?:play|load|work))\b/i;

function hrefs(blocks: Block[], out: { spot: string; href: string }[]) {
  const inl = (xs: Inline[]) => xs.forEach(i => { if (typeof i !== "string" && i.t === "link") out.push({ spot: i.spot, href: i.href }); });
  for (const b of blocks) {
    if (b.t === "p" || b.t === "h" || b.t === "small") inl(b.inl);
    else if (b.t === "list") b.items.forEach(inl);
    else if (b.t === "table") b.rows.forEach(r => r.forEach(inl));
    else if (b.t === "button") out.push({ spot: b.spot, href: b.href });
    else if (b.t === "footerlinks") b.links.forEach(l => out.push({ spot: l.spot, href: l.href }));
    else if (b.t === "hero") { inl(b.inl); if (b.sub) inl(b.sub); }
    else if (b.t === "popup") hrefs(b.body, out);
  }
}
const norm = (u: string) => u.trim().toLowerCase().replace(/\/$/, "");
const LINK_TYPES = new Set(["open_redirect", "cloaking", "compromised_site", "url_shortener", "trusted_host_abuse"]);
const SENDER_SMS = new Set(["spoofed_sender_id", "sender_number", "impersonates_contact"]);

export function checkR6(c: PhishCase, k: PhishKey, report: Report): void {
  const places = spotPlaces(c);
  // G34: expert twins.
  if (c.level === "expert" && k.verdict !== "malicious") {
    const clears = k.clears ?? [];
    if (clears.length < 2) report("G34", c.id, `an expert ${k.verdict} key needs at least two clears (has ${clears.length})`);
    for (const cl of clears) if (!cl.spots.some(sp => places.get(sp) === "header" || places.get(sp) === "row"))
      report("G34", c.id, `clear ${cl.reason} (${cl.spots.join(", ")}) has no tool spot: at expert only a tool decides`);
    const decoys = k.decoys ?? [];
    const onArt = decoys.filter(d => places.get(d.spot) === "artifact").length;
    if (decoys.length < 4 || onArt < 2) report("G34", c.id, `an expert ${k.verdict} key keeps the shape of the attack it mirrors: at least 4 decoys, 2 on the artifact (has ${decoys.length}, ${onArt} on the artifact)`);
  }
  // G34b: tickets.
  const ticket = `${c.brief} ${c.artifact.kind === "web" ? c.artifact.arrivedFrom : ""}`;
  const tm = TRAINING.exec(ticket);
  if (tm) report("G34b", c.id, `the ticket cites the training ("${tm[0]}")`);
  if (c.level === "expert") { const fm = FAILURE_STORY.exec(ticket); if (fm) report("G34b", c.id, `the expert ticket narrates what the tools should show ("${fm[0]}")`); }
  // G35: the message trace count.
  const mt = c.tools.messageTrace;
  if (mt) {
    const mass = k.indicators.filter(i => i.type === "mass_recipients" || i.accept?.includes("mass_recipients"));
    for (const i of mass) if (mt.spot && !i.spots.includes(mt.spot) && i.type === "mass_recipients") report("G35", c.id, `mass_recipients does not list the message trace spot ${mt.spot}`);
    if (k.verdict === "malicious" && mt.recipients >= 8 && !mass.some(i => mt.spot && i.spots.includes(mt.spot)))
      report("G35", c.id, `message trace shows ${mt.recipients} recipients but no mass_recipients finding sits on it (${mt.spot ?? "no spot"})`);
  }
  // G36a: SMS sender line and message prefix.
  const a = c.artifact;
  if (a.kind === "sms") {
    const prefixes = new Set<string>();
    for (const m of a.messages) { const f = m.inl.find(x => typeof x !== "string"); if (f && typeof f !== "string" && f.t === "spot" && /:\s*$/.test(f.text)) prefixes.add(f.spot); }
    for (const i of k.indicators.filter(x => SENDER_SMS.has(x.type))) {
      const onSender = i.spots.includes(a.senderSpot), onPrefix = i.spots.some(sp => prefixes.has(sp));
      if (onSender !== onPrefix && prefixes.size) report("G36", c.id, `${i.type} sits on ${onSender ? "the thread sender" : "a message's sender prefix"} but not on ${onSender ? "the sender prefix of the message it concerns" : `the thread sender ${a.senderSpot}`}`);
    }
  }
  // G36b: Reply-To line and its header spot.
  if (a.kind === "email" && a.replyToSpot) {
    const hdr = a.headerSpots?.find(h => /^reply-to$/i.test(h.header))?.spot;
    if (hdr) for (const i of k.indicators) {
      const x = i.spots.includes(a.replyToSpot), y = i.spots.includes(hdr);
      if (x !== y) report("G36", c.id, `${i.type} sits on ${x ? "the Reply-To line" : "the Reply-To header"} but not on ${x ? `the Reply-To header ${hdr}` : `the Reply-To line ${a.replyToSpot}`}`);
    }
  }
  // G36c: a link finding proven on a proxy row of that link also sits on the link.
  const links: { spot: string; href: string }[] = [];
  if (a.kind === "email" || a.kind === "web") hrefs(a.body, links);
  if (a.kind === "sms") for (const m of a.messages) m.inl.forEach(x => { if (typeof x !== "string" && x.t === "link") links.push({ spot: x.spot, href: x.href }); });
  const chain = (href: string) => {
    const u = c.tools.urls.find(x => norm(x.url) === norm(href));
    return new Set([norm(href), ...(u?.redirects ?? []).map(r => norm(r.url)), ...(u?.finalUrl ? [norm(u.finalUrl)] : [])]);
  };
  for (const i of k.indicators.filter(x => LINK_TYPES.has(x.type))) {
    for (const sp of i.spots) {
      const row = c.tools.proxyLogs?.find(r => r.spot === sp);
      if (!row) continue;
      for (const l of links) if (chain(l.href).has(norm(row.url)) && !i.spots.includes(l.spot))
        report("G36", c.id, `${i.type} is proven on proxy row ${sp} (${row.url.slice(0, 60)}), a hop of link ${l.spot}, but does not sit on ${l.spot}`);
    }
  }
  // G37: punycode in a web page's saved source.
  if (a.kind === "web") {
    const host = parseUrl(a.url)?.host ?? "";
    if (/(^|\.)xn--/i.test(host) && addressBarText(a.url) !== a.url && a.source.toLowerCase().includes(host.toLowerCase()))
      report("G37", c.id, `the saved source prints ${host}, while the address bar shows it in Unicode`);
  }
  // G40: identical page sizes across users.
  const seen = new Map<string, { user: string; bytes: number }>();
  for (const r of c.tools.proxyLogs ?? []) {
    if (r.status !== 200 || !r.bytes || r.bytes < 1024) continue;
    const u = parseUrl(r.url); if (!u) continue;
    const key = `${u.host}${u.path}#${r.bytes}`;
    const prev = seen.get(key);
    if (prev && prev.user !== r.user) report("G40", c.id, `proxy: ${prev.user} and ${r.user} both got exactly ${r.bytes} bytes from ${u.host}${u.path}`);
    else seen.set(key, { user: r.user, bytes: r.bytes });
  }
  // G41: time zone on purpose.
  if (!zoneKnown(c.org?.country)) report("G41", c.id, `organisation country "${c.org?.country}" is in neither COUNTRY_ZONE nor CET_COUNTRIES (timezone.ts)`);
  // Sanity: every type used is a known label (protects the new labels added in this round).
  for (const i of k.indicators) if (!INDICATOR_TYPES[i.type]) report("G36", c.id, `unknown label ${i.type}`);
}

const KEY_ID = /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/;
export function checkR6Sources(report: Report): void {
  const root = join(__dirname, "../src/lib/phishing");
  for (const dir of ["cases", "keys"]) for (const f of readdirSync(join(root, dir)).filter(x => x.endsWith(".ts"))) {
    const src = readFileSync(join(root, dir, f), "utf8");
    const m = KEY_ID.exec(src);
    if (m) report("G39", `${dir}/${f}`, `contiguous AWS key id literal ${m[0].slice(0, 8)}...: join it at run time`);
    if (/\b(?:AKIA|ASIA)\w*EXAMPLE\b/.test(src)) report("G39", `${dir}/${f}`, "documentation placeholder key id (EXAMPLE)");
  }
}

const VERDICT_LEAN = /\b(attack\w*|malicious|phish\w*|suspicious|stolen|steal\w*|is asking for|that matters|proves nothing|forged|fake|scam\w*|someone else|good sign)\b/i;
export function checkR6Glossary(report: Report): void {
  for (const g of PHISH_GLOSSARY) {
    const m = VERDICT_LEAN.exec(g.deep ?? g.def);
    if (m) report("G42", `glossary "${g.term}"`, `the advanced and expert definition leans toward a verdict ("${m[0]}"): add a neutral deep text`);
  }
}

export function checkR6Pack(report: Report): void {
  const src = readFileSync(join(__dirname, "phish-playpack.ts"), "utf8");
  if (!/addressBar: addressBarText\(url\), url/.test(src)) report("G38", "phish-playpack.ts", "the play pack must list a web artifact's addressBar before its url");
}
