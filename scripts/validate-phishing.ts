/**
 * Gate for /phishing cases: npx tsx scripts/validate-phishing.ts
 * Mechanical checks only (soc-phishing-lead does the professional review).
 */
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { PHISH_CASES } from "../src/lib/phishing/cases";
import { CLEAR_REASONS, INDICATOR_TYPES, RESPONSE_ACTIONS, type PhishCase, type PhishKey } from "../src/lib/phishing/types";
import { caseSpots, collectCase } from "../src/lib/phishing/collect";
import { parseHeaders } from "../src/lib/phishing/headers";
import { parseUrl, registrableDomain, REPORT_DATE } from "../src/lib/phishing/urlTools";
import { COMPANY_ASSETS } from "../src/lib/sim/companyProfilesMeta";

// keys/index.ts imports "server-only", which throws outside React Server; load keys directly.
const keyDir = join(__dirname, "../src/lib/phishing/keys");
async function loadKeys(): Promise<PhishKey[]> {
  const out: PhishKey[] = [];
  for (const f of readdirSync(keyDir).filter(f => f.endsWith(".ts") && f !== "index.ts")) {
    const mod = await import(pathToFileURL(join(keyDir, f)).href);
    for (const v of Object.values(mod)) if (v && typeof v === "object" && "verdict" in (v as object)) out.push(v as PhishKey);
  }
  return out;
}

const errors: string[] = [];
const warns: string[] = [];
const err = (id: string, m: string) => errors.push(`${id}: ${m}`);

function spotsOf(c: PhishCase): Map<string, string> {
  const { spots, duplicates } = caseSpots(c);
  for (const d of duplicates) err(c.id, `duplicate spot id "${d}"`);
  const a = c.artifact;
  if (a.kind === "email") a.headerSpots?.forEach(h => {
    const at = a.rawHeaders.search(new RegExp(`^${h.header}:`, "im"));
    if (at < 0 || !a.rawHeaders.slice(at).includes(h.match)) err(c.id, `headerSpot ${h.spot}: "${h.match}" not found in the ${h.header} header`);
  });
  return spots;
}

function ipInCidr(ip: string, cidr: string): boolean {
  const [base, bits = "32"] = cidr.split("/");
  const toN = (x: string) => x.split(".").reduce((n, o) => (n << 8) + Number(o), 0) >>> 0;
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(ip) || !/^\d+\.\d+\.\d+\.\d+$/.test(base)) return false;
  const m = Number(bits) === 0 ? 0 : (~0 << (32 - Number(bits))) >>> 0;
  return (toN(ip) & m) === (toN(base) & m);
}
/** Does the SPF record of `domain` (resolved through tools.domains) authorise `ip`? null = cannot tell. */
function spfAuthorises(c: PhishCase, domain: string, ip: string, depth = 0): boolean | null {
  if (depth > 5) return null;
  const d = c.tools.domains.find(x => x.domain.toLowerCase() === domain.toLowerCase());
  if (!d?.spf) return d ? false : null;
  let unknown = false;
  for (const term of d.spf.split(/\s+/)) {
    const t = term.replace(/^[+~?-]/, "");
    if (term.startsWith("-") || term.startsWith("~") || term.startsWith("?")) continue;
    if (t.startsWith("ip4:") && ipInCidr(ip, t.slice(4))) return true;
    if (t.startsWith("include:")) { const r = spfAuthorises(c, t.slice(8), ip, depth + 1); if (r) return true; if (r === null) unknown = true; }
    if (t === "a" || t === "mx" || t.startsWith("a:") || t.startsWith("mx:")) {
      const target = t.includes(":") ? t.split(":")[1] : domain;
      const td = c.tools.domains.find(x => x.domain.toLowerCase() === target.toLowerCase());
      if (t.startsWith("a") && td?.a?.includes(ip)) return true;
      if (!td) unknown = true;
      if (t.startsWith("mx")) unknown = true;
    }
  }
  return unknown ? null : false;
}
function pol_of(c: PhishCase, fromDomain: string): string {
  const fromReg = registrableDomain(fromDomain);
  const dm = c.tools.domains.find(x => x.domain.toLowerCase() === fromDomain.toLowerCase() || x.domain.toLowerCase() === fromReg)?.dmarc;
  return dm ? (/\bp=(none|quarantine|reject)/i.exec(dm)?.[1]?.toLowerCase() ?? "no record") : "no record";
}
function checkAuth(c: PhishCase, k: PhishKey, raw: string) {
  const au = k.auth!;
  const h = parseHeaders(raw);
  const dom = (v?: string) => (v ?? "").replace(/.*@/, "").replace(/[<>\s]/g, "").toLowerCase();
  if (!raw.includes(au.sendingIp)) err(c.id, `auth.sendingIp ${au.sendingIp} does not appear in the raw headers`);
  if (dom(h.get("From")) !== au.fromDomain.toLowerCase()) err(c.id, `auth.fromDomain ${au.fromDomain} != From header domain ${dom(h.get("From"))}`);
  const rp = h.get("Return-Path");
  if (!rp) err(c.id, "raw headers have no Return-Path");
  else if (dom(rp) !== au.envelopeDomain.toLowerCase()) err(c.id, `auth.envelopeDomain ${au.envelopeDomain} != Return-Path domain ${dom(rp)}`);
  const sig = h.get("DKIM-Signature");
  const dTag = sig ? /\bd=([^;\s]+)/.exec(sig)?.[1]?.toLowerCase() : undefined;
  const sTag = sig ? /\bs=([^;\s]+)/.exec(sig)?.[1]?.toLowerCase() : undefined;
  if ((dTag ?? "none") !== au.dkimDomain.toLowerCase()) err(c.id, `auth.dkimDomain ${au.dkimDomain} != DKIM-Signature d=${dTag ?? "(none)"}`);
  if (dTag && sTag) {
    const key = c.tools.domains.find(x => x.domain.toLowerCase() === dTag)?.dkim?.find(x => x.selector.toLowerCase() === sTag);
    if (au.dkimValid && (!key || /\bp=\s*(;|$)/.test(key.record))) err(c.id, `DKIM marked valid but no usable key at ${sTag}._domainkey.${dTag}`);
  } else if (au.dkimValid) err(c.id, "DKIM marked valid but there is no signature");
  const spf = spfAuthorises(c, au.envelopeDomain, au.sendingIp);
  if (spf === null) warns.push(`${c.id}: could not resolve SPF for ${au.envelopeDomain} fully (include not in tools.domains); check spfAuthorizes by hand`);
  else if (spf !== au.spfAuthorizes) err(c.id, `auth.spfAuthorizes=${au.spfAuthorizes} but the SPF record of ${au.envelopeDomain} says ${spf} for ${au.sendingIp}`);
  const fromReg = registrableDomain(au.fromDomain);
  if ((registrableDomain(au.envelopeDomain) === fromReg) !== au.spfAligned) err(c.id, "auth.spfAligned disagrees with relaxed alignment of the domains");
  if (au.dkimDomain !== "none" && (registrableDomain(au.dkimDomain) === fromReg) !== au.dkimAligned) err(c.id, "auth.dkimAligned disagrees with relaxed alignment of the domains");
  if (au.dkimDomain === "none" && au.dkimAligned) err(c.id, "auth.dkimAligned true without a signature");
  const pass = (au.spfAuthorizes && au.spfAligned) || (au.dkimValid && au.dkimAligned);
  // RFC 9989: no record -> none (DMARC not applied); otherwise pass on one aligned pass, else fail.
  const result = pol_of(c, au.fromDomain) === "no record" ? "none" : pass ? "pass" : "fail";
  const pol = pol_of(c, au.fromDomain);
  if (pol !== au.dmarcPolicy) err(c.id, `auth.dmarcPolicy ${au.dmarcPolicy} != published ${pol}`);
  if (result !== au.dmarcResult) err(c.id, `auth.dmarcResult=${au.dmarcResult} but the record and the aligned results give ${result}`);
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
    // W1-1: learning topics name the technique; they live in the key, never in the shipped case.
    if (Object.prototype.hasOwnProperty.call(c, "skills")) err(c.id, "the case object carries skills (they belong in the key)");
    if (!Array.isArray(k.skills) || !k.skills.length) err(c.id, "key has no skills");
    for (const id of spots.keys()) if (ANSWER_WORDS.test(id)) err(c.id, `spot id "${id}" gives the answer away`);

    // Key ↔ case
    const keySpots = new Set<string>();
    for (const ind of k.indicators) {
      if (!INDICATOR_TYPES[ind.type]) err(c.id, `unknown indicator type ${ind.type}`);
      if (!ind.spots.length) err(c.id, `indicator ${ind.type} has no spots`);
      for (const s of ind.spots) { keySpots.add(s); if (!spots.has(s)) err(c.id, `indicator ${ind.type} points at missing spot "${s}"`); }
      if (!ind.explain || ind.explain.length < 40) err(c.id, `indicator ${ind.type} explanation too thin`);
    }
    // The label picker is filtered by channel: every label the key wants must be offered there.
    for (const ind of k.indicators) for (const t of [ind.type, ...(ind.accept ?? [])]) {
      const ch = (INDICATOR_TYPES[t] as { channels?: readonly string[] } | undefined)?.channels;
      if (ch && !ch.includes(c.channel)) err(c.id, `indicator label ${t} is not offered for ${c.channel} cases (INDICATOR_TYPES.channels)`);
    }
    // W1-3: legitimate and spam keys say what proves them; clears never sit on an indicator.
    if (k.verdict !== "malicious" && !(k.clears ?? []).length) err(c.id, `${k.verdict} key without clears (nothing could cite the verdict)`);
    for (const cl of k.clears ?? []) {
      if (!CLEAR_REASONS[cl.reason]) err(c.id, `unknown clear reason ${cl.reason}`);
      for (const r of cl.accept ?? []) if (!CLEAR_REASONS[r]) err(c.id, `unknown clear reason ${r}`);
      if (!cl.spots.length) err(c.id, "clear with no spots");
      for (const sp of cl.spots) {
        if (!spots.has(sp)) err(c.id, `clear points at missing spot "${sp}"`);
        if (keySpots.has(sp)) err(c.id, `spot "${sp}" is both an indicator and a clear`);
      }
      if (!cl.explain || cl.explain.length < 40) err(c.id, `clear on ${cl.spots.join(",")} explanation too thin`);
    }
    if (k.authDecisive && !k.auth) err(c.id, "authDecisive without a worksheet key");
    for (const ind of k.indicators) if (ind.accept?.includes(ind.type)) err(c.id, `indicator ${ind.type} accepts its own type`);
    for (const ind of k.indicators) for (const t of ind.accept ?? []) if (!INDICATOR_TYPES[t]) err(c.id, `unknown accept type ${t}`);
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
    // Tal 2026-12-08: no handed-over verdicts. Raw headers carry no stamps; the sandbox report
    // carries no verdict; the worksheet key agrees with the headers and DNS.
    if (a.kind === "email") {
      for (const hdr of ["Authentication-Results", "ARC-Authentication-Results", "Received-SPF"]) {
        if (new RegExp(`^${hdr}:`, "im").test(a.rawHeaders)) err(c.id, `raw headers contain ${hdr} (the analyst must derive it)`);
      }
      if (!k.auth) err(c.id, "email case without an authentication worksheet key (key.auth)");
      else checkAuth(c, k, a.rawHeaders);
    }
    for (const u of c.tools.urls) {
      const txt = [u.screenshotNote, u.finalTitle, ...(u.httpRequests ?? []).map(r => r.note)].join(" ");
      if (/\b(malicious|phishing|verdict|credential harvest|scam)\b/i.test(txt)) err(c.id, `sandbox report for ${u.url} states a verdict: "${txt.match(/\b(malicious|phishing|verdict|credential harvest|scam)\b/i)?.[0]}"`);
    }
    // No em dashes anywhere in shipped or key text
    const text = JSON.stringify(c) + JSON.stringify(k);
    if (text.includes("—")) err(c.id, "contains an em dash");
  }

  // ── Consistency checks (review 2026-12-09, E5). Strict: every case must pass. ──
  const DAY = 86400000;
  const caseDay = Date.parse(`${REPORT_DATE}T00:00:00Z`);
  const COUNTRY_ISO: Record<string, string> = {
    "Bulgaria": "BG", "Germany": "DE", "Hong Kong": "HK", "Indonesia": "ID", "Ireland": "IE", "Israel": "IL", "Lithuania": "LT",
    "Luxembourg": "LU", "Moldova": "MD", "Netherlands": "NL", "Norway": "NO", "Romania": "RO", "Switzerland": "CH",
    "United Kingdom": "GB", "United States": "US", "Vietnam": "VN", "Sweden": "SE", "Denmark": "DK", "Latvia": "LV",
    "France": "FR", "Poland": "PL", "Austria": "AT", "Belgium": "BE", "Spain": "ES", "Italy": "IT", "Czechia": "CZ", "Finland": "FI",
  };
  const offices = Object.entries(COMPANY_ASSETS).filter(([, a]) => a.office).map(([id, a]) => ({ id, ip: a.office!.ip }));
  const ipRe = (ip: string) => new RegExp(`(^|[^0-9.])${ip.replace(/\./g, "\\.")}(?![0-9]|\\.[0-9])`);
  const asnOrgs = new Map<string, Map<string, string>>(); // AS number -> org text -> first case
  const orgAsns = new Map<string, Map<string, string>>(); // org name -> AS number -> first case
  const domainBlocks = new Map<string, { json: string; id: string }>();
  const banners = new Map<string, { text: string; id: string }>();
  const rosterVictims = new Map<string, string>();
  const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const WEEKDAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
  const noteAsn = (id: string, asn?: string) => {
    if (!asn) return;
    const m = /^AS(\d+)\s*\((.+)\)\s*$/.exec(asn.trim());
    if (!m) { err(id, `ASN not in the form "AS<number> (<organisation>, <country>)": ${asn}`); return; }
    const name = m[2].trim().replace(/,\s*[A-Z]{2}$/, "").trim();
    const org = name;
    const a = asnOrgs.get(m[1]) ?? new Map(); if (!a.has(org)) a.set(org, id); asnOrgs.set(m[1], a);
    const o = orgAsns.get(name) ?? new Map(); if (!o.has(m[1])) o.set(m[1], id); orgAsns.set(name, o);
  };

  for (const c of PHISH_CASES) {
    const k = keyById.get(c.id);
    const caseText = JSON.stringify(c);

    // Certificates: 200-day cap from 2026-03-15 (CA/B Forum SC-081v3) and valid on the case date.
    for (const d of c.tools.domains) {
      noteAsn(c.id, d.asn);
      if (!d.cert) continue;
      const nb = Date.parse(d.cert.notBefore), na = Date.parse(d.cert.notAfter);
      if (Number.isNaN(nb) || Number.isNaN(na)) { err(c.id, `${d.domain}: unparseable certificate dates`); continue; }
      if (d.cert.notBefore.slice(0, 10) >= "2026-03-15" && (na - nb) / DAY > 200) err(c.id, `${d.domain}: certificate valid ${Math.round((na - nb) / DAY)} days (max 200 since 2026-03-15)`);
      if (nb > caseDay + DAY || na < caseDay) err(c.id, `${d.domain}: certificate not valid on ${REPORT_DATE}`);
    }
    for (const ip of c.tools.ips ?? []) noteAsn(c.id, ip.asn);

    // One WHOIS/DNS block per domain across cases.
    for (const d of c.tools.domains) {
      const { domain, registered, registrar, registrant, nameServers, mx, spf, dmarc, a, asn, cert, dkim } = d;
      const json = JSON.stringify({ registered, registrar, registrant, nameServers, mx, spf, dmarc, a, asn, cert, dkim });
      const prev = domainBlocks.get(domain.toLowerCase());
      if (!prev) domainBlocks.set(domain.toLowerCase(), { json, id: c.id });
      else if (prev.json !== json) err(c.id, `${domain}: WHOIS/DNS block differs from the one in ${prev.id}`);
    }

    // Company office IPs are never an outside address.
    for (const o of offices) {
      if (!ipRe(o.ip).test(caseText)) continue;
      if (o.id !== c.company) { err(c.id, `uses ${o.ip}, the office address of ${o.id}`); continue; }
      const asOutside = c.tools.domains.some(d => d.a?.includes(o.ip)) || k?.auth?.sendingIp === o.ip;
      if (asOutside) err(c.id, `the company's own office address ${o.ip} is used as an outside host or sender`);
    }

    // Email: DKIM t= near the Date header; Forefront CTRY matches the IP tool; one banner per company.
    const a = c.artifact;
    if (a.kind === "email") {
      const h = parseHeaders(a.rawHeaders);
      const sig = h.get("DKIM-Signature");
      const t = sig ? /\bt=(\d+)/.exec(sig)?.[1] : undefined;
      const date = Date.parse(h.get("Date") ?? "");
      // t= is optional (Microsoft 365 signs without it); when present it must sit next to the Date header.
      if (t) {
        if (Number.isNaN(date)) err(c.id, "Date header is unparseable");
        else {
          const dt = Number(t) * 1000 - date;
          if (dt < -300000 || dt > 120000) err(c.id, `DKIM t= is ${Math.round(dt / 1000)} s from the Date header (allowed: 300 s before to 120 s after)`);
        }
      }
      // A Postfix-generated Message-ID names the queue id of the Postfix hop that created it:
      // <QUEUEID@host> with long queue ids, <YYYYMMDDhhmmss.QUEUEID@host> (UTC) with short hex ids. A client cannot know a queue id in advance.
      const midRaw = (h.get("Message-ID") ?? "").trim();
      const midM = /^<(?:(\d{14})\.)?([0-9A-Za-z]+)@([^>]+)>$/.exec(midRaw);
      const hopIds = h.received.filter(r => /\(Postfix/.test(r.raw)).map(r => ({ id: / id ([0-9A-Za-z]{10,})\b/.exec(r.raw)?.[1], by: r.by.toLowerCase() })).filter(x => x.id);
      if (midM) {
        const [, stamp, qid, host] = midM;
        const hop = hopIds.find(x => x.id === qid);
        const longId = qid.length >= 12 && !/^[0-9A-F]+$/.test(qid);
        if (hop && !hop.by.startsWith(host.toLowerCase())) err(c.id, `Message-ID host ${host} is not the host that queued ${qid} (${hop.by})`);
        if (stamp && longId) err(c.id, `Message-ID mixes a timestamp with the long queue id ${qid}; Postfix writes <QUEUEID@host> for long ids`);
        if (stamp && hop) {
          const dh = h.get("Date"); const dd = dh ? new Date(Date.parse(dh)).toISOString().replace(/[-:T]/g, "").slice(0, 14) : "";
          if (dd && dd !== stamp) err(c.id, `Message-ID time ${stamp} does not match the Date header (${dd} UTC)`);
        }
      }
      for (const x of hopIds) if (x.id && midRaw.includes(x.id) && !(midM && midM[2] === x.id)) err(c.id, `Message-ID embeds the queue id ${x.id} in a form Postfix does not write`);
      const fo = h.get("X-Forefront-Antispam-Report");
      if (fo) {
        const cip = /CIP:([\d.]+)/.exec(fo)?.[1], ctry = /CTRY:([A-Z]{2})/.exec(fo)?.[1];
        const ipi = c.tools.ips?.find(x => x.ip === cip);
        if (!cip || !ctry) err(c.id, "X-Forefront-Antispam-Report lacks CIP or CTRY");
        else if (!ipi) err(c.id, `Forefront CIP ${cip} has no entry in tools.ips`);
        else if (COUNTRY_ISO[ipi.country] !== ctry) err(c.id, `Forefront CTRY:${ctry} but tools.ips says ${cip} is in ${ipi.country}`);
        if (k?.auth && cip && cip !== k.auth.sendingIp) err(c.id, `Forefront CIP ${cip} is not the worksheet sending IP ${k.auth.sendingIp}`);
      }
      for (const b of a.clientBanners ?? []) {
        if (!/^\[EXTERNAL\]/.test(b.text)) continue;
        const prev = banners.get(c.company);
        if (!prev) banners.set(c.company, { text: b.text, id: c.id });
        else if (prev.text !== b.text) err(c.id, `external banner differs from the one in ${prev.id}`);
      }
    }

    // SMS: weekday matches the 2026 calendar; the case day is "Today".
    if (a.kind === "sms") for (const m of a.messages) {
      if (/^Today\b/.test(m.time)) continue;
      const d = /^(Mon|Tue|Wed|Thu|Fri|Sat|Sun) (\d{1,2}) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\b/.exec(m.time);
      if (!d) { err(c.id, `SMS time "${m.time}" is neither "Today HH:MM" nor "Ddd D Mon"`); continue; }
      const when = Date.UTC(2026, MONTHS.indexOf(d[3]), Number(d[2]));
      if (WEEKDAYS[new Date(when).getUTCDay()] !== d[1]) err(c.id, `SMS time "${m.time}": that date is a ${WEEKDAYS[new Date(when).getUTCDay()]} in 2026`);
      if (when >= caseDay) err(c.id, `SMS time "${m.time}" is on or after the case day; write "Today HH:MM"`);
    }

    // Roster users keep their roster title; one incident per roster user.
    const roster = COMPANY_ASSETS[c.company]?.roster ?? [];
    for (const u of roster) {
      const re = new RegExp(`(^|[^a-z.])${u.name.replace(/[.-]/g, "\\$&")} \\(([^,)]+)`, "g");
      for (const m of caseText.matchAll(re)) {
        const title = m[2].trim();
        if (/\d/.test(title)) continue; // "m.huber (WKS-QB-033)": a host, not a title
        if (!title.toLowerCase().startsWith(u.title.toLowerCase())) err(c.id, `${u.name} shown as "${title}", roster title is "${u.title}"`);
      }
      if (new RegExp(`(^|[^a-z.])${u.name.replace(/[.-]/g, "\\$&")} \\(`).test(c.brief)) {
        const prev = rosterVictims.get(`${c.company}/${u.name}`);
        if (prev) err(c.id, `${u.name} is the subject of ${prev} on the same day`);
        else rosterVictims.set(`${c.company}/${u.name}`, c.id);
      }
    }

    // Phone numbers come only from ranges reserved for drama and fiction (review O4):
    // UK Ofcom drama ranges; Germany (Bundesnetzagentur drama blocks); Sweden (PTS fiction series); France (ARCEP); Ireland (ComReg).
    const FICTION = [
      /^447700900\d{3}$/, /^442079460\d{3}$/, /^441632960\d{3}$/, /^44(113|114|115|116|117|118|121|131|141|151|161)4960\d{3}$/,
      /^441914980\d{3}$/, /^442890180\d{3}$/, /^442920180\d{3}$/, /^443069990\d{3}$/, /^448081570\d{3}$/, /^449098790\d{3}$/,
      /^493023125\d{3}$/, /^496990009\d{3}$/, /^494066969\d{3}$/, /^492214710\d{3}$/, /^498999998\d{3}$/,
      /^467017406(0[5-9]|[1-9]\d)$/, /^46313900[6]\d{2}$/, /^46406280[4]\d{2}$/, /^468465004\d{2}$/, /^46980319[2]\d{2}$/,
      /^33(199|261|353|465|536|639)\d{6}$/, /^3532091\d{5}$/, /^353890110\d{3}$/,
    ];
    for (const m of (caseText + (k ? JSON.stringify(k) : "")).matchAll(/\+\d[\d ]{6,}\d/g)) {
      const digits = m[0].replace(/\D/g, "");
      if (!FICTION.some(r => r.test(digits))) err(c.id, `phone number ${m[0]} is not in a range reserved for fiction`);
    }

    // A key never names another case (spoils it).
    if (k) {
      const kt = JSON.stringify(k);
      for (const o of PHISH_CASES) if (o.id !== c.id && kt.includes(o.id)) err(c.id, `key names another case: ${o.id}`);
    }
  }
  for (const [asn, orgs] of asnOrgs) if (orgs.size > 1) err(`AS${asn}`, `one ASN, several organisations: ${[...orgs].map(([o, id]) => `"${o}" (${id})`).join(", ")}`);
  const stems = new Map<string, Set<string>>(); // "Hostvex" -> legal names: one provider, one legal name
  for (const org of orgAsns.keys()) { const st = org.split(/[\s,]/)[0].toLowerCase(); stems.set(st, (stems.get(st) ?? new Set()).add(org)); }
  for (const [st, names] of stems) if (names.size > 1) err(st, `one provider name, several legal entities: ${[...names].join(" / ")}`);
  for (const [org, asns] of orgAsns) if (asns.size > 1) err(org, `one organisation, several ASNs: ${[...asns].map(([n, id]) => `AS${n} (${id})`).join(", ")}`);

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
