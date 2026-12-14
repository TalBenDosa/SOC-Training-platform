/**
 * Gate for /phishing cases: npx tsx scripts/validate-phishing.ts
 * Mechanical checks only (soc-phishing-lead does the professional review).
 *
 * Two severities. FAIL blocks. PENDING lists what the current content still owes to Wave 3
 * and Wave 4 (playtest fix list 2026-12-11, checks G2 to G11 and the W2 model); it does not
 * block today. PHISH_GATE_STRICT=1 turns every PENDING into a FAIL: that is the acceptance bar
 * for the Wave 3 and Wave 4 case rewrites.
 */
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { PHISH_CASES as LISTED_CASES, PHISH_TUTORIAL } from "../src/lib/phishing/cases";
import { PHISH_TUTORIAL_ID } from "../src/lib/phishing/tutorial";
import { actionOffered, actionTargets, CLEAR_REASONS, INDICATOR_TYPES, RESPONSE_ACTIONS, specAction, type Block, type Inline, type PhishCase, type PhishKey } from "../src/lib/phishing/types";
import { caseSpots, collectCase, scopeCandidates, scopeOptionsAt, targetCandidates, urlSources, urlToolEntries } from "../src/lib/phishing/collect";
import { clientCase, fieldStart, stampShownAt } from "../src/lib/phishing/clientCase";
import { normTarget, sameAccount } from "../src/lib/phishing/grade";
import { parseHeaders } from "../src/lib/phishing/headers";
import { parseUrl, registrableDomain, REPORT_DATE } from "../src/lib/phishing/urlTools";
import { COMPANY_ASSETS, COMPANY_PROFILES } from "../src/lib/sim/companyProfilesMeta";
import { checkTimeRealism } from "./phish-gate-time";
import { levelRuleProblems } from "../src/lib/phishing/levelRule";
import { authResultsOnly, verifyReport } from "../src/lib/phishing/verify";
import { BEGINNER_ACTIONS } from "../src/lib/phishing/guidance";
import { checkR3 } from "./phish-gate-r3";
import { checkR4 } from "./phish-gate-r4";
import { checkWaveA } from "./phish-gate-wave-a";
import { checkWaveC } from "./phish-gate-wave-c";
import { checkR5, checkR5Choices, checkR5Headers } from "./phish-gate-r5";
import { checkR6, checkR6Glossary, checkR6Pack, checkR6Set, checkR6Sources } from "./phish-gate-r6";
import { checkR7, checkR7Set } from "./phish-gate-r7";
import { checkWaveK, checkWaveKSet } from "./phish-gate-wave-k";
import { checkR8Sources } from "./phish-gate-r8";
import { checkR10Twins } from "./phish-gate-r10";
import { checkR11Bytes, checkR11Directory, checkR11Hosts, checkR11ProxyMode, checkR11Scope } from "./phish-gate-r11";
import { checkPArtifact, checkPLevelMix, checkPTicket, checkPToolDecides } from "./phish-gate-p";
import { checkQLabels, checkQToolWords } from "./phish-gate-q";
import { checkRArcAtBeginner, checkRFormHidden, checkRRecordShape, checkRRuleLines } from "./phish-gate-r";
import { checkSCategories, checkSCertName, checkSExamples, checkSFirstContact, checkSFooterPattern, checkSGlossary, checkSSafeLinks } from "./phish-gate-s";
import { checkR9Browsers, checkR9Dns, checkR9Eop, checkR9Formats, checkR9People, checkR9PhoneLogs, checkR9Terms } from "./phish-gate-r9";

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

// The practice case (tutorial.ts) passes every check a listed case passes; it is only kept out of the list.
const PHISH_CASES: PhishCase[] = [...LISTED_CASES, PHISH_TUTORIAL];

const errors: string[] = [];
const warns: string[] = [];
const pending: string[] = [];
const err = (id: string, m: string) => errors.push(`${id}: ${m}`);
const STRICT = process.env.PHISH_GATE_STRICT === "1";
/** A check the current content still owes to a later wave: PENDING now, FAIL in strict mode. */
const pend = (code: string, id: string, m: string) => (STRICT ? errors : pending).push(`${id}: [${code}] ${m}`);

/** Spots of the case AS SHIPPED (clientCase): a spot that exists only in a hidden stamp does not count. */
function spotsOf(c: PhishCase): Map<string, string> {
  const { spots, duplicates } = caseSpots(clientCase(c));
  for (const d of duplicates) err(c.id, `duplicate spot id "${d}"`);
  const a = c.artifact;
  // R3: header spots may sit on our stamp (shipped at every level), so check against the shipped headers.
  const shippedRaw = (() => { const s = clientCase(c).artifact; return s.kind === "email" ? s.rawHeaders : ""; })();
  if (a.kind === "email") a.headerSpots?.forEach(h => {
    const at = shippedRaw.search(new RegExp(`^${h.header}:`, "im"));
    if (at < 0 || !shippedRaw.slice(at).includes(h.match)) err(c.id, `headerSpot ${h.spot}: "${h.match}" not found in the ${h.header} header`);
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
  // R3 playtest: dkimDomain is the signature that both passes and aligns; if none does, the topmost.
  const sigs = fields(raw).filter(f => /^DKIM-Signature$/i.test(f.name)).map(f => ({ d: (tag(f.value, "d") ?? "").toLowerCase(), s: (tag(f.value, "s") ?? "").toLowerCase() }));
  const rep = verifyReport(raw, c.tools.domains, (c.artifact as { verify?: import("../src/lib/phishing/types").SigVerify[] }).verify, (c.artifact as { gateway?: { stamp?: string } }).gateway?.stamp);
  const passAligned = sigs.find(sg => rep.some(e => e.header === "DKIM-Signature" && e.d === sg.d && e.s === sg.s && e.result === "pass") && registrableDomain(sg.d) === registrableDomain(au.fromDomain));
  const chosen = passAligned ?? sigs[0];
  const dTag = chosen?.d, sTag = chosen?.s;
  if ((dTag ?? "none") !== au.dkimDomain.toLowerCase()) err(c.id, `auth.dkimDomain ${au.dkimDomain} != DKIM-Signature d=${dTag ?? "(none)"} (the one that passes and aligns, else the topmost)`);
  if (dTag && sTag) {
    const key = c.tools.domains.find(x => x.domain.toLowerCase() === dTag)?.dkim?.find(x => x.selector.toLowerCase() === sTag);
    if (au.dkimValid && (!key || /\bp=\s*(;|$)/.test(key.record))) err(c.id, `DKIM marked valid but no usable key at ${sTag}._domainkey.${dTag}`);
  } else if (au.dkimValid) err(c.id, "DKIM marked valid but there is no signature");
  const spf = spfAuthorises(c, au.envelopeDomain, au.sendingIp);
  if (spf === null) warns.push(`${c.id}: could not resolve SPF for ${au.envelopeDomain} fully (include not in tools.domains); check spfAuthorizes by hand`);
  else if (spf !== au.spfAuthorizes) err(c.id, `auth.spfAuthorizes=${au.spfAuthorizes} but the SPF record of ${au.envelopeDomain} says ${spf} for ${au.sendingIp}`);
  // R2 W1: an alignment field means "passes and aligns" (what DMARC counts), never a bare domain match.
  const fromReg = registrableDomain(au.fromDomain);
  if ((au.spfAuthorizes && registrableDomain(au.envelopeDomain) === fromReg) !== au.spfAligned) err(c.id, `[W1] auth.spfAligned must be SPF passes AND relaxed alignment (${au.spfAuthorizes} and ${registrableDomain(au.envelopeDomain) === fromReg})`);
  if ((au.dkimValid && au.dkimDomain !== "none" && registrableDomain(au.dkimDomain) === fromReg) !== au.dkimAligned) err(c.id, `[W1] auth.dkimAligned must be DKIM verifies AND relaxed alignment`);
  const pass = au.spfAligned || au.dkimAligned;
  // RFC 9989: no record -> none (DMARC not applied); otherwise pass on one aligned pass, else fail.
  const result = pol_of(c, au.fromDomain) === "no record" ? "none" : pass ? "pass" : "fail";
  const pol = pol_of(c, au.fromDomain);
  if (pol !== au.dmarcPolicy) err(c.id, `auth.dmarcPolicy ${au.dmarcPolicy} != published ${pol}`);
  if (result !== au.dmarcResult) err(c.id, `auth.dmarcResult=${au.dmarcResult} but the record and the aligned results give ${result}`);
}

// ─── Playtest 2026-12-11: G2 to G11 and the Wave 2 model ────────────────────────────

/** Unfolded header fields of a raw block (stops at the body). */
function fields(raw: string): { name: string; value: string; line: number }[] {
  const out: { name: string; value: string; line: number }[] = [];
  const lines = raw.replace(/\r\n/g, "\n").split("\n");
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i];
    if (l === "") break;
    if (/^[ \t]/.test(l) && out.length) { out[out.length - 1].value += " " + l.trim(); continue; }
    const m = /^([!-9;-~]+):\s?(.*)$/.exec(l);
    if (m) out.push({ name: m[1], value: m[2], line: i });
  }
  return out;
}
const tag = (v: string, t: string) => new RegExp(`(?:^|;)\\s*${t}=([^;]*)`).exec(v)?.[1]?.replace(/\s+/g, "");

/** G2: words that judge or name the technique; tool text shows raw facts only. */
const G2_WORDS = /\b(malicious|phishing|verdict|credential harvest(ing)?|scam|smuggl(ing|ed)|hides|drawn by|styled as|real mailbox|which is why|one letter|brand name|resembles|spoof(ing|ed)?|variant of|of record|look-?alike|typosquat|impersonat\w*|fake|fraud\w*|lure|no request goes to|nothing from \S+ was rendered)\b/i;

/** G16 (R2 G8): words that judge in tool text (outside quotes). "real" only as an adjective before a noun. */
const G16_WORDS = /\b(genuine|real (?:\w+ )?(?:domain|site|page|brand|sender|bank|company|carrier|account|number|address|one)|never|not authori[sz]ed|brand-owned|attacker'?s?|fake|legitimate|look-?alike|typo\w*|one letter)\b/i;

/** G4: every DKIM / ARC blob of the whole set, so a 16-character run shared between any two is caught. */
const blobOwner = new Map<string, string>();
/** Base64 of the fixed DER head of an RSA SubjectPublicKeyInfo (RSA-2048: 33 bytes; RSA-1024: the first 27 of 29 bytes). */
const RSA2048_DER = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA";
const RSA1024_DER = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKB";

function checkG(c: PhishCase, k: PhishKey, ipSeen: Map<string, { asn: string; country: string; id: string }>) {
  const t = c.tools;
  const a = c.artifact;

  // G2: tool text.
  const g2: [string, string | undefined][] = [];
  for (const u of t.urls) { g2.push([`sandbox ${u.url} screenshot`, u.screenshotNote], [`sandbox ${u.url} title`, u.finalTitle]); u.httpRequests?.forEach(r => g2.push([`sandbox ${u.url} request note`, r.note])); }
  for (const d of t.domains) d.reputation.forEach(r => g2.push([`${d.domain} reputation note (${r.engine})`, r.note]));
  for (const ip of t.ips ?? []) ip.reputation.forEach(r => g2.push([`${ip.ip} reputation note (${r.engine})`, r.note]));
  if (a.kind === "email") for (const f of a.attachments ?? []) { f.analysis.details.forEach(x => g2.push([`${f.name} details`, x])); f.analysis.sandbox?.forEach(x => g2.push([`${f.name} sandbox`, x])); }
  g2.push(["message trace note", t.messageTrace?.note]);
  for (const [where, txt] of g2) { const m = txt?.match(G2_WORDS); if (m) pend("G2", c.id, `${where} judges or names the technique ("${m[0]}"): "${txt!.slice(0, 90)}"`); }
  // The Wave 2 tools are new: conclusions there fail at once.
  const fresh: [string, string | undefined][] = [];
  t.businessRecords?.forEach(r => r.fields.forEach(f => fresh.push([`${r.system} ${f.k}`, f.v])));
  t.signInLog?.rows.forEach(r => fresh.push([`sign-in ${r.time} outcome`, r.outcome]));
  t.auditLogs?.forEach(l => l.rows.forEach(r => fresh.push([`audit ${l.source} ${r.time} event`, r.event], [`audit ${l.source} ${r.time} record`, r.raw])));
  for (const [where, txt] of fresh) { const m = txt?.match(G2_WORDS); if (m) err(c.id, `[G2] ${where} judges or names the technique ("${m[0]}")`); }
  if (t.messageTrace?.note) pend("W2-2", c.id, "messageTrace.note carries prose; move the facts into mailboxSearch, signInLog, endpointEvents or businessRecords");

  // G16 (R2 G8): narration words in tool data. Tool text shows what a tool shows, never the
  // author's judgement. Text in quotes is what the page, record or sender itself says and is skipped.
  const g16: [string, string | undefined][] = [];
  for (const u of t.urls) { g16.push([`sandbox ${u.url} screenshot`, u.screenshotNote], [`sandbox ${u.url} title`, u.finalTitle]); u.httpRequests?.forEach(r => g16.push([`sandbox ${u.url} request note`, r.note])); }
  for (const d of t.domains) { d.reputation.forEach(r => g16.push([`${d.domain} reputation note (${r.engine})`, r.note])); d.categories?.forEach(x => g16.push([`${d.domain} category`, x])); }
  for (const ip of t.ips ?? []) ip.reputation.forEach(r => g16.push([`${ip.ip} reputation note (${r.engine})`, r.note]));
  if (a.kind === "email") for (const f of a.attachments ?? []) { f.analysis.details.forEach(x => g16.push([`${f.name} details`, x])); f.analysis.sandbox?.forEach(x => g16.push([`${f.name} sandbox`, x])); }
  t.businessRecords?.forEach(r => { g16.push([`${r.system} title`, r.title]); r.fields.forEach(f => g16.push([`${r.system} ${f.k}`, f.v])); });
  t.proxyLogs?.forEach(r => g16.push([`proxy ${r.time} category`, r.category], [`proxy ${r.time} action`, r.action]));
  g16.push(["message trace note", t.messageTrace?.note]);
  for (const [where, txt] of g16) {
    if (!txt) continue;
    const bare = txt.replace(/'[^']*'/g, "''").replace(/"[^"]*"/g, '""');
    const m = bare.match(G16_WORDS);
    if (m) pend("G16", c.id, `${where} narrates ("${m[0]}"): "${txt.slice(0, 100)}"`);
  }

  // G3: one IP = one ASN and one country across all cases (IP lookups and the A records of domains).
  const asnNo = (x?: string) => /^AS\d+/.exec(x ?? "")?.[0] ?? "";
  const seenIp = (ip: string, asn: string, country: string | undefined, where: string) => {
    const prev = ipSeen.get(ip);
    if (!prev) { ipSeen.set(ip, { asn, country: country ?? "", id: `${c.id} (${where})` }); return; }
    if ((asn && prev.asn && asnNo(asn) !== asnNo(prev.asn)) || (country && prev.country && country !== prev.country))
      pend("G3", c.id, `${ip} is ${asn || "?"}${country ? ` / ${country}` : ""} in ${where}, but ${prev.asn || "?"}${prev.country ? ` / ${prev.country}` : ""} in ${prev.id}`);
    else if (!prev.country && country) prev.country = country;
  };
  for (const ip of t.ips ?? []) seenIp(ip.ip, ip.asn, ip.country, "IP lookup");
  for (const d of t.domains) for (const ip of d.a ?? []) if (d.asn) seenIp(ip, d.asn, undefined, `A record of ${d.domain}`);
  for (const r of t.signInLog?.rows ?? []) {
    const ipi = t.ips?.find(x => x.ip === r.clientIp);
    if (ipi && r.asn && !r.asn.includes(/^AS\d+/.exec(ipi.asn)?.[0] ?? "\u0000")) err(c.id, `[G3] sign-in row ${r.time}: ${r.clientIp} has ASN ${r.asn}, IP lookup says ${ipi.asn}`);
  }

  // G4: DKIM and ARC blobs.
  const raws: [string, string][] = [];
  if (a.kind === "email") { raws.push(["headers", a.rawHeaders]); if (a.gateway?.stamp) raws.push(["stamp", a.gateway.stamp]); }
  t.mailboxSearch?.messages?.forEach(m => raws.push([`thread ${m.id}`, m.rawHeaders]));
  const blobs: { id: string; v: string; kind: "b" | "bh" | "p"; alg?: string }[] = [];
  for (const [where, raw] of raws) for (const f of fields(raw)) {
    if (!/^(DKIM-Signature|X-Google-DKIM-Signature|ARC-Message-Signature|ARC-Seal)$/i.test(f.name)) continue;
    const b = tag(f.value, "b"), bh = tag(f.value, "bh"), alg = tag(f.value, "a");
    if (b) blobs.push({ id: `${where} ${f.name} b=`, v: b, kind: "b", alg });
    if (bh) blobs.push({ id: `${where} ${f.name} bh=`, v: bh, kind: "bh" });
  }
  for (const d of t.domains) for (const key of d.dkim ?? []) {
    const p = tag(key.record, "p");
    if (p) blobs.push({ id: `${key.selector}._domainkey.${d.domain} p=`, v: p, kind: "p", alg: tag(key.record, "k") });
  }
  const near = (n: number, xs: number[], tol: number) => xs.some(x => Math.abs(n - x) <= tol);
  const sameBody = new Set<string>(); // bh= values already seen in this case: two signatures over one body carry one bh=
  for (const bl of blobs) {
    const L = bl.v.length;
    // An RSA key is a DER SubjectPublicKeyInfo: every RSA-2048 p= starts with the same 44 characters and
    // ends with the exponent 65537 ("IDAQAB"); RSA-1024 shares 36. Those parts are the same in every
    // real key, so the run checks look only at the modulus between them.
    let core = bl.v;
    if (bl.kind === "p" && bl.alg !== "ed25519") {
      const der = L > 300 ? RSA2048_DER : RSA1024_DER;
      if (!bl.v.startsWith(der)) pend("G4", c.id, `${bl.id} does not start with the RSA SubjectPublicKeyInfo prefix ${der}`);
      if (!bl.v.endsWith("IDAQAB")) pend("G4", c.id, `${bl.id} does not end with the exponent 65537 ("IDAQAB")`);
      core = bl.v.replace(der, "").replace(/IDAQAB$/, "");
    }
    if (bl.kind === "bh") {
      if (sameBody.has(bl.v)) continue;
      sameBody.add(bl.v);
    }
    if (bl.kind === "p" && !near(L, bl.alg === "ed25519" ? [44] : [216, 392], 4)) pend("G4", c.id, `${bl.id} is ${L} base64 characters (RSA-2048 about 392, RSA-1024 about 216, Ed25519 44)`);
    // R4 playtest: an RSA-2048 signature is exactly 256 bytes (344 base64 characters with one "=");
    // Ed25519 is 64 bytes (88). Anything else is a hard failure.
    if (bl.kind === "b") {
      const bytes = Buffer.from(bl.v, "base64").length;
      const want = bl.alg?.includes("ed25519") ? 64 : 256;
      if (bytes !== want || L !== (want === 64 ? 88 : 344)) errors.push(`${c.id}: [G4] ${bl.id} decodes to ${bytes} bytes in ${L} characters (RSA-2048: 256 bytes, 344 characters; Ed25519: 64 bytes, 88)`);
    }
    if (bl.kind === "bh" && !near(L, [44, 28], 1)) pend("G4", c.id, `${bl.id} is ${L} base64 characters (SHA-256 body hash is 44)`);
    const seen = new Set<string>();
    for (let i = 0; i + 10 <= core.length; i++) { const g = core.slice(i, i + 10); if (seen.has(g)) { pend("G4", c.id, `${bl.id} repeats the run "${g}" inside itself`); break; } seen.add(g); }
    // A published key belongs to its DNS name: the same brand key in two cases is one record (one WHOIS/DNS block per domain).
    const owner = bl.kind === "p" ? `key ${bl.id}` : `${c.id}: ${bl.id}`;
    for (let i = 0; i + 16 <= core.length; i++) {
      const g = core.slice(i, i + 16);
      const prev = blobOwner.get(g);
      if (prev && prev !== owner && !(prev.startsWith(`${c.id}:`) && bl.kind === "p")) { pend("G4", c.id, `${bl.id} shares the run "${g}" with ${prev}`); break; }
      if (!prev) blobOwner.set(g, owner);
    }
  }

  // G5: an ARC instance is all three headers or none (the raw source and the stamp each on their own).
  for (const [where, raw] of raws) {
    const inst = new Map<string, Set<string>>();
    for (const f of fields(raw)) {
      if (!/^ARC-(Seal|Message-Signature|Authentication-Results)$/i.test(f.name)) continue;
      const i = /\bi=(\d+)/.exec(f.value)?.[1] ?? "?";
      inst.set(i, (inst.get(i) ?? new Set()).add(f.name.toLowerCase()));
    }
    for (const [i, set] of inst) if (set.size !== 3) pend("G5", c.id, `${where}: ARC instance i=${i} has ${[...set].join(", ")} only (all three or none)`);
  }

  // G6: an iPhone thread with an alphanumeric sender ID cannot hold replies.
  if (a.kind === "sms" && a.device === "ios" && /[A-Za-z]/.test(a.sender) && a.messages.some(m => m.from === "me"))
    pend("G6", c.id, `iOS thread with the alphanumeric sender "${a.sender}" holds a reply from the user`);

  // G7: proxy rows.
  const src = a.kind === "web" ? a.source : "";
  for (const r of t.proxyLogs ?? []) {
    if (r.method === "OPTIONS" && !/fetch\(|XMLHttpRequest/.test(src)) pend("G7", c.id, `proxy OPTIONS ${r.url}: a preflight needs fetch() or XMLHttpRequest in the page source`);
    // Wave O: a passed-through TLS connection (CONNECT logged by a tunnel-mode gateway that did not decrypt it) carries no
    // request details, so no user agent; the case's proxySource must say so (G64 checks the mode).
    const passThrough = r.method === "CONNECT" && /passed through/i.test(t.proxySource ?? "");
    if (!r.userAgent && !passThrough) pend("G7", c.id, `proxy row ${r.time} ${r.method} ${r.url} has no user agent`);
  }
  if (t.proxyLogs?.length && !t.proxyTz) pend("G7", c.id, "proxy logs without proxyTz");
  // D8 (R2): a sample of delivery rows says it is a sample.
  if (t.messageTrace && t.mailboxSearch) {
    const subj = a.kind === "email" ? a.subject : undefined;
    const lure = t.mailboxSearch.rows.filter(r => !subj || r.subject === subj).length;
    if (subj && lure < t.messageTrace.delivered && t.mailboxSearch.total !== t.messageTrace.recipients)
      pend("D8", c.id, `mail search shows ${lure} rows of the reported message but the trace counts ${t.messageTrace.recipients}; set mailboxSearch.total`);
  }
  // D9 (R2): request size, Location, Referer and the proxy's decision have their own fields.
  for (const r of t.proxyLogs ?? []) {
    if (/request body|Location:|Referer:|caution/i.test(r.category ?? "")) err(c.id, `[D9] proxy row ${r.time} keeps "${r.category}" in category; use requestBytes, location, referer or action`);
    if (!r.action) pend("D9", c.id, `proxy row ${r.time} ${r.method} ${r.url} has no action (allowed, blocked, warned)`);
    if (r.status >= 300 && r.status < 400 && r.method === "POST" && !r.location) pend("D9", c.id, `proxy row ${r.time} POST ${r.status} has no location`);
  }

  // G8: Let's Encrypt classic profile moved to Generation Y on 2026-05-27.
  for (const d of t.domains) if (d.cert && /let'?s encrypt/i.test(d.cert.issuer) && d.cert.notBefore.slice(0, 10) > "2026-05-27" && !/\b(YR1|YR2|YE1|YE2)\b/.test(d.cert.issuer))
    pend("G8", c.id, `${d.domain}: Let's Encrypt certificate from ${d.cert.notBefore.slice(0, 10)} names "${d.cert.issuer}", not a Gen Y intermediate (YR1, YR2, YE1, YE2)`);

  // G9: a quarantined copy never reached the mailbox store.
  if (a.kind === "email" && a.folder === "Quarantine") {
    const all = a.rawHeaders + "\n" + (a.gateway?.stamp ?? "");
    if (fields(a.rawHeaders).some(f => /^Received$/i.test(f.name) && /\bwith HTTPS\b/.test(f.value))) pend("G9", c.id, "quarantined message carries a mailbox-store hop (with HTTPS)");
    if (/EndToEndLatency/.test(all)) pend("G9", c.id, "quarantined message carries EndToEndLatency");
  }

  // G10: what a proof quotes must be on screen.
  const shipped = JSON.stringify(clientCase(c));
  const bytes = new Set((t.proxyLogs ?? []).flatMap(r => [String(r.bytes ?? ""), String(r.requestBytes ?? "")]));
  const reach = new Set(urlToolEntries(c).map(u => u.url));
  for (const u of t.urls) { u.redirects?.forEach(r => reach.add(r.url)); if (u.finalUrl) reach.add(u.finalUrl); u.httpRequests?.forEach(r => reach.add(r.url)); }
  for (const ind of k.indicators) {
    const proof = ind.proof ?? "";
    for (const m of proof.matchAll(/(\d[\d,]*)\s*(?:bytes|B)\b/g)) { const n = m[1].replace(/,/g, ""); if (!bytes.has(n)) pend("G10", c.id, `${ind.type} proof quotes ${m[0]}, which no proxy row shows`); }
    for (const m of proof.matchAll(/(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])/g)) if (!shipped.includes(m[0])) pend("G10", c.id, `${ind.type} proof quotes ${m[0]}, which the page does not show`);
    for (const m of proof.matchAll(/https?:\/\/[^\s"'),;]+/g)) { const u = m[0].replace(/[.]$/, ""); if (!reach.has(u) && !shipped.includes(u)) pend("G10", c.id, `${ind.type} proof quotes ${u}, which the URLs tool cannot reach`); }
    for (const m of proof.matchAll(/\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|app|co|me|info|biz|xyz|top|online|site|live|link|page|cloud|support|services|help|tv|money|network|post|shop|store|uk|de|nl|eu|fr|se|ie|ch|at|be|pl|cz|lt|lv|ee|fi|dk|no|es|it|pt|il|nz|sg|si|ca|au|za|md|bg|ro|hk)\b/gi))
      if (!shipped.toLowerCase().includes(m[0].toLowerCase())) pend("G10", c.id, `${ind.type} proof quotes ${m[0]}, which the page does not show`);
  }

  // G11: every tools.urls entry can be opened in the URLs tool.
  for (const u of t.urls) if (!reach.has(u.url)) err(c.id, `[G11] tools.urls ${u.url} is not reachable in the URLs tool`);
  // G13 (R2 G3): a URL that is not on the artifact is listed only once the learner opened where it
  // sits (the ticket, a tool's rows, a sandbox report). One with no such place can never be found.
  {
    const { urls: onArtifact, qrs } = collectCase(c);
    for (const u of t.urls) {
      if (onArtifact.some(x => x.url === u.url) || qrs.includes(u.url)) continue;
      if (!urlSources(c, u.url).length) err(c.id, `[G13] tools.urls ${u.url} is not on the artifact, in the ticket or in any tool row, so the learner cannot find it`);
    }
    const closed = urlToolEntries(c, () => false, { tabs: new Set(), ran: new Set() }).map(u => u.url);
    for (const u of closed) if (!onArtifact.some(x => x.url === u) && !urlSources(c, u).includes("ticket")) err(c.id, `[G13] ${u} is listed before any tool is opened`);
  }
}

/**
 * Text of every spot (G14): what the learner sees on it. `targets` keeps only what a spot points
 * at (a link's href, not its text; a header value; a row's URL or sender), so a link whose text
 * shows the genuine domain does not make that domain an indicator.
 */
function spotTexts(c: PhishCase, targets = false): Map<string, string> {
  const m = new Map<string, string>();
  const add = (id: string | undefined, ...xs: unknown[]) => { if (id) m.set(id, ((m.get(id) ?? "") + " " + xs.map(x => typeof x === "string" ? x : JSON.stringify(x ?? "")).join(" ")).toLowerCase()); };
  const inl = (xs: Inline[]) => xs.forEach(i => { if (typeof i !== "string" && i.t === "spot" && !targets) add(i.spot, i.text); if (typeof i !== "string" && i.t === "link") add(i.spot, targets ? "" : i.text, i.href); });
  const blocks = (bs: Block[]) => bs.forEach(b => {
    if (b.t === "p" || b.t === "h" || b.t === "small") inl(b.inl);
    else if (b.t === "list") b.items.forEach(inl);
    else if (b.t === "table") b.rows.forEach(r => r.forEach(inl));
    else if (b.t === "button") add(b.spot, targets ? "" : b.text, b.href);
    else if (b.t === "form") { add(b.spot, b.action); if (!targets) b.fields.forEach(f => add(f.spot, f.label, f.value)); }
    else if (b.t === "popup") { add(b.spot, targets ? "" : b.title); add(b.urlSpot, b.url); blocks(b.body); }
    else if (b.t === "footerlinks") b.links.forEach(l => add(l.spot, targets ? "" : l.text, l.href));
    else if (b.t === "hero") { inl(b.inl); if (b.sub) inl(b.sub); }
    else if (b.t === "qr") add(b.spot, b.payload);
  });
  const a = clientCase(c).artifact;
  if (a.kind === "email") {
    add(a.fromSpot, targets ? "" : a.fromName, a.fromAddress); add(a.replyToSpot, a.replyTo);
    a.headerSpots?.forEach(h => add(h.spot, h.match));
    blocks(a.body);
  } else if (a.kind === "web") { add(a.urlSpot, a.url); blocks(a.body); }
  else { add(a.senderSpot, a.sender); a.messages.forEach(x => inl(x.inl)); }
  const t = c.tools;
  t.proxyLogs?.forEach(r => add(r.spot, r.url));
  t.mailboxSearch?.rows.forEach(r => add(r.spot, r.sender));
  return m;
}
const DOMAIN_LEVEL = new Set(["new_domain", "lookalike_domain", "bad_reputation"]);
const domainRe = (d: string) => new RegExp(`(^|[^a-z0-9-])([a-z0-9-]+\\.)*${d.replace(/[.*+?^${}()|[\]\\-]/g, "\\$&")}(?![a-z0-9-]|\\.[a-z])`);
const HOST_IN_TEXT = /(?:[a-z0-9-]+\.)+[a-z]{2,}/g;

/**
 * G14 (R2 K1): in a malicious case, every spot that shows a domain the key treats as the
 * attacker's (a domain a required action blocks, or the domain on a domain-level indicator's
 * spots) is an indicator spot or a decoy. (A blocked sender address alone does not count: it may be a
 * partner's real, hijacked mailbox, which is not evidence on every row.) A learner who flags the same evidence where it appears again is right.
 */
function checkG14(c: PhishCase, k: PhishKey) {
  if (k.verdict !== "malicious") return;
  const own = registrableDomain((c.org?.domain ?? "").toLowerCase());
  const domains = new Set<string>();
  for (const s of k.actions.required) {
    if (typeof s === "string" || !s.targets) continue;
    if (!["block_sender", "block_url"].includes(s.action)) continue;
    for (const v of s.targets) {
      if (/^https?:\/\//i.test(v)) continue; // an exact URL on a shared host blocks that URL, not the domain
      if (v.includes("@")) continue;
      else if (!/^\d+(\.\d+){3}$/.test(v)) domains.add(registrableDomain(v.toLowerCase()));
    }
  }
  const strict = spotTexts(c, true);
  for (const ind of k.indicators) if (DOMAIN_LEVEL.has(ind.type)) for (const sp of ind.spots) {
    for (const h of strict.get(sp)?.match(HOST_IN_TEXT) ?? []) { const r = registrableDomain(h); if (r !== own && c.tools.domains.some(d => registrableDomain(d.domain.toLowerCase()) === r)) domains.add(r); }
  }
  domains.delete(own);
  if (!domains.size) return;
  const keyed = new Set([...k.indicators.flatMap(i => i.spots), ...(k.decoys ?? []).map(d => d.spot)]);
  const decoy = new Set((k.decoys ?? []).map(d => d.spot));
  for (const [spot, text] of strict) {
    for (const d of domains) {
      if (!domainRe(d).test(text)) continue;
      if (!keyed.has(spot)) pend("G14", c.id, `spot ${spot} shows ${d}, which the key treats as the attacker's domain, but lists it as neither an indicator spot nor a decoy`);
      // Every domain-level indicator about this domain lists every spot that shows it.
      if (decoy.has(spot)) continue;
      for (const ind of k.indicators) {
        if (!DOMAIN_LEVEL.has(ind.type) || ind.spots.includes(spot)) continue;
        if (ind.spots.some(sp => domainRe(d).test(strict.get(sp) ?? ""))) pend("G14", c.id, `${ind.type} is about ${d}, which spot ${spot} also shows, but ${spot} is not one of its spots`);
      }
    }
  }
}

/** W2-1: the gateway, its stamp, and the planted expert trap. */
function checkGateway(c: PhishCase, k: PhishKey) {
  const a = c.artifact;
  if (a.kind !== "email") return;
  if (a.stampView) err(c.id, "stampView is set by clientCase(), never authored");
  const g = a.gateway;
  if (!g) { pend("W2-1", c.id, "email case without artifact.gateway (mxHop, authservId, stamp)"); }
  else {
    const hops = fields(a.rawHeaders).filter(f => /^Received$/i.test(f.name) && f.value.includes(g.mxHop));
    if (hops.length !== 1) err(c.id, `[W2-1] gateway.mxHop "${g.mxHop}" matches ${hops.length} Received headers (needs exactly one)`);
    if (g.stamp) {
      const sf = fields(g.stamp);
      for (const f of sf) if (!/^(Authentication-Results|Received-SPF|ARC-Seal|ARC-Message-Signature|ARC-Authentication-Results)$/i.test(f.name)) err(c.id, `[W2-1] the stamp holds ${f.name}; only Authentication-Results, Received-SPF and one ARC set belong there`);
      const ar = sf.find(f => /^Authentication-Results$/i.test(f.name));
      if (!ar) err(c.id, "[W2-1] the stamp has no Authentication-Results");
      else {
        if (g.authservId && !ar.value.trim().toLowerCase().startsWith(g.authservId.toLowerCase())) err(c.id, `[W2-1] the stamp's Authentication-Results does not start with our authserv-id ${g.authservId}`);
        const au = k.auth;
        if (au) {
          const res = (m: string) => new RegExp(`\\b${m}=(\\w+)`, "i").exec(ar.value)?.[1]?.toLowerCase();
          const spf = res("spf"), dkim = res("dkim"), dmarc = res("dmarc");
          if (spf && (spf === "pass") !== au.spfAuthorizes) err(c.id, `[W2-1] stamp spf=${spf} but the worksheet key says spfAuthorizes=${au.spfAuthorizes}`);
          if (dkim && (dkim === "pass") !== (au.dkimValid && au.dkimDomain !== "none")) err(c.id, `[W2-1] stamp dkim=${dkim} but the worksheet key says dkimValid=${au.dkimValid}`);
          const want = au.dmarcResult === "none" ? ["none", "bestguesspass"] : [au.dmarcResult];
          if (dmarc && !want.includes(dmarc)) err(c.id, `[W2-1] stamp dmarc=${dmarc} but the worksheet key says ${au.dmarcResult}`);
          const from = /header\.from=([^\s;]+)/i.exec(ar.value)?.[1]?.toLowerCase();
          if (from && from !== au.fromDomain.toLowerCase()) err(c.id, `[W2-1] stamp header.from=${from} is not the From domain ${au.fromDomain}`);
          const mf = /smtp\.mailfrom=([^\s;]+)/i.exec(ar.value)?.[1]?.toLowerCase().replace(/.*@/, "");
          if (mf && mf !== au.envelopeDomain.toLowerCase()) err(c.id, `[W2-1] stamp smtp.mailfrom=${mf} is not the envelope domain ${au.envelopeDomain}`);
          const hd = /header\.d=([^\s;]+)/i.exec(ar.value)?.[1]?.toLowerCase();
          if (hd && au.dkimDomain !== "none" && hd !== au.dkimDomain.toLowerCase()) err(c.id, `[W2-1] stamp header.d=${hd} is not the DKIM d= ${au.dkimDomain}`);
        }
      }
    } else pend("W2-1", c.id, "email case without gateway.stamp (R3: the stamp is shown at every level)");
  }
  // The planted trap: every Authentication-Results / Received-SPF in the raw source (expert only).
  const mx = g ? fieldStart(a.rawHeaders, "Received", g.mxHop) : -1;
  for (const f of fields(a.rawHeaders)) {
    if (!/^(Authentication-Results|Received-SPF)$/i.test(f.name)) continue;
    if (c.level !== "expert") continue; // already failed above
    if (!g) { err(c.id, `[W2-7] planted ${f.name} needs artifact.gateway.mxHop to prove it sits below our MX`); continue; }
    if (f.line < mx) err(c.id, `[W2-7] ${f.name} sits above our MX hop: that is where OUR stamp goes, not a planted one`);
    const id = /^\s*([^\s;]+)/.exec(f.value)?.[1] ?? "";
    if (/^Authentication-Results$/i.test(f.name) && (!id || id.includes("=") || (g.authservId && id.toLowerCase() === g.authservId.toLowerCase())))
      err(c.id, `[W2-7] the planted Authentication-Results must carry another authserv-id than ours (found "${id}")`);
    const spots = (a.headerSpots ?? []).filter(h => h.header.toLowerCase() === f.name.toLowerCase() && f.value.includes(h.match.trim())).map(h => h.spot);
    const keyed = spots.some(sp => k.indicators.some(i => i.spots.includes(sp)) || (k.decoys ?? []).some(d => d.spot === sp));
    if (!keyed) err(c.id, `[W2-7] the planted ${f.name} has no header spot that the key explains (indicator forged_auth_stamp or a decoy)`);
  }
  // ARC-Authentication-Results in the raw source belongs to an upstream forwarder's complete set (G5).
}

/** R3: "Verify signatures" output matches the raw source and the worksheet key. */
function checkVerify(c: PhishCase, k: PhishKey) {
  const a = c.artifact;
  const msgs: { where: string; raw: string; authored?: import("../src/lib/phishing/types").SigVerify[]; stamp?: string }[] = [];
  if (a.kind === "email") msgs.push({ where: "message", raw: a.rawHeaders, authored: a.verify, stamp: a.gateway?.stamp });
  for (const m of c.tools.mailboxSearch?.messages ?? []) msgs.push({ where: `earlier message ${m.id}`, raw: m.rawHeaders, authored: m.verify, stamp: authResultsOnly(m.rawHeaders) });
  for (const m of msgs) {
    const sigs = fields(m.raw).filter(f => /^DKIM-Signature$/i.test(f.name)).map(f => ({ d: (tag(f.value, "d") ?? "").toLowerCase(), s: (tag(f.value, "s") ?? "").toLowerCase() }));
    const rep = verifyReport(m.raw, c.tools.domains, m.authored, m.stamp);
    for (const e of m.authored ?? []) {
      const inRaw = fields(m.raw).some(f => f.name.toLowerCase() === e.header.toLowerCase() && (tag(f.value, "d") ?? "").toLowerCase() === e.d.toLowerCase() && (tag(f.value, "s") ?? "").toLowerCase() === e.s.toLowerCase());
      if (!inRaw) err(c.id, `[V1] ${m.where}: verify entry ${e.header} d=${e.d} s=${e.s} has no such header in the source`);
      const t = e.lines.join(" ");
      const g = t.replace(/'[^']*'/g, "").match(G2_WORDS);
      if (g) err(c.id, `[V1] ${m.where}: verify lines judge ("${g[0]}")`);
    }
    if (m.authored?.length) for (const sg of sigs) if (!m.authored.some(e => e.header === "DKIM-Signature" && e.d === sg.d && e.s === sg.s)) err(c.id, `[V1] ${m.where}: authored verify output misses DKIM-Signature d=${sg.d} s=${sg.s}`);
    if (m.where === "message" && k.auth && k.auth.dkimDomain !== "none") {
      const e = rep.find(x => x.header === "DKIM-Signature" && x.d === k.auth!.dkimDomain.toLowerCase());
      if (!e) err(c.id, `[V1] no verify entry for the worksheet's DKIM d=${k.auth.dkimDomain}`);
      else if ((e.result === "pass") !== k.auth.dkimValid) err(c.id, `[V1] verify says ${e.result} for d=${e.d} but the worksheet key says dkimValid=${k.auth.dkimValid}`);
    }
  }
}

/** W2-4 and W2-5: actions by channel and target, scope. */
function checkActionsScope(c: PhishCase, k: PhishKey) {
  const deep = c.level === "advanced" || c.level === "expert";
  const shipped = clientCase(c);
  const tc = targetCandidates(shipped);
  for (const s of k.actions.required) {
    const id = specAction(s);
    if (!RESPONSE_ACTIONS[id]) continue;
    if (!actionOffered(id, c.channel)) err(c.id, `[W2-4] required action ${id} is not offered for ${c.channel} cases`);
    if (typeof s === "string") continue;
    if (!deep && (s.targets?.length || s.wrongTargets?.length)) err(c.id, `[W2-4] ${id} has targets, but targets are asked only at advanced and expert`);
    const kinds = actionTargets(id);
    if ((s.targets?.length || s.wrongTargets?.length) && !kinds.length) err(c.id, `[W2-4] ${id} takes no target`);
    const pool = kinds.flatMap(kd => tc[kd].map(x => ({ kd, x })));
    for (const v of [...(s.targets ?? []), ...(s.wrongTargets ?? [])]) if (!pool.some(({ kd, x }) => kd === "account" ? sameAccount(x, v) : normTarget(x) === normTarget(v))) err(c.id, `[W2-4] ${id} target "${v}" is not among the ${kinds.join("/")} candidates the page offers`);
  }
  for (const w of k.actions.wrong) if (RESPONSE_ACTIONS[w] && !actionOffered(w, c.channel)) pend("W2-4", c.id, `wrong action ${w} is not offered for ${c.channel} cases (drop it from the key)`);
  // R3: beginners see a shorter, grouped list; every action their key grades must be in it.
  if (c.level === "beginner") {
    const short = new Set(BEGINNER_ACTIONS.flatMap(g => g.actions));
    for (const x of k.actions.required.map(specAction)) if (!short.has(x)) err(c.id, `[G9] beginner key requires ${x}, which the beginner action list does not offer`);
  }
  if (k.scope) {
    if (!deep && c.level !== "intermediate") err(c.id, "[W2-5] scope is asked only at intermediate (accounts only), advanced and expert");
    if (c.level === "intermediate" && (k.scope.recipients.length || k.scope.hosts.length)) err(c.id, "[G46] an intermediate scope holds accounts only");
    const sc = scopeCandidates(shipped);
    for (const kind of ["recipients", "accounts", "hosts"] as const) for (const v of [...k.scope[kind], ...(k.scope.optional?.[kind] ?? [])]) {
      if (!sc[kind].some(x => kind === "accounts" ? sameAccount(x, v) : normTarget(x) === normTarget(v))) err(c.id, `[W2-5] scope ${kind} "${v}" is not a row value the page offers`);
    }
  } else if (c.level === "intermediate" && scopeOptionsAt(shipped).accounts.length) pend("G46", c.id, "intermediate case whose rows name accounts: the page shows the light scope step, so the key needs scope.accounts (empty when none)");
  else if (deep && k.verdict === "malicious") pend("W2-5", c.id, "advanced or expert malicious case without key.scope");
  else if (deep) pend("W2-5", c.id, "advanced or expert case without key.scope (an empty scope proves nothing else was touched)");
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
    for (const a of [...k.actions.required.map(specAction), ...k.actions.wrong]) if (!RESPONSE_ACTIONS[a]) err(c.id, `unknown action ${a}`);
    if (k.actions.required.some(a => k.actions.wrong.includes(specAction(a)))) err(c.id, "an action is both required and wrong");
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
      const replyToKeyed = (a.headerSpots ?? []).some(hs => /^Reply-To$/i.test(hs.header) && k.indicators.some(i => i.spots.includes(hs.spot)));
      if (!a.replyTo && h.get("Reply-To") && !replyToKeyed && !(h.get("Reply-To") ?? "").toLowerCase().includes(a.fromAddress.toLowerCase())) warns.push(`${c.id}: raw headers carry a Reply-To the message view does not show`);
      for (const att of a.attachments ?? []) {
        if (!/^[0-9a-f]{64}$/.test(att.sha256)) err(c.id, `${att.name}: SHA-256 is not 64 lowercase hex`);
        if (hashes.has(att.sha256)) err(c.id, `${att.name}: hash reused from ${hashes.get(att.sha256)}`);
        hashes.set(att.sha256, c.id);
      }
    }
    // Tal 2026-12-08: no handed-over verdicts. Raw headers carry no stamps; the sandbox report
    // carries no verdict; the worksheet key agrees with the headers and DNS.
    if (a.kind === "email") {
      // W2-1: our gateway's stamp lives in artifact.gateway.stamp; an Authentication-Results or
      // Received-SPF in the raw source is only allowed as the expert trap (checked in checkGateway).
      for (const hdr of ["Authentication-Results", "Received-SPF"]) {
        if (new RegExp(`^${hdr}:`, "im").test(a.rawHeaders) && c.level !== "expert") err(c.id, `raw headers contain ${hdr}: our gateway's stamp belongs in artifact.gateway.stamp; a planted one is an expert trap only`);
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
    "France": "FR", "Poland": "PL", "Austria": "AT", "Belgium": "BE", "Spain": "ES", "Italy": "IT", "Czechia": "CZ", "Finland": "FI", "Estonia": "EE", "Portugal": "PT", "Canada": "CA", "Australia": "AU", "New Zealand": "NZ", "Singapore": "SG", "Slovenia": "SI", "South Africa": "ZA",
  };
  const asnOrgs = new Map<string, Map<string, string>>(); // AS number -> org text -> first case
  const orgAsns = new Map<string, Map<string, string>>(); // org name -> AS number -> first case
  const domainBlocks = new Map<string, { json: string; id: string }>();
  const banners = new Map<string, { text: string; id: string }>();
  const orgCase = new Map<string, string>();
  const orgDomainCase = new Map<string, string>();
  const esc = (x: string) => x.replace(/[.*+?^${}()|[\]\\-]/g, "\\$&");
  const word = (x: string) => new RegExp(`(^|[^A-Za-z0-9.@-])${esc(x)}(?![A-Za-z0-9]|[.-][A-Za-z0-9])`, "i");
  const platformWords: { re: RegExp; what: string; company: string }[] = [];
  for (const [id, as] of Object.entries(COMPANY_ASSETS)) {
    const prof = COMPANY_PROFILES.find(p => p.id === id);
    const add = (x: string | undefined, what: string) => { if (x && x.length >= 4) platformWords.push({ re: word(x), what: `${what} "${x}"`, company: id }); };
    add(id, "the id"); add(prof?.name, "the name"); add(prof?.name?.split(/\s+/)[0], "the name"); add(as.domain, "the domain"); add(as.netbios, "the NetBIOS realm");
    add(as.office?.ip, "the office address"); add(as.dc, "the domain controller"); add(as.fileServer, "the file server");
    for (const h of [...as.hosts, ...(as.infra ?? [])]) add(h, "the host");
    for (const u of as.roster) add(u.name, "the roster user");
  }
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

    // Nothing from the platform company worlds (Tal 2026-12-11): no name, id, domain, NetBIOS realm,
    // office address, host, server or roster user of NexaCorp, QuantumBank, MedCore, RocketStack,
    // GlobalLogis (or any other company in COMPANY_ASSETS) in a case or its key.
    const caseAndKey = caseText + (k ? JSON.stringify(k) : "");
    for (const w of platformWords) if (w.re.test(caseAndKey)) err(c.id, `uses ${w.what} of the platform company ${w.company}`);

    // Benign spots at least as many as indicator spots (CASE-DESIGN section 1), so the spot count gives nothing away.
    if (k) {
      // Every tool row is a spot (withRowSpots), so a row that is evidence looks like any other row:
      // only the spans an author placed on the artifact can give the answer away. Count those
      // indicator spans against every non-indicator spot the learner can click (artifact and rows).
      const rowSpots = new Set<string>([...(c.tools.proxyLogs ?? []), ...(c.tools.signInLog?.rows ?? []), ...(c.tools.endpointEvents?.rows ?? []), ...(c.tools.mailboxSearch?.rows ?? []), ...(c.tools.businessRecords ?? []), ...(c.tools.auditLogs?.flatMap(l => l.rows) ?? [])].map(r => r.spot ?? ""));
      const all = [...spotsOf(c).keys()];
      const ind = new Set(k.indicators.flatMap(i => i.spots).filter(sp => !rowSpots.has(sp)));
      const allInd = new Set(k.indicators.flatMap(i => i.spots));
      const benign = all.filter(sp => !allInd.has(sp)).length;
      if (benign < ind.size) pend("SPOTS", c.id, `${ind.size} indicator spots on the artifact but only ${benign} benign spots in all`);
    }

    // The organisation (Wave 3): every field filled, one organisation per case, its domain in the case.
    const o = c.org;
    if (!o || !o.name || !o.sector || !o.country || !o.size || !o.mailPlatform || !o.domain) err(c.id, "org needs name, sector, country, size, mailPlatform and domain");
    else {
      const prevOrg = orgCase.get(o.name.toLowerCase());
      if (prevOrg) err(c.id, `organisation ${o.name} is already the setting of ${prevOrg} (one organisation per case)`);
      else orgCase.set(o.name.toLowerCase(), c.id);
      const prevDom = orgDomainCase.get(o.domain.toLowerCase());
      if (prevDom) err(c.id, `organisation domain ${o.domain} is already used by ${prevDom}`);
      else orgDomainCase.set(o.domain.toLowerCase(), c.id);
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
      // One external-sender banner per organisation, word for word, and it names the organisation.
      for (const b of a.clientBanners ?? []) {
        if (!/\boutside\b/i.test(b.text)) continue;
        if (o?.name && !b.text.includes(o.name)) err(c.id, `external banner does not name the organisation ${o.name}: "${b.text}"`);
        const prev = banners.get(o?.name ?? c.id);
        if (!prev) banners.set(o?.name ?? c.id, { text: b.text, id: c.id });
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

    // Phone numbers come only from ranges reserved for drama and fiction (review O4):
    // UK Ofcom drama ranges; Germany (Bundesnetzagentur drama blocks); Sweden (PTS fiction series); France (ARCEP); Ireland (ComReg).
    const FICTION = [
      /^447700900\d{3}$/, /^442079460\d{3}$/, /^441632960\d{3}$/, /^44(113|114|115|116|117|118|121|131|141|151|161)4960\d{3}$/,
      /^441914980\d{3}$/, /^442890180\d{3}$/, /^442920180\d{3}$/, /^443069990\d{3}$/, /^448081570\d{3}$/, /^449098790\d{3}$/,
      /^493023125\d{3}$/, /^496990009\d{3}$/, /^494066969\d{3}$/, /^492214710\d{3}$/, /^498999998\d{3}$/,
      /^467017406(0[5-9]|[1-9]\d)$/, /^46313900[6]\d{2}$/, /^46406280[4]\d{2}$/, /^468465004\d{2}$/, /^46980319[2]\d{2}$/,
      /^33(199|261|353|465|536|639)\d{6}$/, /^3532091\d{5}$/, /^353890110\d{3}$/,
    ];
    for (const m of (caseText + (k ? JSON.stringify(k) : "")).matchAll(/(?<![\w.-])\+\d[\d ]{6,}\d/g)) { // not a "+tag" inside a mail address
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

  // Playtest 2026-12-11 checks (G2 to G11) and the Wave 2 model (W2-1, W2-4, W2-5).
  const ipSeen = new Map<string, { asn: string; country: string; id: string }>();
  for (const c of PHISH_CASES) {
    const k = keyById.get(c.id);
    if (!k) continue;
    checkG(c, k, ipSeen);
    checkGateway(c, k);
    checkActionsScope(c, k);
    checkG14(c, k);
    // G15, G17, G18, G19 (playtest round 2): time zones, weekdays, sending-software clocks, click after delivery.
    checkTimeRealism(c, k, (code, id, m) => err(id, `[${code}] ${m}`));
    // W2-2: tool rows say their time zone; signInLog and endpointEvents name their source.
    for (const [n, x] of [["signInLog", c.tools.signInLog], ["endpointEvents", c.tools.endpointEvents], ["mailboxSearch", c.tools.mailboxSearch]] as const)
      if (x && !x.tz) err(c.id, `[W2-2] ${n} has no time zone`);
    for (const l of c.tools.auditLogs ?? []) { if (!l.tz) err(c.id, `[W2-2] audit log ${l.source} has no time zone`); if (!l.rows.length && !l.note) err(c.id, `[W2-2] audit log ${l.source} has no rows and no note saying what the search returned`); }
    for (const r of c.tools.mailboxSearch?.rows ?? []) if (r.open && !c.tools.mailboxSearch?.messages?.some(m => m.id === r.open)) err(c.id, `[W2-2] mail search row opens a missing message ${r.open}`);
    // The shipped case never carries the gateway object or a hidden stamp.
    const sa = clientCase(c).artifact;
    if (sa.kind === "email" && "gateway" in sa) err(c.id, "clientCase ships artifact.gateway");
    const st = c.artifact.kind === "email" ? c.artifact.gateway?.stamp : undefined;
    if (st && stampShownAt(c.level) && !JSON.stringify(clientCase(c)).includes(JSON.stringify(st.split("\n")[0]).slice(1, -1))) err(c.id, "[W2-1] the gateway stamp does not ship with the case (R3: shown at every level)");
    // D6 (R3): an earlier message in mail search carries our gateway's stamp like any delivered message.
    // Exception (2026-12-12): a reply our own user sent (opened from a "Sent" row) is outbound mail, and
    // outbound mail carries no inbound Authentication-Results, so it opens without a stamp. It must then
    // come from the organisation's own domain (D6b).
    for (const m of c.tools.mailboxSearch?.messages ?? []) {
      const sentRow = c.tools.mailboxSearch?.rows.find(r => r.open === m.id && /^Sent\b/i.test(r.status));
      if (sentRow) {
        const dom = (/@([A-Za-z0-9.-]+)/.exec(m.from)?.[1] ?? "").toLowerCase();
        if (!c.org?.domain || (dom !== c.org.domain.toLowerCase() && !dom.endsWith(`.${c.org.domain.toLowerCase()}`))) err(c.id, `[D6b] sent message ${m.id} is not from the organisation's domain (${dom || "no address"})`);
        continue;
      }
      if (!/^Authentication-Results:/im.test(m.rawHeaders)) err(c.id, `[D6] earlier message ${m.id} has no Authentication-Results (our stamp)`);
    }
    // D10 (2026-12-12): a user who replied to the sender (user_replied on a mail search row) is an affected
    // account, so a key with a scope lists that user in scope.accounts.
    if (k.scope) for (const ind of k.indicators.filter(i => i.type === "user_replied")) for (const sp of ind.spots) {
      const row = c.tools.mailboxSearch?.rows.find(r => r.spot === sp);
      if (row && !k.scope.accounts.some(a => sameAccount(a, row.sender))) err(c.id, `[D10] ${row.sender} replied (user_replied on ${sp}) but is not in scope.accounts`);
    }
    // R3 level rule (levelRule.ts): the deciding indicator needs a tool at intermediate and above.
    if (c.id !== PHISH_TUTORIAL_ID) for (const p of levelRuleProblems(c, k)) pend(p.code, c.id, p.msg);
    // R3 signature check output agrees with the raw headers.
    checkVerify(c, k);
    // Playtest round 3 (G7b, G16b, G20 to G24).
    checkR3(c, k, pend);
    // Round 4 (path A): follow-up findings (F1 to F6).
    checkR4(c, k, pend);
    checkWaveA(c, k, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
    checkWaveC(c, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
    checkR5(c, k, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
    checkR5Choices(c, k, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
    checkR5Headers(c, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
    checkR6(c, k, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
    checkR7(c, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
    checkWaveK(c, k, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
    // Round 8 playtest, waves M and N.
    checkR9Browsers(c, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
    checkR9Terms(c, k, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
    checkR9Eop(c, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
    checkR9Formats(c, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
    checkR9Dns(c, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
    checkR9People(c, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
    checkR9PhoneLogs(c, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
    // Round 9 playtest, wave O.
    checkR11Hosts(c, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
    checkR11Bytes(c, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
    checkR11ProxyMode(c, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
    checkR11Directory(c, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
    // Wave P (Tal 2026-12-14): every case needs a tool to decide, at every level.
    // The practice case (how-it-works, hidden and unscored) teaches the page's mechanics and is filmed as it is;
    // it is exempt until its film is re-recorded (an open decision for Tal, CASE-DESIGN 22).
    if (c.id !== PHISH_TUTORIAL_ID) {
      checkPToolDecides(c, k, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
      checkPArtifact(c, k, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
    }
  }
  // Round 6: base rate of expert cases and the play pack order.
  checkR6Set(LISTED_CASES, keys, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
  checkR6Pack((code, id, m) => errors.push(`${id}: [${code}] ${m}`));
  // Round 7: every level offers every channel and a non-malicious case; advanced and expert at least 40% non-malicious.
  checkR7Set(LISTED_CASES, keys, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
  // Waves K and L: attacker browser strings are not shared between cases (G53).
  checkWaveKSet(LISTED_CASES, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
  checkR6Sources((code, id, m) => errors.push(`${id}: [${code}] ${m}`));
  // Round 8: no verdict in a comment or identifier of a shipped case file (G55).
  checkR8Sources(join(__dirname, "../src/lib/phishing/cases"), (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
  checkR6Glossary((code, id, m) => errors.push(`${id}: [${code}] ${m}`));
  // Round 9: declared look twins stay indistinguishable on the first screen (G63).
  checkR10Twins(LISTED_CASES, keyById, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
  // Wave P: level mix and a neutral ticket (G71, G72).
  checkPLevelMix(LISTED_CASES, keys, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
  checkPTicket(PHISH_CASES, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
  // Wave Q/S: no engine verdict labels (G80, which replaced G73) and tool data carries no verdict words (G74). The practice case is exempt.
  checkQLabels(LISTED_CASES, keys, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
  checkQToolWords(LISTED_CASES, keys, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
  for (const c of LISTED_CASES) { const k = keyById.get(c.id); if (k) checkR11Scope(c, k, (code, id, m) => errors.push(`${id}: [${code}] ${m}`)); }
  // Wave R: help pages, Records and earlier mail describe, they do not rule (G75).
  checkRRuleLines(LISTED_CASES, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
  checkRArcAtBeginner(LISTED_CASES, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
  checkRRecordShape(LISTED_CASES, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
  checkRFormHidden(LISTED_CASES, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
  // Wave S: the domain-versus-footer pattern never decides (G79), no engine verdict labels (G80, in phish-gate-q),
  // lookup and proxy categories agree (G81), a lookup shows its own name's certificate (G82), the first-contact tip
  // never decides (G83).
  checkSFooterPattern(LISTED_CASES, keys, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
  checkSCategories(LISTED_CASES, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
  checkSCertName(LISTED_CASES, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
  checkSFirstContact(LISTED_CASES, keys, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
  checkSExamples(LISTED_CASES, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
  checkSGlossary(LISTED_CASES, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));
  checkSSafeLinks(LISTED_CASES, (code, id, m) => errors.push(`${id}: [${code}] ${m}`));

  // G12 (Wave 3, Tal 2026-12-09 and 2026-12-11): every invented domain was checked at a registry
  // before use. research/phishing/domain-checks.json holds one record per registrable domain:
  // { domain, role: "org" | "brand" | "attacker" | "third-party" | "real-service", checkedOn, method, result }.
  // result: "unregistered" (required for org and attacker domains), "registered-no-site" (allowed for
  // brand and third-party), "real-service" (a real provider shown as data, e.g. a mail host).
  // Parallel authoring rounds may record their checks in domain-checks-<round>.json next to it; all are read.
  const regDir = join(__dirname, "../research/phishing");
  let registry: Map<string, { role: string; result: string; checkedOn: string }> | null = null;
  try {
    registry = new Map();
    for (const f of readdirSync(regDir).filter(f => /^domain-checks(-[\w-]+)?\.json$/.test(f))) {
      const j = JSON.parse(readFileSync(join(regDir, f), "utf8")) as { checked: { domain: string; role: string; result: string; checkedOn: string }[] };
      for (const x of j.checked) registry.set(x.domain.toLowerCase(), x);
    }
    if (!registry.size) registry = null;
  } catch { registry = null; }
  const RESERVED = /(^|\.)(example|test|invalid|localhost)$|\.example\.(com|net|org)$/;
  for (const c of PHISH_CASES) {
    const doms = new Set<string>();
    const addHost = (h?: string) => { if (!h) return; const r = registrableDomain(h.toLowerCase()); if (r && !RESERVED.test(r) && /\./.test(r) && !/^\d+(\.\d+){3}$/.test(r)) doms.add(r); };
    c.tools.domains.forEach(d => addHost(d.domain));
    urlToolEntries(c).forEach(u => addHost(parseUrl(u.url)?.host));
    if (c.org) addHost(c.org.domain);
    const a = c.artifact;
    if (a.kind === "email") [a.fromAddress, a.replyTo, a.to, a.cc].forEach(x => (x?.match(/@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/g) ?? []).forEach(m => addHost(m.slice(1))));
    for (const d of doms) {
      const rec = registry?.get(d);
      if (!rec) { pend("G12", c.id, `${d}: no registry check recorded in research/phishing/domain-checks.json`); continue; }
      if ((rec.role === "org" || rec.role === "attacker") && rec.result !== "unregistered") err(c.id, `[G12] ${d} is an ${rec.role} domain but the registry check says ${rec.result}`);
      if (!["unregistered", "registered-no-site", "real-service"].includes(rec.result)) err(c.id, `[G12] ${d}: registry result "${rec.result}" is not allowed`);
    }
  }

  for (const k of keys) if (!PHISH_CASES.some(c => c.id === k.id)) err(k.id, "key without a registered case");
  // T1 (2026-12-12): the practice case is never listed, and nothing listed shares its id.
  if (PHISH_TUTORIAL.id !== PHISH_TUTORIAL_ID) err(PHISH_TUTORIAL.id, `[T1] the practice case id is not ${PHISH_TUTORIAL_ID}`);
  if (LISTED_CASES.some(c => c.id === PHISH_TUTORIAL_ID)) err(PHISH_TUTORIAL_ID, "[T1] the practice case is in the listed cases");

  // The client bundle must never import the keys.
  const casesDir = join(__dirname, "../src/lib/phishing/cases");
  for (const f of readdirSync(casesDir)) {
    const s = readFileSync(join(casesDir, f), "utf8");
    if (/from\s+["'][^"']*keys/.test(s)) err(f, "a case file imports from keys/");
  }
  const keysIndex = readFileSync(join(keyDir, "index.ts"), "utf8");
  if (!keysIndex.includes('import "server-only"')) errors.push("keys/index.ts must import \"server-only\"");

  for (const w of warns) console.log(`warn  ${w}`);
  for (const p of pending) console.log(`PENDING  ${p}`);
  for (const e of errors) console.log(`FAIL  ${e}`);
  if (pending.length) {
    const by = new Map<string, number>();
    for (const p of pending) { const code = /\[([A-Z0-9-]+)\]/.exec(p)?.[1] ?? "?"; by.set(code, (by.get(code) ?? 0) + 1); }
    console.log(`\nPENDING for Wave 3/4 (not blocking; PHISH_GATE_STRICT=1 makes them FAIL): ${[...by].map(([k, n]) => `${k} ${n}`).join(", ")}`);
  }
  console.log(errors.length ? `\n${errors.length} blocking problem(s) in ${PHISH_CASES.length} cases.` : `\nPASS: ${PHISH_CASES.length} cases, ${keys.length} keys.`);
  process.exit(errors.length ? 1 : 0);
})();
