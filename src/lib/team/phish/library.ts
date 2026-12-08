/**
 * Reported-message library for the Tier-3 phishing-report window (Tal, 2026-12-06):
 * "users report phishing, the analyst sees their mail as they received it, investigates the header,
 * the visual and the domain, and decides".
 *
 * SERVER ONLY: this module holds the answers. Client components import ./public instead.
 *
 * Every sample is the full message a user reported with the "Report phishing" button: the body as the
 * mail client shows it (structured blocks, rendered by React, never raw HTML), the links (wrapped by
 * Safe Links, as Defender for Office 365 rewrites them), the attachments and the raw Internet headers as
 * Exchange Online stamps them. What an analyst has to go and get is kept apart, in `investigation`:
 * WHOIS and DNS of each domain (SPF, DMARC, DKIM keys, resolved includes), the message trace, who clicked
 * (proxy and sign-in logs) and raw sandbox reports for links and files. Real attacks and look-alikes that
 * are fine sit side by side, and every sample varies by seed (domains, lures, amounts, who clicked).
 *
 * Evidence upgrade (Tal, 2026-12-08), by difficulty:
 *  - every level: the analyst fills an authentication worksheet from the raw headers and DNS (no parsed
 *    summary, no pills, no sandbox verdict) and cites the identifiers behind the verdict; without them a
 *    right verdict is a guess;
 *  - medium and up: look-alikes both ways (an attacker domain that passes SPF, DKIM and DMARC; a legitimate
 *    newsletter that fails SPF for an honest reason and still passes DMARC through aligned DKIM);
 *  - hard: a phishing kit that cloaks, so the sandbox reaches a harmless page while the proxy log of the
 *    user who clicked shows another final domain and a form post.
 * Headers, DNS, WHOIS and authentication results agree: authFacts() re-derives SPF and DMARC from the DNS
 * records and the tests hold the Authentication-Results header to it.
 *
 * All addresses are documentation ranges (RFC 5737) and all outside domains are invented; brands in the
 * lures are named as text only (no logos), the platform's own design draws them.
 */
import { COMPANY_ASSETS, COMPANY_PROFILES } from "@/lib/sim/companyProfilesMeta";
import { nameFromLogin } from "@/lib/logs/native/sources/_identity-common";
import {
  FAILED_LABEL, WS_FIELDS, hostOf, registrable,
  type Click, type DomainFacts, type EvidenceRef, type EvidenceStatus, type FailedControl, type Lookup, type MailAttachment, type PhishSample, type PhishVerdict,
  type ProxyRow, type ResponseAction, type SandboxReport, type StepKey, type Worksheet, type WorksheetRow,
} from "./public";

export * from "./public";

// ── deterministic helpers ────────────────────────────────────────────────────

function fnv(s: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
  return h >>> 0;
}
function hex(seed: string, n: number): string {
  let out = "", i = 0;
  while (out.length < n) out += fnv(`${seed}:${i++}`).toString(16).padStart(8, "0");
  return out.slice(0, n);
}
function b64ish(seed: string, n: number): string {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  let out = "";
  for (let i = 0; i < n; i++) out += A[fnv(`${seed}#${i}`) % A.length];
  return out;
}
/** mulberry32 */
function rng(seed: string) {
  let a = fnv(seed);
  const next = () => { a = (a + 0x6d2b79f5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
  return { next, int: (lo: number, hi: number) => lo + Math.floor(next() * (hi - lo + 1)), pick: <T,>(xs: readonly T[]): T => xs[Math.floor(next() * xs.length)] };
}
type Rng = ReturnType<typeof rng>;
const rfc2822 = (d: Date) => d.toUTCString().replace("GMT", "+0000");
const addSec = (d: Date, s: number) => new Date(d.getTime() + s * 1000);
const daysBefore = (d: Date, days: number) => new Date(d.getTime() - days * 86_400_000).toISOString().slice(0, 10);
const plusMin = (iso: string, m: number) => new Date(Date.parse(iso) + m * 60_000).toISOString();
const plusSec = (iso: string, s: number) => new Date(Date.parse(iso) + s * 1000).toISOString();
/** A DKIM public key as published in DNS (not a real key). */
const dkimKey = (seed: string) => `v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA${b64ish(seed + "dk", 72)}IDAQAB`;

interface User { login: string; email: string; name: string; title: string }
interface World { id: string; domain: string; org: string; short: string; users: User[]; officeIp: string; base: Date; tenant: string }

function worldOf(companyId: string, base: Date): World {
  const a = COMPANY_ASSETS[companyId] ?? COMPANY_ASSETS.nexacorp;
  const p = COMPANY_PROFILES.find(x => x.id === companyId) ?? COMPANY_PROFILES[0];
  const users = a.roster.map(r => ({ login: r.name, email: `${r.name}@${a.domain}`, name: nameFromLogin(r.name).replace(/^([A-Z]) /, "$1. "), title: r.title }));
  const t = hex(companyId + "tenant", 32);
  return { id: companyId, domain: a.domain, org: p.name, short: p.name.split(/\s+/)[0], users, officeIp: a.office?.ip ?? "192.0.2.10", base,
    tenant: `${t.slice(0, 8)}-${t.slice(8, 12)}-${t.slice(12, 16)}-${t.slice(16, 20)}-${t.slice(20)}` };
}

function exo(w: World) {
  const n = fnv(w.id);
  const pod = (k: number) => `AM${(n + k) % 9 + 1}PR0${(n >>> k) % 8 + 1}MB${String(1000 + ((n >>> (k + 3)) % 9000)).padStart(4, "0")}`;
  return { mailbox: `${pod(1)}.eurprd04.prod.outlook.com`, hub: `${pod(5)}.eurprd04.prod.outlook.com`, edge: `AM4PEPF0002${(n % 90 + 10).toString(16).toUpperCase()}6C.eurprd04.prod.outlook.com`, edgeIp: `10.167.16.${n % 200 + 20}`, protection: `${w.domain.replace(/\./g, "-")}.mail.protection.outlook.com` };
}

/** Safe Links rewrites every outside URL (the company's own domain is on the do-not-rewrite list). */
function safeLink(w: World, href: string, to: string, at: string): string | undefined {
  if (registrable(hostOf(href)) === w.domain) return undefined;
  const ticks = String(638_000_000_000_000_000 + Math.floor(Date.parse(at) / 1000) * 10_000_000).slice(0, 18);
  const data = `05|02|${to}|${hex(href + to, 32)}|${w.tenant}|0|0|${ticks}|Unknown|TWFpbGZsb3d8eyJFbXB0eU1hcGkiOnRydWV9|0|||`;
  return `https://eur03.safelinks.protection.outlook.com/?url=${encodeURIComponent(href)}&data=${encodeURIComponent(data)}&sdata=${b64ish(href + "sd", 43)}%3D&reserved=0`;
}

// ── DNS: SPF includes and the evaluator that keeps headers and records honest ──

/** SPF records of the providers that customers `include:` (documentation ranges). */
export const SPF_INCLUDES: Record<string, string> = {
  "spf.protection.outlook.com": "v=spf1 ip4:192.0.2.192/27 -all",
  "service-now.com": "v=spf1 ip4:192.0.2.56/29 -all",
  "sendgrid.net": "v=spf1 ip4:198.51.100.144/28 -all",
  "_spf.signflow.com": "v=spf1 ip4:192.0.2.8/29 -all",
  "_spf.protonmail.com": "v=spf1 ip4:192.0.2.72/29 ~all",
  "_spf.outlook.com": "v=spf1 ip4:192.0.2.72/29 ~all",
  "_spf.gmx.com": "v=spf1 ip4:192.0.2.72/29 ~all",
};

/** The TXT records at one DNS name, from the sample's zones and the providers' includes. */
export function txtAt(domains: DomainFacts[], name: string): string[] {
  const n = name.toLowerCase();
  const out: string[] = [];
  const f = domains.find(d => d.domain === registrable(n));
  if (f) {
    if (n === f.domain && f.spf.startsWith("v=spf1")) out.push(f.spf);
    if (n === `_dmarc.${f.domain}` && f.dmarc.startsWith("v=DMARC1")) out.push(f.dmarc);
    for (const [k, v] of f.txt ?? []) if (k.toLowerCase() === n) out.push(v);
  }
  if (SPF_INCLUDES[n]) out.push(SPF_INCLUDES[n]);
  return out;
}

const ipNum = (ip: string) => ip.split(".").reduce((a, x) => a * 256 + Number(x), 0);
function inCidr(ip: string, cidr: string): boolean {
  const [net, bits = "32"] = cidr.split("/");
  const b = Number(bits);
  const size = 2 ** (32 - b);
  return Math.floor(ipNum(ip) / size) === Math.floor(ipNum(net) / size);
}

export type SpfResult = "pass" | "fail" | "softfail" | "neutral" | "none" | "permerror";
/** RFC 7208, the subset the library uses: ip4, a, include, all, with qualifiers. Anything else is a permerror. */
export function evalSpf(domains: DomainFacts[], domain: string, ip: string, depth = 0): SpfResult {
  if (depth > 10) return "permerror";
  const recs = txtAt(domains, domain).filter(v => v.startsWith("v=spf1"));
  if (recs.length === 0) return "none";
  if (recs.length > 1) return "permerror";
  for (const term of recs[0].split(/\s+/).slice(1)) {
    const q = /^[+\-~?]/.test(term) ? term[0] : "+";
    const mech = q === "+" && term[0] !== "+" ? term : term.slice(1);
    let match = false;
    if (mech.startsWith("ip4:")) match = inCidr(ip, mech.slice(4));
    else if (mech.startsWith("include:")) { const r = evalSpf(domains, mech.slice(8), ip, depth + 1); if (r === "permerror" || r === "none") return "permerror"; match = r === "pass"; }
    else if (mech === "a") match = domains.find(d => d.domain === registrable(domain))?.a === ip;
    else if (mech === "all") match = true;
    else return "permerror";
    if (match) return q === "+" ? "pass" : q === "-" ? "fail" : q === "~" ? "softfail" : "neutral";
  }
  return "neutral";
}

/** p= of the DMARC record for a From domain (its own _dmarc, else the organisational domain's). */
export function dmarcPolicyOf(domains: DomainFacts[], fromDomain: string): "none" | "quarantine" | "reject" | "no_record" {
  const rec = txtAt(domains, `_dmarc.${fromDomain}`)[0] ?? txtAt(domains, `_dmarc.${registrable(fromDomain)}`)[0];
  const p = rec ? /\bp=(none|quarantine|reject)/.exec(rec)?.[1] : undefined;
  return (p as "none" | "quarantine" | "reject" | undefined) ?? "no_record";
}

/** What the headers and DNS prove about authentication, derived independently of the Authentication-Results line. */
export function authFacts(domains: DomainFacts[], headers: [string, string][]) {
  const h = (k: string) => headers.find(([x]) => x === k)?.[1] ?? "";
  const ip = /CIP:([^;]+)/.exec(h("X-Forefront-Antispam-Report"))?.[1] ?? "";
  const rp = (/@([^>\s]+)/.exec(h("Return-Path"))?.[1] ?? "").toLowerCase();
  const from = (/@([^>\s]+)/.exec(h("From"))?.[1] ?? "").toLowerCase();
  const sig = h("DKIM-Signature");
  const d = sig ? (/\bd=([^;\s]+)/.exec(sig)?.[1] ?? "").toLowerCase() : "none";
  const selector = sig ? /\bs=([^;\s]+)/.exec(sig)?.[1] ?? "" : "";
  const dkimResult = (/dkim=(\w+)/.exec(h("Authentication-Results"))?.[1] ?? "none") as "pass" | "fail" | "none";
  const spf = evalSpf(domains, rp, ip);
  const spfAligned = registrable(rp) === registrable(from);
  const dkimAligned = d !== "none" && registrable(d) === registrable(from);
  const policy = dmarcPolicyOf(domains, from);
  const dmarc = policy === "no_record" ? "none" : (spf === "pass" && spfAligned) || (dkimResult === "pass" && dkimAligned) ? "pass" : "fail";
  return { ip, rp, from, d, selector, dkimResult, spf, spfAligned, dkimAligned, policy, dmarc };
}

// ── headers ──────────────────────────────────────────────────────────────────

interface Auth { spf: "pass" | "fail" | "softfail" | "none"; dkim: "pass" | "fail" | "none"; dkimD?: string; dkimS?: string; dmarc: "pass" | "fail" | "none"; dmarcAction?: "none" | "quarantine" | "reject"; compauth: "pass" | "fail" | "softpass"; reason: string }
interface Route { senderIp: string; senderHelo: string; senderPtr: string; country: string; origin?: string; originIp?: string; mailer?: string }

function headerSet(w: World, id: string, m: PhishSample["message"], mailFrom: string, auth: Auth, r: Route, extra: [string, string][] = [], scl = 1, bcl = 0): [string, string][] {
  const t0 = new Date(m.date);
  const x = exo(w);
  const fromDomain = m.fromAddr.split("@")[1];
  const mailFromDomain = mailFrom.split("@")[1];
  const msgId = `<${hex(id + "mid", 12).toUpperCase()}.${hex(id + "m2", 6)}@${r.senderHelo}>`;
  const recv: [string, string][] = [
    ["Received", `from ${x.hub} (2603:10a6:20b:3e4::18) by ${x.mailbox} with HTTPS; ${rfc2822(addSec(t0, 6))}`],
    ["Received", `from ${x.edge} (2603:10a6:20b:49a:cafe::5) by ${x.hub} (2603:10a6:20b:49a::7) with Microsoft SMTP Server (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.8207.17; ${rfc2822(addSec(t0, 5))}`],
    ["Received", `from ${r.senderHelo} (${r.senderIp}) by ${x.edge} (${x.edgeIp}) with Microsoft SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.8207.17 via Frontend Transport; ${rfc2822(addSec(t0, 3))}`],
    ...(r.origin ? [["Received", `from ${r.origin} (${r.originIp ? `[${r.originIp}]` : "unknown"}) by ${r.senderHelo} with ESMTPSA id ${hex(id + "esm", 10)}; ${rfc2822(t0)}`] as [string, string]] : []),
  ];
  const dkimD = auth.dkimD ?? fromDomain;
  const ar = `spf=${auth.spf} (sender IP is ${r.senderIp}) smtp.mailfrom=${mailFromDomain}; dkim=${auth.dkim}${auth.dkim === "pass" ? " (signature was verified)" : auth.dkim === "none" ? " (message not signed)" : " (signature did not verify)"} header.d=${auth.dkim === "none" ? "none" : dkimD};dmarc=${auth.dmarc} action=${auth.dmarcAction ?? "none"} header.from=${fromDomain};compauth=${auth.compauth} reason=${auth.reason}`;
  const rspf = auth.spf === "pass" ? `Pass (protection.outlook.com: domain of ${mailFromDomain} designates ${r.senderIp} as permitted sender)`
    : auth.spf === "softfail" ? `SoftFail (protection.outlook.com: domain of transitioning ${mailFromDomain} discourages use of ${r.senderIp} as permitted sender)`
    : auth.spf === "fail" ? `Fail (protection.outlook.com: domain of ${mailFromDomain} does not designate ${r.senderIp} as permitted sender)`
    : `None (protection.outlook.com: ${mailFromDomain} does not designate permitted sender hosts)`;
  return [
    ...recv,
    ["Authentication-Results", ar],
    ["Received-SPF", `${rspf} receiver=protection.outlook.com; client-ip=${r.senderIp}; helo=${r.senderHelo}; pr=C`],
    ...(auth.dkim !== "none" ? [["DKIM-Signature", `v=1; a=rsa-sha256; c=relaxed/relaxed; d=${dkimD}; s=${auth.dkimS ?? "selector1"}; t=${Math.floor(t0.getTime() / 1000)}; h=From:To:Subject:Date:Message-ID:MIME-Version:Content-Type; bh=${b64ish(id + "bh", 43)}=; b=${b64ish(id + "b", 64)}`] as [string, string]] : []),
    ["From", `${m.fromName} <${m.fromAddr}>`],
    ["To", m.to.join(", ")],
    ...(m.cc?.length ? [["CC", m.cc.join(", ")] as [string, string]] : []),
    ["Subject", m.subject],
    ["Date", rfc2822(t0)],
    ["Message-ID", msgId],
    ...(m.replyTo ? [["Reply-To", m.replyTo] as [string, string]] : []),
    ["Return-Path", mailFrom],
    ["MIME-Version", "1.0"],
    ["Content-Type", m.attachments.length ? `multipart/mixed; boundary="_004_${hex(id + "bd", 24)}_"` : `multipart/alternative; boundary="_000_${hex(id + "bd", 24)}_"`],
    ...(r.mailer ? [["X-Mailer", r.mailer] as [string, string]] : []),
    ...extra,
    ["X-MS-Exchange-Organization-AuthAs", "Anonymous"],
    ["X-MS-Exchange-Organization-AuthSource", x.edge],
    ["X-MS-Exchange-Organization-SCL", String(scl)],
    ["X-MS-Exchange-Organization-Network-Message-Id", `${hex(id + "n1", 8)}-${hex(id + "n2", 4)}-${hex(id + "n3", 4)}-${hex(id + "n4", 4)}-${hex(id + "n5", 12)}`],
    ["X-Forefront-Antispam-Report", `CIP:${r.senderIp};CTRY:${r.country};LANG:en;SCL:${scl};SRV:${bcl >= 4 ? "BULK" : ""};IPV:NLI;SFV:${scl >= 5 ? "SPM" : "NSPM"};H:${r.senderHelo};PTR:${r.senderPtr};CAT:${scl >= 5 ? "SPM" : bcl >= 4 ? "BULK" : "NONE"};SFS:(13230040)(4636009)(376014)(1800799024);DIR:INB;`],
    ["X-Microsoft-Antispam", `BCL:${bcl};ARA:13230040|4636009|376014|1800799024;`],
    ["X-MS-Exchange-CrossTenant-OriginalArrivalTime", `${rfc2822(addSec(t0, 3))}`],
    ["X-MS-Exchange-CrossTenant-FromEntityHeader", "Internet"],
    ["X-MS-Exchange-Transport-CrossTenantHeadersStamped", x.mailbox.split(".")[0]],
  ];
}

const att = (id: string, name: string, type: string, size: number): MailAttachment => ({ name, type, size, sha256: hex(id + name, 64) });

/** Who else got it: the reporter, named colleagues, the rest counted. */
function traceOf(w: World, r: Rng, reporter: string, total: number, junk = 0, quarantined = 0) {
  const others = w.users.map(u => u.email).filter(e => e !== reporter);
  const named = [reporter, ...others.slice(0, Math.min(others.length, total - 1))];
  return { recipients: named, inbox: total - junk - quarantined, junk, quarantined };
}

/** What the proxy logged for one visit to a credential page: the page, its assets, and the form post if any. */
function visitLog(href: string, at: string, posted: boolean, postUrl: string, after?: string): ProxyRow[] {
  const origin = (() => { try { return new URL(href).origin; } catch { return href; } })();
  const rows: ProxyRow[] = [
    { at, method: "GET", url: href, status: 200, bytes: 18_412 },
    { at: plusSec(at, 1), method: "GET", url: `${origin}/assets/app.js`, status: 200, bytes: 61_207 },
  ];
  if (posted) rows.push({ at: plusSec(at, 38), method: "POST", url: postUrl, status: 302, bytes: 412 });
  if (posted && after) rows.push({ at: plusSec(at, 39), method: "GET", url: after, status: 200, bytes: 9_830 });
  return rows;
}

/** Clicks on a credential lure: none, a click without a password, or a password and a sign-in from the attacker. */
function lureClicks(r: Rng, w: World, recipients: string[], host: string, sentAt: string, attackerIp: string, country: string, kind: Click["kind"] = "link",
  log?: (at: string, posted: boolean) => ProxyRow[]): Click[] {
  const roll = r.next();
  if (roll < 0.25) return [];
  const pool = recipients.length > 1 ? recipients.slice(1) : recipients;
  const u1 = r.pick(pool);
  const t1 = plusMin(sentAt, r.int(4, 30));
  const withLog = (c: Click): Click => (log ? { ...c, proxyLog: log(c.at, c.posted) } : c);
  if (roll < 0.5) return [withLog({ user: u1, at: t1, kind, host, proxy: "allowed", posted: false })];
  const out: Click[] = [withLog({ user: u1, at: t1, kind, host, proxy: "allowed", posted: true, signIn: { at: plusMin(t1, r.int(3, 25)), ip: attackerIp, country, result: "success", app: "OfficeHome" } })];
  if (roll > 0.8) out.push(withLog({ user: r.pick(pool.filter(x => x !== u1).length ? pool.filter(x => x !== u1) : pool), at: plusMin(t1, r.int(5, 40)), kind, host, proxy: "allowed", posted: false }));
  return out;
}

/** The reporter's note: one that hints, one neutral, one that leans the wrong way. */
const noteOf = (r: Rng, notes: [string, string, string]) => r.pick(notes);

// ── raw sandbox reports ──────────────────────────────────────────────────────

const URL_ENV = "Windows 11 x64, Edge 131, no saved sign-ins; egress 198.51.100.250 (Netherlands, hosting range)";
const FILE_ENV = "Windows 10 x64 22H2, Office 2021, Edge 131; 120 s run";
const leCert = (host: string, issued: string) => ({ subject: `CN=${host}`, issuer: "R11 (Let's Encrypt)", issued });
const dvCert = (host: string, issued: string, issuer = "DigiCert Global G2 TLS RSA SHA256 2020 CA1") => ({ subject: `CN=${host}`, issuer, issued });
function urlReport(href: string, o: Omit<SandboxReport, "target" | "env">): SandboxReport {
  return { target: href, env: URL_ENV, redirects: [{ url: href, status: 200 }], requests: [{ method: "GET", url: href, status: 200, type: "document" }], formAction: null, ...o };
}

/** Placeholder for the computed worksheet fields: filled from headers and DNS once the sample is built. */
const ws = (required: FailedControl[], alsoOk: FailedControl[] = []): PhishSample["answer"]["worksheet"] =>
  ({ sendingIp: "", returnPathDomain: "", fromDomain: "", dkimDomain: "", spfAuthorised: "", spfAligned: "", dkimAligned: "", dmarcPolicy: "", failed: { required, alsoOk } });

// ── the library ──────────────────────────────────────────────────────────────

export function phishLibrary(companyId: string, base: Date = new Date("2026-12-06T09:00:00Z"), seed = "preview"): PhishSample[] {
  const w = worldOf(companyId, base);
  const R = (k: string) => rng(`${companyId}|${seed}|${k}`);
  const [u0, u1, u2, u3, u4, u5, u6, u7] = [...w.users, ...w.users];
  const hi = (u: { name: string }) => (/^[A-Z]\. /.test(u.name) ? u.name : u.name.split(" ")[0]);
  const at = (minBefore: number) => new Date(base.getTime() - minBefore * 60_000).toISOString();
  const stem = w.domain.split(".")[0];
  const it = w.users.find(u => /\bit\b|support/i.test(u.title)) ?? u6;
  const fin = w.users.filter(u => /financ|account/i.test(u.title));
  const f0 = fin[0] ?? u0, f1 = fin[1] ?? u4;
  const out: PhishSample[] = [];
  const wrap = (m: PhishSample["message"]) => { m.links = m.links.map(l => ({ ...l, wrapped: safeLink(w, l.href, m.to[0], m.date) })); return m; };
  const companyFacts: DomainFacts = { domain: w.domain, registered: "2004-06-11", registrar: "MarkMonitor Inc.", mx: [exo(w).protection],
    spf: "v=spf1 include:spf.protection.outlook.com include:service-now.com -all", dmarc: `v=DMARC1; p=none; rua=mailto:dmarc@${w.domain}`, a: w.officeIp, hosting: "Microsoft 365 (mail)",
    txt: [[`selector1._domainkey.${w.domain}`, dkimKey(w.domain + "s1")], [`sn1._domainkey.${w.domain}`, dkimKey(w.domain + "sn1")]] };
  const freeFacts = (free: string): DomainFacts => ({ domain: free, registered: "2013-08-14", registrar: "Gandi SAS", mx: [`mx.${free}`], spf: `v=spf1 include:_spf.${free} ~all`, dmarc: "v=DMARC1; p=quarantine", a: "192.0.2.77", hosting: "Free mail provider" });

  // 1. Credential lure from a look-alike IT domain the attacker owns: SPF, DKIM and DMARC all pass.
  {
    const r = R("p01");
    const id = "p01-it-lure";
    const dom = r.pick([`${stem}-itsupport.com`, `${stem}-helpdesk.net`, `it-${stem}.com`, `${stem}-servicedesk.co`, `${stem}-o365.com`]);
    const age = r.int(1, 6);
    const lure = r.pick([
      { subject: "Action required: your password expires today", h: "Your password expires in 3 hours", p: (u: User) => `The password for ${u.email} expires today at 12:00. To keep your current password and avoid losing access to email and Teams, confirm it below.`, btn: "Keep my current password", path: "owa/auth/keep.php" },
      { subject: "Your mailbox is 98% full", h: "Mailbox storage almost full", p: (u: User) => `The mailbox ${u.email} has used 49.1 GB of 50 GB. New mail will be held until you release space or request the free upgrade below.`, btn: "Upgrade storage now", path: "o365/quota/upgrade.php" },
      { subject: "Unusual sign-in to your account: review now", h: "We noticed a sign-in from a new device", p: (u: User) => `Someone signed in to ${u.email} from Lagos, Nigeria. If this wasn't you, secure your account now or it will be suspended.`, btn: "Review the sign-in", path: "secure/review.php" },
    ]);
    const total = r.int(18, 45);
    const ip = `203.0.113.${r.int(20, 99)}`;
    const href = `https://${dom}/${lure.path}?u=${encodeURIComponent(u0.email)}&sid=${hex(id + seed, 16)}`;
    const post = `https://${dom}/${lure.path.replace(/[^/]+$/, "next.php")}`;
    const m = wrap({
      fromName: `${w.short} IT Service Desk`, fromAddr: `servicedesk@${dom}`, to: [u0.email], subject: lure.subject, date: at(42), external: true,
      blocks: [
        { k: "img", alt: `${w.short} IT logo`, tone: "blue", text: `${w.short} IT`, sub: "Service Desk" },
        { k: "h", text: lure.h },
        { k: "p", segs: [`Hello ${hi(u0)},`] },
        { k: "p", segs: [lure.p(u0)] },
        { k: "button", link: "l1", text: lure.btn, tone: "blue" },
        { k: "p", segs: ["If you do nothing, your account will be locked and you will need to call the Service Desk."] },
        { k: "sig", lines: [`${w.short} IT Service Desk`, "This is an automated message, please do not reply."] },
      ],
      links: [{ id: "l1", text: lure.btn, href }],
      attachments: [],
    });
    const trace = traceOf(w, r, u0.email, total);
    const clicks = lureClicks(r, w, trace.recipients, dom, m.date, `198.51.100.${r.int(100, 139)}`, r.pick(["Nigeria", "Netherlands", "United States"]), "link",
      (t, posted) => visitLog(href, t, posted, post, `https://${dom}/${lure.path.replace(/[^/]+$/, "done.html")}`));
    const signed = clicks.some(c => c.signIn?.result === "success");
    out.push({
      id, title: "IT lure from a look-alike domain", verdict: "malicious", difficulty: "easy", kind: "Credential harvesting",
      reporter: u0.email, reportNote: noteOf(r, ["IT never emails about this kind of thing. Is this real?", "Got this just now, please check.", "Probably fine, it has our logo, but I wanted to be sure."]), reportedAt: at(31), message: m,
      headers: headerSet(w, id, m, `bounce@${dom}`, { spf: "pass", dkim: "pass", dkimS: "default", dmarc: "pass", compauth: "pass", reason: "100" },
        { senderIp: ip, senderHelo: `mail.${dom}`, senderPtr: `mail.${dom}`, country: "US", mailer: "PHPMailer 6.9.1 (https://github.com/PHPMailer/PHPMailer)" }),
      investigation: {
        trace, clicks,
        sandbox: { "sbx:l1": urlReport(href, {
          finalTitle: "Sign in to your account", screenshot: `A sign-in box under a "${w.short} IT" heading, the user name field already holding ${u0.email}, a password field and a Next button`,
          requests: [{ method: "GET", url: href, status: 200, type: "document" }, { method: "GET", url: `https://${dom}/assets/app.js`, status: 200, type: "script" }, { method: "GET", url: `https://${dom}/assets/logo.png`, status: 200, type: "image" }],
          formAction: post, tls: leCert(dom, daysBefore(base, age)) }) },
        domains: [{ domain: dom, registered: daysBefore(base, age), registrar: r.pick(["NameSilo, LLC", "NameCheap, Inc.", "Hostinger Operations, UAB"]), mx: [`mail.${dom}`], spf: `v=spf1 ip4:${ip} -all`, dmarc: "v=DMARC1; p=none", a: ip, hosting: "DigitalOcean, LLC (AS14061)",
          txt: [[`default._domainkey.${dom}`, dkimKey(dom)]] }, companyFacts],
        required: ["headers", `domain:${dom}`, "link:l1", "trace", "clicks"],
      },
      answer: {
        summary: `A look-alike of the company's domain (${dom}, registered ${age} day${age === 1 ? "" : "s"} ago) sends an IT lure to ${total} people; the button opens a login page on the same domain. Authentication passes because the attacker owns the domain.${signed ? " One recipient entered a password and the account then signed in from the attacker's address: reset it." : clicks.length ? " A recipient opened the page but sent no password." : " Nobody clicked."}`,
        signs: [
          { where: "header", what: `From: servicedesk@${dom}`, why: `The company's IT mails from ${w.domain}; this domain only contains the company name.` },
          { where: "domain", what: `${dom} registered ${age} day${age === 1 ? "" : "s"} ago`, why: "A brand-new domain mailing many employees is a campaign, not IT." },
          { where: "header", what: "spf=pass, dkim=pass, dmarc=pass", why: "They prove only that the mail came from the domain it names, not that the domain is the company's." },
          { where: "link", what: `Safe Links decodes to ${dom}/${lure.path}`, why: "A sign-in page outside the company's sign-in service, with the user's address pre-filled; the sandbox shows the form posting to the same new domain." },
          { where: "header", what: "X-Mailer: PHPMailer", why: "A web script, not the company's ticketing system." },
          { where: "trace", what: `${total} recipients`, why: "The scope of the purge." },
          ...(signed ? [{ where: "clicks" as const, what: "Form post, then a sign-in from the attacker's address", why: "The password was given away: reset and revoke sessions." }] : []),
        ],
        actions: ["purge", "block_sender", "block_url", ...(signed ? ["reset_users" as const] : []), "notify_user"],
        worksheet: ws(["domain_age"], ["display_name"]),
        evidence: { refs: ["ws:fromDomain", "ws:failed", `domain:${dom}`, "link:l1", "sbx:l1", "clicks"], need: 2 },
      },
    });
  }

  // 2. Supplier bank-change fraud (BEC) from a look-alike of a real supplier; no link, no file.
  {
    const r = R("p02");
    const id = "p02-vendor-bank";
    const v = r.pick([
      { name: "Brightline Logistics", real: "brightlinelogistics.com", fakes: ["brightline-logistics.co", "brightlinelogistic.com", "brightlinelogistics-ltd.com"] },
      { name: "Corvell Packaging", real: "corvellpackaging.com", fakes: ["corvell-packaging.co", "corvelpackaging.com", "corvellpackaging.net"] },
      { name: "Nordhaven Freight", real: "nordhavenfreight.com", fakes: ["nordhaven-freight.co", "nordhavenfrieght.com", "nordhavenfreight-uk.com"] },
      { name: "Ashby Office Supplies", real: "ashbyoffice.com", fakes: ["ashby-office.co", "ashbyofflce.com", "ashbyoffice.net"] },
    ]);
    const realStem = v.real.split(".")[0];
    const lookalike = r.pick(v.fakes);
    const age = r.int(5, 20);
    const inv = `${v.name.split(" ").map(x => x[0]).join("")}-${r.int(20000, 29999)}`;
    const amount = `GBP ${r.int(18, 96)},${String(r.int(0, 999)).padStart(3, "0")}.00`;
    const free = r.pick(["protonmail.com", "outlook.com", "gmx.com"]);
    const contact = r.pick(["Emma Rowe", "James Patel", "Sophie Klein"]);
    const m = wrap({
      fromName: `Accounts Receivable | ${v.name}`, fromAddr: `ar@${lookalike}`, to: [f0.email], cc: [f1.email], replyTo: `${realStem}.ar@${free}`,
      subject: `RE: Invoice ${inv} - updated remittance details`, date: at(95), external: true,
      blocks: [
        { k: "p", segs: [`Hi ${hi(f0)},`] },
        { k: "p", segs: [`Following our audit, our bank details have changed. Please update them on your side before the payment run on Friday so that invoice ${inv} (${amount}) is not delayed.`] },
        { k: "facts", rows: [["Account name", `${v.name} Ltd`], ["Bank", "Metro Commercial Bank"], ["Sort code", `40-${r.int(10, 99)}-${r.int(10, 99)}`], ["Account", String(r.int(70000000, 79999999))]] },
        { k: "p", segs: ["Kindly confirm by reply once done. The old account will be closed at the end of the week."] },
        { k: "sig", lines: ["Kind regards,", contact, `Accounts Receivable, ${v.name} Ltd`] },
        { k: "quote", head: `On 28 Nov 2026, ${f0.name} wrote:`, segs: [`Hi ${contact.split(" ")[0]}, thanks, ${inv} is approved and scheduled for the next payment run.`] },
      ],
      links: [], attachments: [],
    });
    const ip = `198.51.100.${r.int(20, 60)}`;
    out.push({
      id, title: "Supplier bank-detail change from a look-alike domain", verdict: "malicious", difficulty: "medium", kind: "Business email compromise (invoice fraud)",
      reporter: f0.email, reportNote: noteOf(r, ["Our supplier is changing bank details by email. Can you check before I update anything?", "Can you confirm this is OK? Payment run is Friday.", "It's a reply on our own thread with them, so I think it's fine, just checking."]), reportedAt: at(70), message: m,
      headers: headerSet(w, id, m, `ar@${lookalike}`, { spf: "pass", dkim: "none", dmarc: "none", compauth: "softpass", reason: "201" },
        { senderIp: ip, senderHelo: `smtp.${lookalike}`, senderPtr: `vps-${ip.split(".")[3]}.hosting.example`, country: "LT", mailer: "Microsoft Outlook 16.0" }),
      investigation: {
        trace: traceOf(w, r, f0.email, 2), clicks: [], sandbox: {},
        domains: [
          { domain: lookalike, registered: daysBefore(base, age), registrar: "Hostinger Operations, UAB", mx: [`mx1.${lookalike}`], spf: `v=spf1 ip4:${ip} ~all`, dmarc: "(no record)", a: ip, hosting: "Hostinger International (AS47583)" },
          { domain: v.real, registered: "2011-04-19", registrar: "MarkMonitor Inc.", mx: [`${v.real.replace(".", "-")}.mail.protection.outlook.com`], spf: "v=spf1 include:spf.protection.outlook.com -all", dmarc: "v=DMARC1; p=reject", a: "192.0.2.201", hosting: "Microsoft 365" },
          freeFacts(free),
        ],
        required: ["headers", `domain:${lookalike}`],
      },
      answer: {
        summary: `A copy of a real supplier thread from a ${age}-day-old look-alike (${lookalike}, not ${v.real}) asks finance to change bank details before a payment of ${amount}, and replies go to a free mailbox. No link or file: the request itself is the attack. Tell finance to confirm by phone with a number already on file.`,
        signs: [
          { where: "header", what: `Reply-To: ${realStem}.ar@${free}`, why: "Replies leave the supplier's domain for a free mailbox the attacker reads." },
          { where: "domain", what: `${lookalike} vs ${v.real}`, why: `A look-alike registered ${age} days ago.` },
          { where: "header", what: "No DKIM signature, no DMARC record", why: "The real supplier signs its mail and publishes p=reject." },
          { where: "body", what: "Bank change with a deadline", why: "The classic invoice-fraud request." },
          { where: "body", what: "Quoted earlier thread", why: "The attacker read a real thread (a mailbox at the supplier or here is compromised): worth a follow-up." },
        ],
        actions: ["purge", "block_sender", "notify_user"],
        worksheet: ws(["reply_to", "domain_age"], ["display_name", "dkim"]),
        evidence: { refs: ["ws:fromDomain", "ws:failed", `domain:${lookalike}`], need: 2 },
      },
    });
  }

  // 3. A real partner's mailbox is compromised: everything authenticates, the link goes to a free file-share page.
  {
    const r = R("p03");
    const id = "p03-partner-share";
    const pt = r.pick([{ name: "Daniel Okafor", dom: "harlow-advisory.com", org: "Harlow Advisory" }, { name: "Ines Moreau", dom: "kestrelaudit.com", org: "Kestrel Audit" }, { name: "Tom Bradley", dom: "westmerelegal.com", org: "Westmere Legal" }]);
    const shareDom = r.pick(["filedrop-cdn.net", "docshare-portal.app", "securefiles-view.com"]);
    const doc = r.pick(["Q4_Engagement_Letter_signed.pdf", "Revised_Fee_Proposal_2027.pdf", "Audit_Findings_Draft.pdf"]);
    const total = r.int(8, 20);
    const shareAge = r.int(10, 30);
    const href = `https://view.${shareDom}/v/${hex(id + seed, 10)}#${b64ish(id + "u", 16)}`;
    const post = `https://view.${shareDom}/v/auth.php`;
    const m = wrap({
      fromName: pt.name, fromAddr: `${pt.name.toLowerCase().replace(" ", ".")}@${pt.dom}`, to: [u3.email], subject: `${doc.replace(/_/g, " ").replace(".pdf", "")} - shared with you`,
      date: at(130), external: true,
      blocks: [
        { k: "brand", name: "FileDrop", tone: "violet", tagline: "Secure document sharing" },
        { k: "p", segs: [`${pt.name} (${pt.org}) has shared a document with you.`] },
        { k: "facts", rows: [["Document", doc], ["Size", `${r.int(8, 30) / 10} MB`], ["Expires", "in 48 hours"]] },
        { k: "button", link: "l1", text: "Open document", tone: "violet" },
        { k: "small", segs: [`You received this because ${pt.name} shared a file with you.`] },
      ],
      links: [{ id: "l1", text: "Open document", href }],
      attachments: [],
    });
    const trace = traceOf(w, r, u3.email, total);
    const clicks = lureClicks(r, w, trace.recipients, `view.${shareDom}`, m.date, "203.0.113.200", "Netherlands", "link", (t, posted) => visitLog(href.split("#")[0], t, posted, post));
    const signed = clicks.some(c => c.signIn?.result === "success");
    out.push({
      id, title: "File share from a compromised partner mailbox", verdict: "malicious", difficulty: "hard", kind: "Credential harvesting (compromised supplier)",
      reporter: u3.email, reportNote: noteOf(r, [`I know ${pt.name.split(" ")[0]}, but I wasn't expecting this. The link asks me to sign in.`, "Not sure about this one.", `It's from ${pt.org}, we work with them every week. The page asked for my password, is that normal?`]), reportedAt: at(110), message: m,
      headers: headerSet(w, id, m, m.fromAddr, { spf: "pass", dkim: "pass", dmarc: "pass", compauth: "pass", reason: "100" },
        { senderIp: "192.0.2.196", senderHelo: "EUR03-AM7-obe.outbound.protection.outlook.com", senderPtr: "mail-am7eur03on2196.outbound.protection.outlook.com", country: "GB",
          origin: "PAXPR07MB8841.eurprd07.prod.outlook.com", originIp: "203.0.113.200" },
        [["X-MS-Exchange-Organization-OriginalClientIPAddress", "203.0.113.200"], ["X-Originating-IP", "[203.0.113.200]"]]),
      investigation: {
        trace, clicks,
        sandbox: { "sbx:l1": urlReport(href, {
          redirects: [{ url: href.split("#")[0], status: 200 }],
          finalTitle: "FileDrop | Secure document", screenshot: `A blurred preview of a PDF titled ${doc} behind a box asking for an email address and password to view it`,
          requests: [{ method: "GET", url: href.split("#")[0], status: 200, type: "document" }, { method: "GET", url: `https://view.${shareDom}/assets/app.js`, status: 200, type: "script" }, { method: "GET", url: `https://view.${shareDom}/v/preview-blur.png`, status: 200, type: "image" }],
          formAction: post, tls: leCert(`view.${shareDom}`, daysBefore(base, shareAge - 1)) }) },
        domains: [
          { domain: pt.dom, registered: "2014-02-03", registrar: "Tucows Domains Inc.", mx: [`${pt.dom.replace(".", "-")}.mail.protection.outlook.com`], spf: "v=spf1 include:spf.protection.outlook.com -all", dmarc: "v=DMARC1; p=quarantine", a: "192.0.2.150", hosting: "Microsoft 365",
            txt: [[`selector1._domainkey.${pt.dom}`, dkimKey(pt.dom)]] },
          { domain: shareDom, registered: daysBefore(base, shareAge), registrar: "NameCheap, Inc.", mx: ["(none)"], spf: "(no record)", dmarc: "(no record)", a: "203.0.113.17", hosting: "Cloud hosting, free tier" },
          { domain: "203.0.113.200", registered: null, registrar: "RIPE NCC allocation", mx: ["(n/a)"], spf: "(n/a)", dmarc: "(n/a)", a: "203.0.113.200", hosting: "M247 Europe SRL (AS9009), VPN service range" },
        ],
        required: ["headers", "link:l1", `domain:${shareDom}`, "trace", "clicks"],
      },
      answer: {
        summary: `A real partner (${pt.dom}, known for years, all checks pass) sent a share notice to ${total} people here. The link goes to a new domain and the partner's client sent it from a VPN exit, not their office: the partner's mailbox is compromised. Tell the partner through a known contact.${signed ? " A recipient here entered a password and the account signed in from the same VPN exit: reset it." : ""}`,
        signs: [
          { where: "header", what: "spf, dkim, dmarc all pass and align", why: "The partner's own server sent it: the mailbox is taken over, so authentication cannot help." },
          { where: "link", what: `${shareDom}, a new domain`, why: "A share page on a fresh domain, not the partner's file service; the sandbox shows a password form." },
          { where: "header", what: "X-Originating-IP 203.0.113.200", why: "The sender's client, not the sending server: a VPN range, not the partner's office." },
          { where: "trace", what: `${total} recipients here`, why: "A partner sharing one letter with many staff is unusual." },
          ...(signed ? [{ where: "clicks" as const, what: "Sign-in from 203.0.113.200 after the form post", why: "The same infrastructure now holds a password here." }] : []),
        ],
        actions: ["purge", "block_url", ...(signed ? ["reset_users" as const] : []), "notify_user"],
        worksheet: ws([]),
        evidence: { refs: ["link:l1", `domain:${shareDom}`, "sbx:l1", "trace", "clicks", `domain:203.0.113.200`], need: 2 },
      },
    });
  }

  // 4. QR code: the only link is in a picture. Sent through a bulk relay, signed for its own domain but the signature breaks.
  {
    const r = R("p04");
    const id = "p04-qr";
    const dom = r.pick(["secure-authportal.app", "mfa-verify-center.com", "account-reverify.net"]);
    const relay = "sendrelay-mx.net";
    const theme = r.pick([
      { name: "Account Security", sub: `${hi(u5)}, re-register your authenticator today`, h: "Multi-factor authentication re-registration required", p: `Your organization ${w.org} requires all users to re-register the authenticator app before 8 December. Scan the code with your phone camera to continue.` },
      { name: "Payroll Portal", sub: "Your December payslip is ready to view", h: "A new document is waiting in the payroll portal", p: `Payslips moved to the new payroll portal for ${w.org.replace(/\.$/, "")}. Scan the code with your phone to sign in and view December.` },
    ]);
    const total = r.int(12, 30);
    const age = r.int(2, 8);
    const href = `https://login.${dom}/?id=${hex(id + seed, 12)}&e=${b64ish(u5.email, 20)}`;
    const m = wrap({
      fromName: theme.name === "Account Security" ? "Microsoft 365 Security" : `${w.short} Payroll`, fromAddr: `no-reply@notice.${dom}`, to: [u5.email], subject: theme.sub,
      date: at(200), external: true,
      blocks: [
        { k: "brand", name: theme.name, tone: "slate" },
        { k: "h", text: theme.h },
        { k: "p", segs: [theme.p] },
        { k: "qr", link: "l1", caption: "Scan with your phone camera" },
        { k: "small", segs: [`Reference: REF-${r.int(1000, 9999)}-Q4`] },
      ],
      links: [{ id: "l1", text: "(QR code)", href }],
      attachments: [],
    });
    const trace = traceOf(w, r, u5.email, total);
    // A QR code is opened on a phone: no proxy record, only the sign-in.
    const clicks = lureClicks(r, w, trace.recipients, dom, m.date, `198.51.100.${r.int(100, 139)}`, "Netherlands").map(c => ({ ...c, proxy: "allowed" as const, host: `${dom} (from a phone, outside the proxy)` }));
    const signed = clicks.some(c => c.signIn?.result === "success");
    out.push({
      id, title: "QR code lure", verdict: "malicious", difficulty: "medium", kind: "Credential harvesting (QR code)",
      reporter: u5.email, reportNote: noteOf(r, ["There's only a QR code, no link. Should I scan it?", "Is this from us?", "I already scanned it on my phone but it asked for my password so I stopped."]), reportedAt: at(150), message: m,
      headers: headerSet(w, id, m, `bounce-${hex(id + seed, 8)}@${relay}`, { spf: "pass", dkim: "fail", dkimD: `notice.${dom}`, dkimS: "k1", dmarc: "fail", dmarcAction: "none", compauth: "softpass", reason: "202" },
        { senderIp: "203.0.113.61", senderHelo: `out-61.${relay}`, senderPtr: `out-61.${relay}`, country: "NL" }),
      investigation: {
        trace, clicks,
        sandbox: { "sbx:l1": urlReport(href, {
          finalTitle: "Sign in", screenshot: `A plain sign-in page with an email field already holding ${u5.email}, a password field and a "Verify" button`,
          requests: [{ method: "GET", url: href, status: 200, type: "document" }, { method: "GET", url: `https://login.${dom}/assets/app.js`, status: 200, type: "script" }],
          formAction: `https://login.${dom}/verify.php`, tls: leCert(`login.${dom}`, daysBefore(base, age)) }) },
        domains: [
          { domain: dom, registered: daysBefore(base, age), registrar: "Dynadot Inc", mx: [`mx.${dom}`], spf: "v=spf1 ip4:203.0.113.61 ~all", dmarc: "v=DMARC1; p=none", a: "203.0.113.62", hosting: "M247 Europe SRL (AS9009)",
            txt: [[`k1._domainkey.notice.${dom}`, dkimKey(dom + "k1")]] },
          { domain: relay, registered: daysBefore(base, r.int(200, 400)), registrar: "Dynadot Inc", mx: [`mx.${relay}`], spf: "v=spf1 ip4:203.0.113.56/29 -all", dmarc: "(no record)", a: "203.0.113.60", hosting: "Bulk mail relay (AS9009)" },
        ],
        required: ["link:l1", `domain:${dom}`, "clicks"],
      },
      answer: {
        summary: `A notice from a new domain hides its only link in a QR code, so it is opened on a personal phone, outside the company's link scanning and proxy. It came through a bulk relay (SPF passes for the relay, not for the From domain) and its own DKIM signature broke, so DMARC failed; the domain's p=none let it through. The proxy log cannot show who scanned it; the sign-in log can.${signed ? " One account signed in from the attacker's address after a scan: reset it." : ""}`,
        signs: [
          { where: "body", what: "The only link is in a QR code", why: "Moves the click to a phone the company does not protect." },
          { where: "link", what: `QR decodes to login.${dom}`, why: "Not the company's sign-in service; the user's address is encoded in the URL." },
          { where: "header", what: "Display name vs address", why: "The name claims a known sender, the address does not." },
          { where: "header", what: `Return-Path ${relay} (SPF passes, not aligned); DKIM d=notice.${dom} did not verify`, why: "Nothing that passed matches the From domain, so DMARC fails; p=none means no action." },
          { where: "clicks", what: "No proxy hits", why: "Phones scan outside the proxy: check the sign-in log instead." },
        ],
        actions: ["purge", "block_sender", "block_url", ...(signed ? ["reset_users" as const] : []), "notify_user"],
        worksheet: ws(["dkim", "dmarc_alignment"], ["display_name", "domain_age"]),
        evidence: { refs: ["ws:returnPathDomain", "ws:spfAligned", "ws:failed", "link:l1", "sbx:l1", `domain:${dom}`], need: 2 },
      },
    });
  }

  // 5. HTML attachment that is a local login page.
  {
    const r = R("p05");
    const id = "p05-html";
    const dom = r.pick(["payments-notify.biz", "remit-advice.info", "bank-transfer-note.com"]);
    const file = `${r.pick(["Remittance_Advice", "Payment_Confirmation", "Wire_Receipt"])}_${r.int(10000, 99999)}.html`;
    const total = r.int(3, 9);
    const relayPath = `https://api.formsubmit-relay.net/f/${hex(id, 8)}`;
    const m = wrap({
      fromName: "Remittance Advice", fromAddr: `remit@${dom}`, to: [f1.email], subject: `Payment advice ${w.short} - REF ${r.int(1000000, 9999999)}`,
      date: at(260), external: true,
      blocks: [
        { k: "p", segs: ["Hello,"] },
        { k: "p", segs: ["Please find attached the remittance advice for the payment sent today. Open the attachment to view the transfer confirmation."] },
        { k: "sig", lines: ["Accounts Payable", "Payment Services"] },
      ],
      links: [], attachments: [att(id, file, "text/html", r.int(3000, 9000))],
    });
    const trace = traceOf(w, r, f1.email, total, 1);
    const clicks = lureClicks(r, w, trace.recipients, "api.formsubmit-relay.net", m.date, `198.51.100.${r.int(100, 139)}`, "Brazil", "attachment",
      (t, posted) => (posted ? [{ at: plusSec(t, 41), method: "POST" as const, url: relayPath, status: 200, bytes: 220 }] : []));
    const signed = clicks.some(c => c.signIn?.result === "success");
    const a0 = m.attachments[0];
    out.push({
      id, title: "HTML attachment login page", verdict: "malicious", difficulty: "easy", kind: "Credential harvesting (HTML attachment)",
      reporter: f1.email, reportNote: noteOf(r, ["We don't expect any payment from this sender.", "Couldn't open the attachment properly, it just shows a login.", "Is this the new bank portal?"]), reportedAt: at(240), message: m,
      headers: headerSet(w, id, m, `remit@${dom}`, { spf: "softfail", dkim: "none", dmarc: "none", compauth: "fail", reason: "001" },
        { senderIp: "198.51.100.212", senderHelo: "localhost", senderPtr: "(none)", country: "BR" }, [], 5),
      investigation: {
        trace, clicks,
        sandbox: { [`att:${file}`]: {
          target: file, env: FILE_ENV,
          file: { type: "HTML document, ASCII text, with very long lines", size: a0.size, sha256: a0.sha256, contents: ["One <script> block: a 4,812-character base64 string passed to atob(), the result written with document.write()"] },
          processes: [{ pid: 6120, ppid: 4180, image: "msedge.exe", cmd: `"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe" "C:\\Users\\analyst\\Downloads\\${file}"` }],
          finalTitle: "Sign in to your account", screenshot: "A sign-in form with a blue header, the recipient's address already in the user name field and a password field",
          requests: [{ method: "GET", url: `file:///C:/Users/analyst/Downloads/${file}`, status: 200, type: "document" }],
          formAction: relayPath, network: [], dropped: [],
        } },
        domains: [
          { domain: dom, registered: daysBefore(base, r.int(20, 60)), registrar: "PDR Ltd. d/b/a PublicDomainRegistry.com", mx: ["(none)"], spf: "v=spf1 ~all", dmarc: "(no record)", a: "(no address)", hosting: "(not hosted)" },
          { domain: "formsubmit-relay.net", registered: daysBefore(base, r.int(30, 90)), registrar: "NameCheap, Inc.", mx: ["(none)"], spf: "(no record)", dmarc: "(no record)", a: "203.0.113.140", hosting: "Hosting provider (AS204957)" },
        ],
        required: ["headers", `att:${file}`, "clicks"],
      },
      answer: {
        summary: `A generic payment notice with an HTML file that draws a sign-in page and posts the password to formsubmit-relay.net. Sent from a server that calls itself localhost, SPF softfail and no DKIM; Exchange already scored it SCL 5.${signed ? " One recipient submitted the form and the account signed in from Brazil: reset it." : ""}`,
        signs: [
          { where: "attachment", what: file, why: "Remittance advice comes as PDF or in the bank portal; this .html file decodes a sign-in form at open and posts it to another domain (sandbox form target)." },
          { where: "header", what: "helo=localhost, PTR none, SPF ~all softfail", why: "A throwaway sending server the domain does not authorise." },
          { where: "header", what: "compauth=fail, SCL 5", why: "Spam by Exchange's own score; delivered because of a user safe-sender setting." },
          { where: "body", what: "Generic greeting, no amount", why: "Bulk lure; nothing ties it to a real payment." },
        ],
        actions: ["purge", "block_sender", "block_url", ...(signed ? ["reset_users" as const] : []), "notify_user"],
        worksheet: ws(["spf"], ["dkim", "dmarc_alignment"]),
        evidence: { refs: [`att:${file}`, "ws:spfAuthorised", "ws:failed", "ws:sendingIp"], need: 2 },
      },
    });
  }

  // 6. The company's own domain spoofed from outside (DMARC p=none lets it through).
  {
    const r = R("p06");
    const id = "p06-own-spoof";
    const t = r.pick([
      { subject: "2027 salary review and bonus table", p: "The 2027 salary review and bonus table is now available for your department. Please download it and review your entry before Friday.", file: "Bonus_Table_2027.xlsm", type: "application/vnd.ms-excel.sheet.macroEnabled.12" },
      { subject: "Updated holiday policy - please acknowledge", p: "The updated holiday policy for 2027 is attached below. Please download it, enable editing and sign the acknowledgement on the last page.", file: "Holiday_Policy_2027.docm", type: "application/vnd.ms-word.document.macroEnabled.12" },
    ]);
    const ip = `203.0.113.${r.int(2, 15)}`;
    const total = r.int(40, 80);
    const href = `http://${ip}/dl/${t.file}`;
    const m = wrap({
      fromName: "HR Team", fromAddr: `hr@${w.domain}`, to: [u2.email, u4.email, u7.email], subject: t.subject,
      date: at(320), external: false,
      blocks: [
        { k: "img", alt: `${w.short} HR banner`, tone: "green", text: `${w.short} People`, sub: "Human Resources", link: "l1" },
        { k: "p", segs: ["Dear colleague,"] },
        { k: "p", segs: [t.p] },
        { k: "button", link: "l1", text: `Download ${t.file}`, tone: "green" },
        { k: "sig", lines: ["HR Team", w.org] },
      ],
      links: [{ id: "l1", text: `Download ${t.file}`, href }],
      attachments: [],
    });
    const trace = traceOf(w, r, u2.email, total);
    const size = r.int(48_000, 96_000);
    const dl: Click[] = r.next() < 0.6 ? (() => { const a = plusMin(m.date, r.int(5, 40)); return [{ user: r.pick(trace.recipients.slice(1)), at: a, kind: "link" as const, host: ip, proxy: "allowed" as const, posted: false,
      proxyLog: [{ at: a, method: "GET" as const, url: href, status: 200, bytes: size }] }]; })() : [];
    out.push({
      id, title: "Own domain spoofed from outside", verdict: "malicious", difficulty: "medium", kind: "Spoofing with a macro download",
      reporter: u2.email, reportNote: noteOf(r, ["Looks like it's from HR but HR uses the portal for this.", "Is HR sending this to everyone?", "It's from our own HR address, so I assume it's real, but the download looks odd."]), reportedAt: at(300), message: m,
      headers: headerSet(w, id, m, `hr@${w.domain}`, { spf: "fail", dkim: "none", dmarc: "fail", dmarcAction: "none", compauth: "fail", reason: "000" },
        { senderIp: ip, senderHelo: `WIN-${b64ish(id + seed, 11).toUpperCase()}`, senderPtr: "(none)", country: "RU" }),
      investigation: {
        trace, clicks: dl,
        sandbox: { "sbx:l1": urlReport(href, {
          requests: [{ method: "GET", url: href, status: 200, type: "download" }],
          finalTitle: "(no page: the response is a file download)", screenshot: "The browser's download bar with the file name", tls: null,
          download: { name: t.file, type: t.type, size, sha256: hex(id + seed + t.file, 64) } }) },
        domains: [companyFacts, { domain: ip, registered: null, registrar: "RIPE NCC allocation", mx: ["(n/a)"], spf: "(n/a)", dmarc: "(n/a)", a: ip, hosting: "VPS provider (AS49505)" }],
        required: ["headers", "link:l1", "trace", "clicks"],
      },
      answer: {
        summary: `Mail claiming to be HR at ${w.domain} came from an outside server (${ip}) that the company's SPF record does not list. SPF and DMARC failed, but the company's DMARC policy is p=none, so it was delivered to ${total} people. The link downloads a macro file over HTTP from a bare address.${dl.length ? " One user downloaded it: hand that endpoint to EDR." : ""} Also raise the DMARC policy finding.`,
        signs: [
          { where: "header", what: `From hr@${w.domain} but sent from ${ip}`, why: "The company's SPF lists only Microsoft 365 and its ITSM platform." },
          { where: "header", what: "SPF fail, no DKIM, DMARC fail with p=none", why: "Authentication failed; the domain's own p=none told Exchange not to act." },
          { where: "header", what: "helo=WIN-...", why: "A default Windows machine name on a rented server." },
          { where: "link", what: `http://${ip}/dl/${t.file}`, why: "A macro-enabled file over plain HTTP from a bare address." },
          { where: "body", what: "No [External] tag", why: "The tag rule keys on the sender domain, which is forged." },
        ],
        actions: ["purge", "block_url", ...(dl.length ? ["check_hosts" as const] : []), "notify_user"],
        worksheet: ws(["spf", "dmarc_alignment"], ["dkim"]),
        evidence: { refs: ["ws:sendingIp", "ws:spfAuthorised", "ws:dmarcPolicy", "ws:failed", "link:l1", "sbx:l1"], need: 2 },
      },
    });
  }

  // 7. OAuth consent lure: the link is the real Microsoft sign-in host.
  {
    const r = R("p07");
    const id = "p07-oauth";
    const app = r.pick([{ name: "DocuView Pro", dom: "docuview-pro.io" }, { name: "FileSync Viewer", dom: "filesync-viewer.com" }, { name: "PDF Review Online", dom: "pdfreview-online.app" }]);
    const clientId = `${hex(id + seed + "c1", 8)}-${hex(id + "c2", 4)}-${hex(id + "c3", 4)}-${hex(id + "c4", 4)}-${hex(id + "c5", 12)}`;
    const doc = r.pick(["Ops_Handover_Dec.docx", "Budget_2027_v3.xlsx", "Board_Pack_Draft.pdf"]);
    const total = r.int(5, 14);
    const href = `https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=${clientId}&response_type=code&redirect_uri=https%3A%2F%2Fapp.${app.dom}%2Fauth%2Fcallback&scope=Mail.Read%20Mail.Send%20Files.Read.All%20offline_access&prompt=consent`;
    const age = r.int(7, 20);
    const m = wrap({
      fromName: app.name, fromAddr: `notifications@${app.dom}`, to: [u1.email], subject: `${u0.name} sent you "${doc}" to review`,
      date: at(380), external: true,
      blocks: [
        { k: "img", alt: `${app.name} logo`, tone: "teal", text: app.name, sub: "Review documents in Office 365" },
        { k: "p", segs: [`${u0.name} has asked you to review a document.`] },
        { k: "facts", rows: [["Document", doc], ["Message", "Please review before the meeting."]] },
        { k: "button", link: "l1", text: "Review in Office 365", tone: "teal" },
        { k: "small", segs: [`You will be asked to sign in with your work account and allow ${app.name} to open the file.`] },
      ],
      links: [{ id: "l1", text: "Review in Office 365", href }],
      attachments: [],
    });
    const trace = traceOf(w, r, u1.email, total);
    const consented = r.next() < 0.5;
    const cAt = plusMin(m.date, r.int(5, 50));
    const clicks: Click[] = consented ? [{ user: r.pick(trace.recipients.slice(1).length ? trace.recipients.slice(1) : trace.recipients), at: cAt, kind: "link", host: "login.microsoftonline.com", proxy: "allowed", posted: true,
      signIn: { at: plusMin(m.date, r.int(51, 70)), ip: "203.0.113.121", country: "United States", result: "success", app: `${app.name} (consent granted: Mail.Read, Mail.Send, Files.Read.All)` },
      proxyLog: [
        { at: cAt, method: "GET", url: href, status: 200, bytes: 48_211 },
        { at: plusSec(cAt, 20), method: "POST", url: "https://login.microsoftonline.com/common/login", status: 200, bytes: 30_118 },
        { at: plusSec(cAt, 31), method: "POST", url: "https://login.microsoftonline.com/common/Consent/Set", status: 302, bytes: 1_204 },
        { at: plusSec(cAt, 32), method: "GET", url: `https://app.${app.dom}/auth/callback?code=${b64ish(id + "code", 24)}`, status: 200, bytes: 2_310 },
      ] }] : [];
    out.push({
      id, title: "OAuth consent lure (illicit app)", verdict: "malicious", difficulty: "hard", kind: "Consent phishing",
      reporter: u1.email, reportNote: noteOf(r, [`${hi(u0)} says they never sent me anything. The link goes to the real Microsoft login though.`, "The link is a real Microsoft page, so is it safe?", "Asked me to allow an app, I didn't. Is that a problem?"]), reportedAt: at(340), message: m,
      headers: headerSet(w, id, m, `bounces+${hex(id, 6)}@em.${app.dom}`, { spf: "pass", dkim: "pass", dkimD: app.dom, dkimS: "s1", dmarc: "pass", compauth: "pass", reason: "100" },
        { senderIp: "198.51.100.150", senderHelo: `o1.em.${app.dom}`, senderPtr: `o1.em.${app.dom}`, country: "US" }, [["List-Unsubscribe", `<https://${app.dom}/unsubscribe/${hex(id, 10)}>`]]),
      investigation: {
        trace, clicks,
        sandbox: { "sbx:l1": urlReport(href, {
          finalTitle: "Sign in to your account", screenshot: "The Microsoft work-account sign-in page asking for an email address; nothing past the sign-in without an account",
          requests: [{ method: "GET", url: href, status: 200, type: "document" }, { method: "GET", url: "https://aadcdn.msftauth.net/shared/1.0/content/js/ConvergedLogin.js", status: 200, type: "script" }],
          formAction: "https://login.microsoftonline.com/common/login", tls: dvCert("stamp2.login.microsoftonline.com", "2026-09-14", "Microsoft Azure RSA TLS Issuing CA 03") }) },
        domains: [
          { domain: app.dom, registered: daysBefore(base, age), registrar: "Porkbun LLC", mx: [`mx.em.${app.dom}`], spf: "v=spf1 include:sendgrid.net ~all", dmarc: "v=DMARC1; p=none", a: "203.0.113.120", hosting: "App hosting (AS16509)",
            txt: [[`em.${app.dom}`, "v=spf1 include:sendgrid.net ~all"], [`s1._domainkey.${app.dom}`, dkimKey(app.dom)]] },
          { domain: "microsoftonline.com", registered: "1991-05-02", registrar: "MarkMonitor Inc.", mx: ["(n/a)"], spf: "(n/a)", dmarc: "(n/a)", a: "192.0.2.80", hosting: "Microsoft Corporation (AS8075)" },
        ],
        required: ["link:l1", `domain:${app.dom}`, "clicks"],
      },
      answer: {
        summary: `The button opens the real Microsoft sign-in page, but asks for consent for an unknown app (${app.name}, a new domain) to read and send mail and read every file, with a long-lived token. Authentication of the mail passes (the app's own domain sent it). Nothing steals a password and MFA does not stop it.${consented ? " One user granted the consent: revoke the app's grant and the user's sessions (a password reset alone leaves the token)." : ""}`,
        signs: [
          { where: "link", what: "scope=Mail.Read Mail.Send Files.Read.All offline_access", why: "A document viewer has no need to read and send mail; offline_access survives a password change." },
          { where: "link", what: `redirect_uri=app.${app.dom}`, why: "The code goes to a new domain." },
          { where: "link", what: "Host is login.microsoftonline.com", why: "A real host (the sandbox shows the genuine sign-in page) does not make the request safe; read the query." },
          { where: "body", what: "Named colleague as sender", why: "The lure uses a real colleague's name; ask them." },
          ...(consented ? [{ where: "clicks" as const, what: "Consent granted to the app", why: "The app holds a token to the mailbox: revoke it." }] : []),
        ],
        actions: ["purge", "block_sender", ...(consented ? ["reset_users" as const] : []), "notify_user"],
        worksheet: ws([], ["domain_age"]),
        evidence: { refs: ["link:l1", `domain:${app.dom}`, "clicks"], need: 2 },
      },
    });
  }

  // 8. Voicemail lure with a password-protected ZIP (malware delivery).
  {
    const r = R("p08");
    const id = "p08-zip";
    const dom = r.pick(["voip-cloudmsg.net", "vm-notify-center.com", "fax2mail-online.net"]);
    const isFax = dom.startsWith("fax");
    const file = isFax ? `FAX_${r.int(1000, 9999)}_scan.zip` : `VM_${r.int(1000, 9999)}_message.zip`;
    const js = file.replace(".zip", ".js");
    const pw = String(r.int(1000, 9999));
    const phone = `+44 20 7946 0${r.int(100, 999)}`;
    const total = r.int(6, 15);
    const dll = `${b64ish(id + seed + "dll", 8).toLowerCase()}.dll`;
    const m = wrap({
      fromName: isFax ? "Fax to Mail" : "Voice Message", fromAddr: `${isFax ? "fax" : "voicemail"}@${dom}`, to: [it.email], subject: isFax ? `Fax received from ${phone} (3 pages)` : `New voice message from ${phone} (0:${r.int(20, 59)})`,
      date: at(450), external: true,
      blocks: [
        { k: "brand", name: isFax ? "Fax to Mail" : "Cloud Voicemail", tone: "amber" },
        { k: "facts", rows: [["From", phone], [isFax ? "Pages" : "Length", isFax ? "3" : "0:47"], ["Received", "Today"]] },
        { k: "p", segs: [`The ${isFax ? "document" : "recording"} is attached. Archive password: ${pw}`] },
      ],
      links: [], attachments: [att(id + seed, file, "application/zip", r.int(200_000, 400_000))],
    });
    const trace = traceOf(w, r, it.email, total);
    const opened = r.next() < 0.5 ? [{ user: r.pick(trace.recipients.slice(1)), at: plusMin(m.date, r.int(5, 60)), kind: "attachment" as const, host: "(opened on the endpoint)", proxy: "allowed" as const, posted: false }] : [];
    const a0 = m.attachments[0];
    out.push({
      id, title: "Voicemail or fax ZIP with a password", verdict: "malicious", difficulty: "easy", kind: "Malware delivery",
      reporter: it.email, reportNote: noteOf(r, [`We don't use a ${isFax ? "fax" : "voicemail"} service that emails attachments.`, "Can you check this attachment?", "Someone on my team already opened one of these."]), reportedAt: at(430), message: m,
      headers: headerSet(w, id, m, m.fromAddr, { spf: "none", dkim: "none", dmarc: "none", compauth: "fail", reason: "001" },
        { senderIp: "198.51.100.77", senderHelo: `mail.${dom}`, senderPtr: "(none)", country: "VN" }, [], 4),
      investigation: {
        trace, clicks: opened,
        sandbox: { [`att:${file}`]: {
          target: file, env: `${FILE_ENV}; archive opened with the password from the message body (${pw})`,
          file: { type: "Zip archive data, encrypted (ZipCrypto)", size: a0.size, sha256: a0.sha256, contents: [`${js}  (JScript, 9,214 bytes)`] },
          processes: [
            { pid: 4180, ppid: 912, image: "explorer.exe", cmd: "C:\\Windows\\explorer.exe" },
            { pid: 7344, ppid: 4180, image: "wscript.exe", cmd: `"C:\\Windows\\System32\\WScript.exe" "C:\\Users\\analyst\\AppData\\Local\\Temp\\Temp1_${file}\\${js}"` },
            { pid: 7520, ppid: 7344, image: "rundll32.exe", cmd: `"C:\\Windows\\System32\\rundll32.exe" C:\\Users\\analyst\\AppData\\Roaming\\${dll},DllRegisterServer` },
          ],
          dropped: [{ path: `C:\\Users\\analyst\\AppData\\Roaming\\${dll}`, size: 421_888, sha256: hex(id + seed + dll, 64) }],
          network: [
            { proto: "HTTP", dst: "203.0.113.33", port: 80, detail: `GET /c/${hex(id, 6)}.png from wscript.exe, 200, 421,888 bytes (a PE file, not an image)` },
            { proto: "TLS", dst: "203.0.113.33", port: 443, detail: "from rundll32.exe, no server name, every 60 s for the rest of the run" },
          ],
        } },
        domains: [{ domain: dom, registered: daysBefore(base, r.int(1, 4)), registrar: "Gname.com Pte. Ltd.", mx: ["(none)"], spf: "(no record)", dmarc: "(no record)", a: "198.51.100.77", hosting: "VPS provider (AS135905)" }],
        required: [`att:${file}`, `domain:${dom}`, "clicks"],
      },
      answer: {
        summary: `A brand-new domain with no SPF, DKIM or DMARC sends a ${isFax ? "fax" : "voicemail"} as a password-protected ZIP; the password is in the body so scanning cannot open it. The sandbox shows a script, not a recording, that downloads a DLL dressed as an image and runs it with rundll32, which then calls out every minute.${opened.length ? " One user opened it: hand that endpoint to EDR and look for wscript and rundll32 on it." : ""}`,
        signs: [
          { where: "attachment", what: `${file} with the password in the body`, why: "Encryption hides the content from scanning; the sandbox shows wscript.exe, then rundll32.exe loading a dropped DLL." },
          { where: "domain", what: `${dom}, days old, no SPF or DMARC`, why: "A throwaway sender." },
          { where: "body", what: "A service the company does not use", why: "The reporter knows the company's phone system." },
        ],
        actions: ["purge", "block_sender", ...(opened.length ? ["check_hosts" as const] : []), "notify_user"],
        worksheet: ws(["domain_age"], ["spf", "dkim", "dmarc_alignment"]),
        evidence: { refs: [`att:${file}`, `domain:${dom}`, "ws:failed", "ws:spfAuthorised"], need: 2 },
      },
    });
  }

  // ── Look-alikes that are fine ──

  // 9. Marketing newsletter: pushy, tracked links, bulk.
  {
    const r = R("b09");
    const id = "b09-newsletter";
    const ev = r.pick([{ name: "CloudSummit 2027", dom: "cloudsummit-events.com", city: "Amsterdam" }, { name: "SecOps World", dom: "secopsworld.com", city: "Lisbon" }, { name: "DataConf Europe", dom: "dataconf.eu", city: "Berlin" }]);
    const l1 = `https://click.mail.${ev.dom}/ls/click?upn=${b64ish(id + "a", 40)}`;
    const l2 = `https://click.mail.${ev.dom}/unsub?u=${hex(id + "u", 16)}`;
    const l3 = `https://${ev.dom}/preferences?u=${hex(id + "u", 16)}`;
    const m = wrap({
      fromName: ev.name, fromAddr: `hello@${ev.dom}`, to: [u4.email], subject: `LAST CHANCE: 60% off your ${ev.name} pass ends at midnight`,
      date: at(520), external: true,
      blocks: [
        { k: "img", alt: `${ev.name} banner`, tone: "red", text: ev.name, sub: `${ev.city}, 14 to 16 April`, link: "l1" },
        { k: "h", text: "Early-bird pricing ends tonight" },
        { k: "p", segs: ["Join 4,000 engineers for three days of talks and workshops. Your 60% discount expires at midnight."] },
        { k: "button", link: "l1", text: "Claim my discount", tone: "red" },
        { k: "small", segs: [{ link: "l2", text: "Unsubscribe" }, " · ", { link: "l3", text: "Manage preferences" }, ` · ${ev.name} BV, ${ev.city}`] },
      ],
      links: [{ id: "l1", text: "Claim my discount", href: l1 }, { id: "l2", text: "Unsubscribe", href: l2 }, { id: "l3", text: "Manage preferences", href: l3 }],
      attachments: [],
    });
    const cert = dvCert(ev.dom, daysBefore(base, r.int(60, 200)), "Sectigo RSA Domain Validation Secure Server CA");
    out.push({
      id, title: "Conference marketing newsletter", verdict: "spam", difficulty: "easy", kind: "Bulk marketing",
      reporter: u4.email, reportNote: noteOf(r, ["Very pushy, looks like a scam.", "Don't know this sender.", "Spam?"]), reportedAt: at(500), message: m,
      headers: headerSet(w, id, m, `bounce-${hex(id, 6)}@mail.${ev.dom}`, { spf: "pass", dkim: "pass", dkimD: ev.dom, dkimS: "mte1", dmarc: "pass", compauth: "pass", reason: "100" },
        { senderIp: "192.0.2.33", senderHelo: `mta-33.mail.${ev.dom}`, senderPtr: `mta-33.mail.${ev.dom}`, country: "NL" },
        [["List-Unsubscribe", `<${l2}>, <mailto:unsub@mail.${ev.dom}>`], ["List-Unsubscribe-Post", "List-Unsubscribe=One-Click"], ["Precedence", "bulk"]], 1, 6),
      investigation: {
        trace: traceOf(w, r, u4.email, r.int(2, 5)), clicks: [],
        sandbox: {
          "sbx:l1": urlReport(l1, { redirects: [{ url: l1, status: 302 }, { url: `https://${ev.dom}/tickets?promo=EARLY60`, status: 200 }], finalTitle: `Tickets | ${ev.name}`, screenshot: "A ticket page with three pass types, a countdown timer and a Buy button that goes to a card checkout on the same domain",
            requests: [{ method: "GET", url: l1, status: 302, type: "document" }, { method: "GET", url: `https://${ev.dom}/tickets?promo=EARLY60`, status: 200, type: "document" }, { method: "GET", url: `https://${ev.dom}/static/site.css`, status: 200, type: "stylesheet" }], tls: cert }),
          "sbx:l2": urlReport(l2, { finalTitle: `Unsubscribe | ${ev.name}`, screenshot: "A page asking to confirm unsubscribing the address, with one Confirm button", tls: dvCert(`click.mail.${ev.dom}`, cert.issued, cert.issuer) }),
          "sbx:l3": urlReport(l3, { finalTitle: `Email preferences | ${ev.name}`, screenshot: "Check boxes for newsletter topics and a Save button", tls: cert }),
        },
        domains: [{ domain: ev.dom, registered: "2016-09-02", registrar: "Key-Systems GmbH", mx: [`mx.${ev.dom}`], spf: `v=spf1 include:mail.${ev.dom} -all`, dmarc: "v=DMARC1; p=reject", a: "192.0.2.34", hosting: "Event platform hosting (AS16509)",
          txt: [[`mail.${ev.dom}`, "v=spf1 ip4:192.0.2.32/29 -all"], [`mte1._domainkey.${ev.dom}`, dkimKey(ev.dom)]] }],
        required: ["headers", `domain:${ev.dom}`],
      },
      answer: {
        summary: "A long-standing event organizer's marketing mail, signed and aligned for its own domain, with a working one-click unsubscribe. Pushy, not malicious: Exchange already rated it bulk (BCL 6). Tell the user to unsubscribe or block the sender in Outlook.",
        signs: [
          { where: "header", what: "BCL:6, Precedence: bulk, List-Unsubscribe", why: "Marks of a legitimate bulk sender." },
          { where: "domain", what: `${ev.dom} since 2016, DMARC p=reject`, why: "An established sender that protects its own domain." },
          { where: "link", what: `Links decode to click.mail.${ev.dom}`, why: "Its own tracking domain; the sandbox lands on its ticket page, no sign-in requested." },
        ],
        actions: ["notify_user"],
        worksheet: ws([]),
        evidence: { refs: ["ws:dkimAligned", "ws:spfAligned", "ws:dmarcPolicy", `domain:${ev.dom}`, "sbx:l1", "headers"], need: 2 },
      },
    });
  }

  // 10. A real IT notice from the company's ticketing system: the mirror of #1.
  {
    const r = R("b10");
    const id = "b10-real-it";
    const inc = `INC00${r.int(90000, 99999)}`;
    const days = r.int(3, 10);
    const href = `https://passwordreset.${w.domain}/`;
    const m = wrap({
      fromName: `${w.short} IT Service Desk`, fromAddr: `itservicedesk@${w.domain}`, to: [u7.email], subject: `Your password expires in ${days} days (${inc})`,
      date: at(600), external: false,
      blocks: [
        { k: "img", alt: `${w.short} IT logo`, tone: "blue", text: `${w.short} IT`, sub: "Service Desk" },
        { k: "p", segs: [`Hello ${hi(u7)},`] },
        { k: "p", segs: [`Your network password expires in ${days} days. Change it from any company laptop with Ctrl+Alt+Del, or on the self-service page:`] },
        { k: "p", segs: [{ link: "l1", text: `https://passwordreset.${w.domain}` }] },
        { k: "p", segs: ["IT will never ask for your password by email or phone."] },
        { k: "sig", lines: [`${w.short} IT Service Desk`, `Ticket ${inc}`] },
      ],
      links: [{ id: "l1", text: `https://passwordreset.${w.domain}`, href }],
      attachments: [],
    });
    out.push({
      id, title: "Real password-expiry notice from IT", verdict: "legitimate", difficulty: "medium", kind: "Internal notification",
      reporter: u7.email, reportNote: noteOf(r, ["Got a password email after the phishing training. Is this one real?", "Password expiry email, real or not?", "This looks exactly like the example from the awareness training, it must be a trick."]), reportedAt: at(560), message: m,
      headers: headerSet(w, id, m, `itservicedesk@${w.domain}`, { spf: "pass", dkim: "pass", dkimD: w.domain, dkimS: "sn1", dmarc: "pass", compauth: "pass", reason: "100" },
        { senderIp: "192.0.2.61", senderHelo: `${stem}.service-now.com`, senderPtr: "outbound-61.service-now.com", country: "GB" }),
      investigation: {
        trace: traceOf(w, r, u7.email, 1), clicks: [],
        sandbox: { "sbx:l1": urlReport(href, {
          redirects: [{ url: href, status: 302 }, { url: `https://login.microsoftonline.com/${w.tenant}/oauth2/authorize?client_id=${hex(w.id + "sspr", 8)}-sspr`, status: 200 }],
          finalTitle: "Sign in to your account", screenshot: `The Microsoft work-account sign-in page with the ${w.short} company banner, before the self-service reset form`,
          requests: [{ method: "GET", url: href, status: 302, type: "document" }, { method: "GET", url: `https://login.microsoftonline.com/${w.tenant}/oauth2/authorize?client_id=${hex(w.id + "sspr", 8)}-sspr`, status: 200, type: "document" }],
          formAction: "https://login.microsoftonline.com/common/login", tls: dvCert(`passwordreset.${w.domain}`, daysBefore(base, r.int(40, 300))) }) },
        domains: [companyFacts],
        required: ["headers", "link:l1"],
      },
      answer: {
        summary: "The company's ticketing system (allowed in the SPF record through include:service-now.com) sent a ticket-numbered reminder, signed for the company domain. The link is the company's own self-service page, not rewritten by Safe Links (own domain), and it hands off to the company's real tenant sign-in.",
        signs: [
          { where: "header", what: `Sent from 192.0.2.61 (${stem}.service-now.com), inside include:service-now.com`, why: "The company's own ITSM platform, listed in its SPF record." },
          { where: "header", what: `DKIM d=${w.domain}, selector sn1, key published`, why: "Signed with the company's key: aligned, so DMARC passes." },
          { where: "link", what: `passwordreset.${w.domain}, text and target agree`, why: "No hidden destination; the sandbox lands on the company's tenant sign-in." },
          { where: "body", what: "Ticket number and no password request", why: "Can be checked in the ITSM portal." },
        ],
        actions: ["notify_user"],
        worksheet: ws([]),
        evidence: { refs: ["ws:sendingIp", "ws:spfAuthorised", "ws:dkimDomain", "ws:dkimAligned", "link:l1", "sbx:l1", `domain:${w.domain}`], need: 2 },
      },
    });
  }

  // 11. The company's own awareness test.
  {
    const r = R("s11");
    const id = "s11-awareness";
    const lure = r.pick([
      { from: "Parcel Delivery", dom: "parcel-tracking-update.com", subject: "We missed you: reschedule your delivery", p: "We tried to deliver your parcel today but nobody was available. A redelivery fee of GBP 1.99 applies.", btn: "Reschedule delivery" },
      { from: "Rewards Team", dom: "staff-rewards-portal.com", subject: "You have a GBP 50 gift card waiting", p: `As a thank-you for this year, ${w.short} staff can claim a GBP 50 gift card until Friday.`, btn: "Claim my gift card" },
    ]);
    const href = `https://${lure.dom}/r/${hex(id + seed, 12)}?rid=${hex(u6.email, 10)}`;
    const m = wrap({
      fromName: lure.from, fromAddr: `notice@${lure.dom}`, to: [u6.email], subject: lure.subject,
      date: at(700), external: true,
      blocks: [
        { k: "brand", name: lure.from, tone: "amber" },
        { k: "p", segs: [lure.p] },
        { k: "button", link: "l1", text: lure.btn, tone: "amber" },
      ],
      links: [{ id: "l1", text: lure.btn, href }],
      attachments: [],
    });
    out.push({
      id, title: "Company awareness simulation", verdict: "simulation", difficulty: "medium", kind: "Awareness test",
      reporter: u6.email, reportNote: noteOf(r, ["Scam?", "Is this one of the security team's tests?", "This one looks really dangerous, please block it for everyone."]), reportedAt: at(690), message: m,
      headers: headerSet(w, id, m, `notice@${lure.dom}`, { spf: "pass", dkim: "pass", dkimD: lure.dom, dkimS: "sim1", dmarc: "pass", compauth: "pass", reason: "100" },
        { senderIp: "198.51.100.10", senderHelo: "sim-mta-10.awareness-platform.example", senderPtr: "sim-mta-10.awareness-platform.example", country: "IE" },
        [["X-ThreatSim-ID", `${hex(id + seed, 8)}-campaign-Q4`], ["X-Campaign-Origin", "awareness-platform.example"]]),
      investigation: {
        trace: traceOf(w, r, u6.email, r.int(180, 300)), clicks: [],
        sandbox: { "sbx:l1": urlReport(href, {
          redirects: [{ url: href, status: 302 }, { url: `https://${lure.dom}/landing/learn?c=${hex(id, 6)}`, status: 200 }],
          finalTitle: "Security awareness: what to look for", screenshot: `A training page with the ${w.short} logo listing the clues in the message just opened, and a note that the visit was recorded for the campaign`,
          requests: [{ method: "GET", url: href, status: 302, type: "document" }, { method: "GET", url: `https://${lure.dom}/landing/learn?c=${hex(id, 6)}`, status: 200, type: "document" }],
          tls: leCert(lure.dom, daysBefore(base, r.int(20, 70))) }) },
        domains: [{ domain: lure.dom, registered: "2025-02-17", registrar: "NameCheap, Inc.", mx: ["(none)"], spf: "v=spf1 ip4:198.51.100.0/27 -all", dmarc: "v=DMARC1; p=reject", a: "198.51.100.12", hosting: "Awareness platform landing pages",
          txt: [[`sim1._domainkey.${lure.dom}`, dkimKey(lure.dom)]] }],
        required: ["headers"],
      },
      answer: {
        summary: "The security team's own awareness test: sent from the simulation platform's server with its X-ThreatSim-ID header, to most of the company; the link lands on the platform's training page. Do not purge or block it (that breaks the test); thank the user for reporting.",
        signs: [
          { where: "header", what: "X-ThreatSim-ID and X-Campaign-Origin", why: "The awareness platform stamps every simulation." },
          { where: "header", what: "Sent from sim-mta-10.awareness-platform.example", why: "The awareness vendor's mail server." },
          { where: "trace", what: "Hundreds of recipients at once", why: "Campaign size of a planned test." },
        ],
        actions: ["notify_user"],
        worksheet: ws([]),
        evidence: { refs: ["headers", "trace", "sbx:l1", `domain:${lure.dom}`], need: 2 },
      },
    });
  }

  // 12. An expected e-signature request from the company's real e-sign provider.
  {
    const r = R("b12");
    const id = "b12-esign";
    const dom = "signflow.com";
    const partner = r.pick(["Harlow Advisory", "Kestrel Audit", "Westmere Legal"]);
    const docName = r.pick(["NDA", "Master Services Agreement", "Data Processing Addendum"]);
    const href = `https://eu.${dom}/Signing/EmailStart.aspx?a=${hex(id + "a" + seed, 32)}&acct=${hex(w.id, 32)}`;
    const m = wrap({
      fromName: "Legal via SignFlow", fromAddr: `dse@eu.${dom}`, to: [f0.email], subject: `Please sign: ${docName} - ${w.short} and ${partner}`,
      date: at(760), external: true,
      blocks: [
        { k: "img", alt: "SignFlow logo", tone: "green", text: "SignFlow", sub: "Electronic signatures" },
        { k: "p", segs: [`${w.short} Legal sent you a document to review and sign.`] },
        { k: "facts", rows: [["Document", `${docName} - ${w.short} and ${partner}.pdf`], ["Sender", `legal@${w.domain}`], ["Envelope", hex(id + seed, 8).toUpperCase()]] },
        { k: "button", link: "l1", text: "Review document", tone: "green" },
        { k: "small", segs: ["Do not share this email. Alternate signing: go to signflow.com, choose Access documents and enter the security code ", hex(id + "sc", 10).toUpperCase(), "."] },
      ],
      links: [{ id: "l1", text: "Review document", href }],
      attachments: [],
    });
    out.push({
      id, title: "Expected e-signature request", verdict: "legitimate", difficulty: "hard", kind: "Business service notification",
      reporter: f0.email, reportNote: noteOf(r, ["E-sign emails are used in attacks all the time. Is this safe?", "Is this real?", "Never heard of SignFlow, looks like a scam."]), reportedAt: at(740), message: m,
      headers: headerSet(w, id, m, `bounces@eu.${dom}`, { spf: "pass", dkim: "pass", dkimD: dom, dkimS: "s1", dmarc: "pass", compauth: "pass", reason: "100" },
        { senderIp: "192.0.2.12", senderHelo: `mailout-eu.${dom}`, senderPtr: `mailout-eu.${dom}`, country: "DE" }),
      investigation: {
        trace: traceOf(w, r, f0.email, 1), clicks: [],
        sandbox: { "sbx:l1": urlReport(href, {
          finalTitle: "SignFlow", screenshot: `The SignFlow signing page showing the envelope from ${w.short} Legal, the document name and a Continue button; no password asked`,
          requests: [{ method: "GET", url: href, status: 200, type: "document" }, { method: "GET", url: `https://eu.${dom}/Signing/scripts/signing.min.js`, status: 200, type: "script" }],
          tls: dvCert(`eu.${dom}`, daysBefore(base, r.int(60, 300))) }) },
        domains: [{ domain: dom, registered: "2009-03-30", registrar: "MarkMonitor Inc.", mx: [`mx.${dom}`], spf: "v=spf1 include:_spf.signflow.com -all", dmarc: "v=DMARC1; p=reject", a: "192.0.2.13", hosting: "SignFlow, Inc. (own network)",
          txt: [[`eu.${dom}`, "v=spf1 include:_spf.signflow.com -all"], [`s1._domainkey.${dom}`, dkimKey(dom)]] }],
        required: [`domain:${dom}`, "link:l1"],
      },
      answer: {
        summary: `The company's real e-signature provider, sending from its own long-standing domain with p=reject; SPF passes for eu.${dom} and DKIM aligns. The envelope names the company's legal team and a partner the company works with (${partner}). Confirm with Legal if in doubt; nothing in it is malicious.`,
        signs: [
          { where: "domain", what: `${dom} since 2009, p=reject`, why: "The provider's real domain, fully protected." },
          { where: "link", what: `Link decodes to eu.${dom}`, why: "The provider's own signing page; the sandbox shows no password request." },
          { where: "body", what: `Sender legal@${w.domain}`, why: "An internal team you can call to confirm." },
        ],
        actions: ["notify_user"],
        worksheet: ws([]),
        evidence: { refs: [`domain:${dom}`, "link:l1", "sbx:l1", "ws:dkimAligned", "ws:dmarcPolicy", "ws:spfAuthorised"], need: 2 },
      },
    });
  }

  // 13. Hard: a kit that cloaks. The sandbox gets a harmless landing page; the user who clicked got a sign-in page elsewhere.
  {
    const r = R("p13");
    const id = "p13-cloak";
    const brand = r.pick([{ name: "Invoicely Hub", dom: "invoicely-hub.com" }, { name: "Billsway", dom: "billsway-app.com" }, { name: "Ledgerline", dom: "ledgerline-pay.com" }]);
    const kit = r.pick(["docs-signin-portal.com", "secure-docview.net", "viewer-auth-cloud.com"]);
    const age = r.int(30, 55), kitAge = r.int(1, 4);
    const invNo = `INV-${r.int(30000, 39999)}`;
    const amount = `EUR ${r.int(2, 19)},${String(r.int(0, 999)).padStart(3, "0")}.${String(r.int(0, 99)).padStart(2, "0")}`;
    const ip = `203.0.113.${r.int(150, 179)}`;
    const token = hex(id + seed, 14);
    const href = `https://${brand.dom}/i/${token}`;
    const kitUrl = `https://${kit}/auth/?doc=${token}&e=${b64ish(f1.email, 18)}`;
    const total = r.int(4, 11);
    const m = wrap({
      fromName: `${brand.name} on behalf of Carden Facilities`, fromAddr: `invoices@${brand.dom}`, to: [f1.email], subject: `Invoice ${invNo} from Carden Facilities (${amount})`,
      date: at(150), external: true,
      blocks: [
        { k: "brand", name: brand.name, tone: "blue", tagline: "Invoices and payments" },
        { k: "p", segs: [`Carden Facilities sent you invoice ${invNo}.`] },
        { k: "facts", rows: [["Amount due", amount], ["Due date", "15 Dec 2026"], ["Reference", invNo]] },
        { k: "button", link: "l1", text: "View invoice", tone: "blue" },
        { k: "small", segs: [`Sent with ${brand.name}. Questions about this invoice? Reply to this email to contact Carden Facilities.`] },
      ],
      links: [{ id: "l1", text: "View invoice", href }],
      attachments: [],
    });
    const trace = traceOf(w, r, f1.email, total);
    const pool = trace.recipients.length > 1 ? trace.recipients.slice(1) : trace.recipients;
    const victim = r.pick(pool);
    const cAt = plusMin(m.date, r.int(6, 25));
    const signed = r.next() < 0.6;
    const clicks: Click[] = [{
      user: victim, at: cAt, kind: "link", host: brand.dom, proxy: "allowed", posted: true,
      ...(signed ? { signIn: { at: plusMin(cAt, r.int(4, 20)), ip: `198.51.100.${r.int(100, 139)}`, country: r.pick(["Netherlands", "United States"]), result: "success" as const, app: "OfficeHome" } } : {}),
      proxyLog: [
        { at: cAt, method: "GET", url: href, status: 302, bytes: 318 },
        { at: plusSec(cAt, 1), method: "GET", url: kitUrl, status: 200, bytes: 22_904 },
        { at: plusSec(cAt, 2), method: "GET", url: `https://${kit}/auth/assets/app.js`, status: 200, bytes: 58_115 },
        { at: plusSec(cAt, 44), method: "POST", url: `https://${kit}/auth/submit.php`, status: 302, bytes: 377 },
        { at: plusSec(cAt, 45), method: "GET", url: `https://${brand.dom}/files/${invNo}.pdf`, status: 200, bytes: 84_120 },
      ],
    }];
    out.push({
      id, title: "Invoice link that cloaks from the sandbox", verdict: "malicious", difficulty: "hard", kind: "Credential harvesting (cloaked kit)",
      reporter: f1.email, reportNote: noteOf(r, ["We don't use this invoicing service and I don't know Carden Facilities.", "Can you check this invoice link?", "I ran the link through the scanner and it was only a product website, so it's probably fine?"]), reportedAt: at(120), message: m,
      headers: headerSet(w, id, m, `bounce@${brand.dom}`, { spf: "pass", dkim: "pass", dkimS: "k1", dmarc: "pass", compauth: "pass", reason: "100" },
        { senderIp: ip, senderHelo: `mail.${brand.dom}`, senderPtr: `mail.${brand.dom}`, country: "US" }),
      investigation: {
        trace, clicks,
        sandbox: { "sbx:l1": urlReport(href, {
          redirects: [{ url: href, status: 302 }, { url: `https://${brand.dom}/`, status: 200 }],
          finalTitle: `${brand.name} | Simple invoicing for small teams`, screenshot: "A product landing page with pricing plans and a Start free trial button; no sign-in form",
          requests: [{ method: "GET", url: href, status: 302, type: "document" }, { method: "GET", url: `https://${brand.dom}/`, status: 200, type: "document" }, { method: "GET", url: `https://${brand.dom}/static/site.css`, status: 200, type: "stylesheet" }],
          tls: leCert(brand.dom, daysBefore(base, r.int(5, 20))) }) },
        domains: [
          { domain: brand.dom, registered: daysBefore(base, age), registrar: "NameCheap, Inc.", mx: [`mail.${brand.dom}`], spf: `v=spf1 ip4:${ip} -all`, dmarc: "v=DMARC1; p=none", a: ip, hosting: "Vultr Holdings (AS20473)",
            txt: [[`k1._domainkey.${brand.dom}`, dkimKey(brand.dom)]] },
          { domain: kit, registered: daysBefore(base, kitAge), registrar: "Gname.com Pte. Ltd.", mx: ["(none)"], spf: "(no record)", dmarc: "(no record)", a: `203.0.113.${r.int(180, 199)}`, hosting: "Cloud hosting behind a CDN (AS13335)" },
        ],
        required: ["link:l1", "sbx:l1", "clicks", `domain:${kit}`],
      },
      answer: {
        summary: `The invoice link checks who is visiting. The sandbox (a hosting-range address) was sent to ${brand.name}'s harmless landing page, but the proxy log shows ${victim} was sent from the same link to ${kit} (registered ${kitAge} day${kitAge === 1 ? "" : "s"} ago), posted a form there, and was then handed a decoy PDF. Mail authentication passes for ${brand.dom}, which the attacker controls.${signed ? " The account then signed in from an outside address: reset it and revoke sessions." : ""}`,
        signs: [
          { where: "link", what: `Sandbox: ${brand.dom}/i/... 302 to the ${brand.name} home page`, why: "A clean-looking result only proves what the sandbox was shown." },
          { where: "clicks", what: `Proxy: the same link 302 to ${kit}, then POST /auth/submit.php`, why: "The real user reached a different final domain and sent a form: the kit cloaks from scanners." },
          { where: "domain", what: `${kit} registered ${kitAge} day${kitAge === 1 ? "" : "s"} ago`, why: "The credential page sits on a throwaway domain." },
          { where: "header", what: "SPF, DKIM and DMARC pass for the invoicing domain", why: "The attacker runs the sending domain; authentication cannot tell intent." },
          ...(signed ? [{ where: "clicks" as const, what: "Sign-in after the form post", why: "The password works for the attacker: reset and revoke." }] : []),
        ],
        actions: ["purge", "block_sender", "block_url", ...(signed ? ["reset_users" as const] : []), "notify_user"],
        worksheet: ws([], ["domain_age"]),
        evidence: { refs: ["sbx:l1", "clicks", `domain:${kit}`], need: 2 },
      },
    });
  }

  // 14. Medium: executive impersonation from an attacker domain that passes SPF, DKIM and DMARC.
  {
    const r = R("p14");
    const id = "p14-exec";
    const boss = w.users.find(u => /manager|lead|head|director/i.test(u.title)) ?? u1;
    const target = [u2, u3, u4, u5].find(u => u.email !== boss.email) ?? u2;
    const dom = r.pick([`${stem}-group.com`, `${stem}-hq.com`, `${stem}-global.com`, `team-${stem}.com`]);
    const free = r.pick(["protonmail.com", "outlook.com", "gmx.com"]);
    const age = r.int(2, 9);
    const ip = `203.0.113.${r.int(100, 140)}`;
    const ask = r.pick([
      { subject: "Quick favour", p: "Are you at your desk? I'm in back-to-back meetings and need a quick favour today. I need five gift cards of GBP 100 each for a client thank-you, I'll pay you back this afternoon. Can you sort it in the next hour?" },
      { subject: "Are you available?", p: "Are you available for a confidential task? We are closing a supplier deal and I need a transfer arranged before 3 pm. Please keep it between us until it's announced, and reply with your mobile number so I can send the details." },
    ]);
    const m = wrap({
      fromName: boss.name, fromAddr: `${boss.login}@${dom}`, to: [target.email], replyTo: `${boss.login.replace(/\W/g, "")}.office@${free}`, subject: ask.subject,
      date: at(55), external: true,
      blocks: [
        { k: "p", segs: [`Hi ${hi(target)},`] },
        { k: "p", segs: [ask.p] },
        { k: "sig", lines: [boss.name, `${boss.title}, ${w.short}`, "Sent from my phone"] },
      ],
      links: [], attachments: [],
    });
    out.push({
      id, title: "Senior colleague impersonation from a look-alike that passes every check", verdict: "malicious", difficulty: "medium", kind: "Business email compromise (executive impersonation)",
      reporter: target.email, reportNote: noteOf(r, [`${hi(boss)} doesn't usually write like this. Is it really them?`, "Is this real? It looks urgent.", "It's from my manager and it passed all the checks, so I was going to do it, but I want to be sure."]), reportedAt: at(40), message: m,
      headers: headerSet(w, id, m, `${boss.login}@${dom}`, { spf: "pass", dkim: "pass", dkimS: "mail", dmarc: "pass", compauth: "pass", reason: "100" },
        { senderIp: ip, senderHelo: `mail.${dom}`, senderPtr: `mail.${dom}`, country: "US", mailer: "iPhone Mail (22B91)" }),
      investigation: {
        trace: traceOf(w, r, target.email, 1), clicks: [], sandbox: {},
        domains: [
          { domain: dom, registered: daysBefore(base, age), registrar: "NameCheap, Inc.", mx: [`mail.${dom}`], spf: `v=spf1 ip4:${ip} -all`, dmarc: `v=DMARC1; p=reject; rua=mailto:dmarc@${dom}`, a: ip, hosting: "Mail hosting VPS (AS63949)",
            txt: [[`mail._domainkey.${dom}`, dkimKey(dom)]] },
          freeFacts(free), companyFacts,
        ],
        required: ["headers", `domain:${dom}`],
      },
      answer: {
        summary: `${boss.name}'s real name with an address on ${dom}, a domain registered ${age} day${age === 1 ? "" : "s"} ago that only contains the company's name, not ${w.domain}. The attacker set up SPF, DKIM and even DMARC p=reject for it, so every check passes; replies go to a free mailbox. Urgency and secrecy, no link or file: the request is the attack. Confirm with the manager by phone or Teams.`,
        signs: [
          { where: "header", what: `From ${boss.login}@${dom}, not @${w.domain}`, why: "The display name is the manager's; the domain is not the company's." },
          { where: "header", what: `Reply-To ${m.replyTo}`, why: "Replies leave for a free mailbox the attacker reads." },
          { where: "domain", what: `${dom} registered ${age} day${age === 1 ? "" : "s"} ago, with p=reject`, why: "A fresh domain with full authentication: passing checks prove the domain, not the person." },
          { where: "body", what: "Urgency, secrecy, gift cards or a transfer", why: "The classic executive-impersonation request." },
        ],
        actions: ["purge", "block_sender", "notify_user"],
        worksheet: ws(["reply_to", "domain_age"], ["display_name"]),
        evidence: { refs: ["ws:fromDomain", "ws:failed", `domain:${dom}`], need: 2 },
      },
    });
  }

  // 15. Medium: a legitimate newsletter that FAILS SPF for an honest reason (an ESP missing from SPF); DKIM aligns, DMARC passes.
  {
    const r = R("b15");
    const id = "b15-esp-spf";
    const p = r.pick([{ name: "Harbourline Pensions", dom: "harbourlinepensions.com" }, { name: "Meridian Benefits", dom: "meridianbenefits.com" }, { name: "Clearwater Health Cover", dom: "clearwaterhealth.com" }]);
    const esp = "sendwave.net";
    const espIp = `198.51.100.${r.int(66, 78)}`;
    const total = r.int(60, 140);
    const href = `https://www.${p.dom}/members/enrolment-2027?utm_source=newsletter&utm_medium=email&utm_campaign=dec26`;
    const pref = `https://www.${p.dom}/members/preferences?m=${hex(id + seed, 12)}`;
    const m = wrap({
      fromName: p.name, fromAddr: `news@${p.dom}`, to: [u3.email], subject: "Your 2027 enrolment window opens on Monday",
      date: at(300), external: true,
      blocks: [
        { k: "img", alt: `${p.name} logo`, tone: "teal", text: p.name, sub: "Member news, December 2026", link: "l1" },
        { k: "h", text: "2027 enrolment opens Monday" },
        { k: "p", segs: [`As a member through ${w.org}, you can review your cover and contributions for 2027 from Monday 14 December to Friday 8 January. You do not need to do anything if you want to keep your current choices.`] },
        { k: "button", link: "l1", text: "Read about 2027 enrolment", tone: "teal" },
        { k: "small", segs: [`You receive this because your employer offers ${p.name} cover. `, { link: "l2", text: "Email preferences" }] },
      ],
      links: [{ id: "l1", text: "Read about 2027 enrolment", href }, { id: "l2", text: "Email preferences", href: pref }],
      attachments: [],
    });
    const cert = dvCert(`www.${p.dom}`, daysBefore(base, r.int(60, 250)));
    const espFacts: DomainFacts = { domain: esp, registered: "2012-05-21", registrar: "MarkMonitor Inc.", mx: [`mx.${esp}`], spf: "v=spf1 ip4:198.51.100.64/28 -all", dmarc: "v=DMARC1; p=reject", a: "198.51.100.65", hosting: "Sendwave email delivery (AS394717)" };
    out.push({
      id, title: "Benefits newsletter that fails SPF but passes DMARC", verdict: "legitimate", difficulty: "medium", kind: "Service newsletter (honest SPF failure)",
      reporter: u3.email, reportNote: noteOf(r, [`${p.name} never wrote to me at work before. Is this real?`, "Is this one OK?", "The security banner says it failed a check, so I think it's a scam."]), reportedAt: at(270), message: m,
      headers: headerSet(w, id, m, `news@${p.dom}`, { spf: "fail", dkim: "pass", dkimS: "sw1", dmarc: "pass", compauth: "pass", reason: "100" },
        { senderIp: espIp, senderHelo: `mta${espIp.split(".")[3]}.${esp}`, senderPtr: `mta${espIp.split(".")[3]}.${esp}`, country: "IE" },
        [["List-Unsubscribe", `<${pref}>`], ["Feedback-ID", `${hex(id, 6)}:dec26:newsletter:${esp}`]], 1, 3),
      investigation: {
        trace: traceOf(w, r, u3.email, total), clicks: [],
        sandbox: {
          "sbx:l1": urlReport(href, { finalTitle: `2027 enrolment | ${p.name}`, screenshot: "An article about the enrolment window, a timeline graphic and a Members sign-in button in the page header",
            requests: [{ method: "GET", url: href, status: 200, type: "document" }, { method: "GET", url: `https://www.${p.dom}/static/main.css`, status: 200, type: "stylesheet" }], tls: cert }),
          "sbx:l2": urlReport(pref, { finalTitle: `Email preferences | ${p.name}`, screenshot: "Check boxes for member news topics and a Save button", tls: cert }),
        },
        domains: [
          { domain: p.dom, registered: "2008-10-06", registrar: "Key-Systems GmbH", mx: [`${p.dom.replace(/\./g, "-")}.mail.protection.outlook.com`], spf: "v=spf1 include:spf.protection.outlook.com -all", dmarc: `v=DMARC1; p=quarantine; rua=mailto:dmarc@${p.dom}`, a: "192.0.2.180", hosting: `${p.name} (own site)`,
            txt: [[`sw1._domainkey.${p.dom}`, dkimKey(p.dom + "sw1")], [`selector1._domainkey.${p.dom}`, dkimKey(p.dom)]] },
          espFacts,
        ],
        required: ["headers", `domain:${p.dom}`],
      },
      answer: {
        summary: `${p.name}, a long-standing provider, sends its newsletter through an email service (${esp}) that its SPF record does not list, so SPF fails for ${p.dom}. The message is DKIM-signed by ${p.dom} itself (selector sw1, key published), so DKIM passes and aligns and DMARC passes: Exchange delivered it on that basis. A configuration slip at the provider, not an attack. Tell the user it is real.`,
        signs: [
          { where: "header", what: `Sending IP ${espIp} (${esp}) is not in ${p.dom}'s SPF`, why: "SPF fails honestly: the provider forgot to include its email service." },
          { where: "header", what: `DKIM d=${p.dom}, selector sw1, key in DNS`, why: "Signed by the From domain itself: aligned, so DMARC passes with one aligned pass." },
          { where: "domain", what: `${p.dom} since 2008, p=quarantine`, why: "An established sender that protects its domain." },
          { where: "link", what: `Links go to www.${p.dom}`, why: "Its own site; the sandbox shows an article, no form." },
        ],
        actions: ["notify_user"],
        worksheet: ws(["spf"]),
        evidence: { refs: ["ws:spfAuthorised", "ws:dkimDomain", "ws:dkimAligned", "ws:failed", `domain:${p.dom}`, "sbx:l1"], need: 2 },
      },
    });
  }

  // Fill the computed worksheet truth from the headers and the DNS records.
  for (const s of out) {
    const a = authFacts(s.investigation.domains, s.headers);
    Object.assign(s.answer.worksheet, {
      sendingIp: a.ip, returnPathDomain: a.rp, fromDomain: a.from, dkimDomain: a.d,
      spfAuthorised: a.spf === "pass" ? "yes" : a.spf === "none" ? "no_record" : "no",
      spfAligned: a.spfAligned ? "yes" : "no",
      dkimAligned: a.d === "none" ? "no_signature" : a.dkimAligned ? "yes" : "no",
      dmarcPolicy: a.policy,
    });
  }
  return out;
}

// ── checks, as a server route answers them ───────────────────────────────────

/** SPF includes named in a zone's records, resolved one level at a time. */
function includesOf(domains: DomainFacts[], f: DomainFacts): [string, string][] {
  const out: [string, string][] = [];
  const queue = [f.spf, ...(f.txt ?? []).map(([, v]) => v)].filter(v => v.startsWith("v=spf1"));
  const seen = new Set<string>();
  while (queue.length) {
    const rec = queue.shift()!;
    for (const m of rec.matchAll(/include:(\S+)/g)) {
      const name = m[1];
      if (seen.has(name)) continue;
      seen.add(name);
      const v = txtAt(domains, name).find(x => x.startsWith("v=spf1"));
      if (v) { out.push([name, v]); queue.push(v); }
    }
  }
  return out;
}

/** One investigation step, as a server route would answer it in a shift. */
export function lookupPhish(s: PhishSample, step: StepKey): Lookup | null {
  if (step === "trace") return { kind: "trace", trace: s.investigation.trace };
  if (step === "clicks") return { kind: "clicks", clicks: s.investigation.clicks };
  if (step.startsWith("domain:")) {
    const d = registrable(step.slice(7));
    const facts = s.investigation.domains.find(x => x.domain === d) ?? null;
    return { kind: "domain", facts, includes: facts ? includesOf(s.investigation.domains, facts) : [] };
  }
  if (step.startsWith("link:")) { const l = s.message.links.find(x => x.id === step.slice(5)); return l ? { kind: "link", href: l.href } : null; }
  if (step.startsWith("sbx:") || step.startsWith("att:")) {
    const rep = s.investigation.sandbox[step];
    if (rep) return { kind: "sandbox", report: rep };
    const l = step.startsWith("sbx:") ? s.message.links.find(x => x.id === step.slice(4)) : undefined;
    if (l) return { kind: "sandbox", report: urlReport(l.href, { finalTitle: "(page did not load: connection reset)", screenshot: "(blank)", requests: [{ method: "GET", url: l.href, status: 0, type: "document" }], tls: null }) };
    const a = step.startsWith("att:") ? s.message.attachments.find(x => x.name === step.slice(4)) : undefined;
    return a ? { kind: "sandbox", report: { target: a.name, env: FILE_ENV, file: { type: a.type, size: a.size, sha256: a.sha256 }, processes: [], dropped: [], network: [] } } : null;
  }
  return null;
}

// ── grading ──────────────────────────────────────────────────────────────────

const normIp = (x: string) => x.trim().replace(/^\[|\]$/g, "");
const normDom = (x: string) => { const v = x.trim().toLowerCase().replace(/^.*@/, "").replace(/[<>]/g, "").replace(/\.$/, ""); return v === "" ? "" : v === "none" ? "none" : registrable(v); };
const failedText = (xs: FailedControl[]) => (xs.length ? xs.map(x => FAILED_LABEL[x].split(":")[0]).join(", ") : "None");
const optText = (field: string, v: string) => WS_FIELDS.find(f => f.key === field)?.options?.find(([k]) => k === v)?.[1] ?? (v || "(blank)");

/** Field by field: what the analyst wrote, what is true, right or not. */
export function gradeWorksheet(s: PhishSample, given: Partial<Worksheet> | undefined): WorksheetRow[] {
  const t = s.answer.worksheet;
  const g = given ?? {};
  const label = (k: string) => WS_FIELDS.find(f => f.key === k)?.label ?? k;
  const text = (k: "sendingIp" | "returnPathDomain" | "fromDomain" | "dkimDomain", norm: (x: string) => string): WorksheetRow => {
    const gv = String(g[k] ?? "");
    return { field: k, label: label(k), given: gv || "(blank)", expected: t[k], right: gv !== "" && norm(gv) === norm(t[k]) };
  };
  const pick = (k: "spfAuthorised" | "spfAligned" | "dkimAligned" | "dmarcPolicy"): WorksheetRow => {
    const gv = String(g[k] ?? "");
    return { field: k, label: label(k), given: optText(k, gv), expected: optText(k, t[k]), right: gv !== "" && gv === t[k] };
  };
  const chosen = (Array.isArray(g.failed) ? g.failed : []).filter((x): x is FailedControl => x in FAILED_LABEL);
  const real: FailedControl[] = chosen.filter(x => x !== "none");
  const { required, alsoOk } = t.failed;
  const failedRight = chosen.length > 0 && (chosen.includes("none") ? real.length === 0 && required.length === 0
    : required.every(x => real.includes(x)) && real.every(x => required.includes(x) || alsoOk.includes(x)));
  return [
    text("sendingIp", normIp), text("returnPathDomain", normDom), text("fromDomain", normDom), text("dkimDomain", normDom),
    pick("spfAuthorised"), pick("spfAligned"), pick("dkimAligned"), pick("dmarcPolicy"),
    { field: "failed", label: label("failed"), given: chosen.length ? failedText(chosen.includes("none") ? [] : real) : "(blank)", expected: failedText(required) + (alsoOk.length ? ` (also fine: ${failedText(alsoOk)})` : ""), right: failedRight },
  ];
}

/** The model worksheet and citations (tests, and the preview's "fill the right answer"). */
export function modelDecision(s: PhishSample): { worksheet: Worksheet; evidence: EvidenceRef[] } {
  const t = s.answer.worksheet;
  return { worksheet: { ...t, failed: t.failed.required.length ? [...t.failed.required] : ["none"], why: "" }, evidence: [...s.answer.evidence.refs] };
}

/**
 * Grade (Tal, 2026-12-08): the verdict 40 when it is backed by evidence ("confirmed"), 15 when it is right
 * but unsupported ("guess"), 0 when wrong; the worksheet 25 (per field); the response 20 (missing and
 * needless both cost); the investigation 15 (the checks the sample needs). A cited identifier counts only
 * when it is one of the sample's key identifiers and is real: a worksheet field filled correctly, or a
 * check that was actually run.
 */
export function gradePhishDecision(s: PhishSample, d: { verdict: PhishVerdict; actions: ResponseAction[]; worksheet?: Partial<Worksheet>; evidence?: EvidenceRef[] }, steps: StepKey[] = s.investigation.required) {
  const verdictRight = d.verdict === s.verdict;
  const want = new Set(s.answer.actions), got = new Set(d.actions);
  const missing = [...want].filter(a => !got.has(a));
  const extra = [...got].filter(a => !want.has(a));
  const actionScore = want.size ? Math.max(0, (want.size - missing.length - extra.length * 0.5) / want.size) : 1;
  const key = (x: string) => (x.startsWith("domain:") ? `domain:${registrable(x.slice(7))}` : x);
  const done = new Set(steps.map(key));
  const skipped = s.investigation.required.filter(x => !done.has(key(x)));
  const invScore = s.investigation.required.length ? 1 - skipped.length / s.investigation.required.length : 1;
  const rows = gradeWorksheet(s, d.worksheet);
  const wsScore = rows.filter(r => r.right).length / rows.length;
  const refs = new Set(s.answer.evidence.refs.map(key));
  const valid = [...new Set((d.evidence ?? []).map(key))].filter(e => refs.has(e) && (e.startsWith("ws:") ? rows.find(r => r.field === e.slice(3))?.right === true : done.has(e))) as EvidenceRef[];
  const status: EvidenceStatus = !verdictRight ? "wrong" : valid.length >= s.answer.evidence.need ? "confirmed" : "guess";
  const verdictPts = status === "confirmed" ? 40 : status === "guess" ? 15 : 0;
  return { score: Math.round(verdictPts + 25 * wsScore + 20 * actionScore + 15 * invScore), verdictRight, status, valid, rows, missing, extra, skipped };
}
