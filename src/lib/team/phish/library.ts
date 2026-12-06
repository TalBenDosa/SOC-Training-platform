/**
 * Reported-message library for the Tier-3 phishing-report window (Tal, 2026-12-06):
 * "users report phishing, the analyst sees their mail as they received it, investigates the header,
 * the visual and the domain, and decides".
 *
 * Every sample is the full message a user reported with the "Report phishing" button: the body as the
 * mail client shows it (structured blocks, rendered by React, never raw HTML), the links (wrapped by
 * Safe Links, as Defender for Office 365 rewrites them), the attachments and the raw Internet headers as
 * Exchange Online stamps them. What an analyst has to go and get is kept apart, in `investigation`:
 * domain and address lookups, the message trace, who clicked or opened it (proxy and sign-in logs) and
 * the sandbox report of each file. Real attacks and look-alikes that are fine sit side by side, and every
 * sample varies by seed (domains, lures, amounts, who clicked), so a learner cannot learn them by heart.
 *
 * All addresses are documentation ranges (RFC 5737) and all outside domains are invented; brands in the
 * lures are named as text only (no logos), the platform's own design draws them.
 */
import { COMPANY_ASSETS, COMPANY_PROFILES } from "@/lib/sim/companyProfilesMeta";
import { nameFromLogin } from "@/lib/logs/native/sources/_identity-common";

export type PhishVerdict = "malicious" | "spam" | "legitimate" | "simulation";
export const VERDICT_LABEL: Record<PhishVerdict, string> = {
  malicious: "Malicious (phishing)", spam: "Unwanted (spam or marketing)", legitimate: "Legitimate", simulation: "Phishing simulation (awareness test)",
};

export type ResponseAction = "purge" | "block_sender" | "block_url" | "reset_users" | "check_hosts" | "notify_user";
export const ACTION_LABEL: Record<ResponseAction, string> = {
  purge: "Remove the message from every mailbox",
  block_sender: "Block the sender domain",
  block_url: "Block the link domains at the proxy",
  reset_users: "Reset password and sessions of users who signed in",
  check_hosts: "Hand the endpoints that opened the file to EDR",
  notify_user: "Reply to the reporter",
};

/** Investigation steps the window records (the grade counts the ones a sample needs). */
export type StepKey = "headers" | "trace" | "clicks" | `domain:${string}` | `link:${string}` | `att:${string}`;

export interface MailLink { id: string; text: string; href: string; /** Safe Links rewrite, as the client shows it on hover. */ wrapped?: string }
export interface MailAttachment { name: string; type: string; size: number; sha256: string }
export type Seg = string | { link: string; text?: string };
export type Tone = "blue" | "green" | "slate" | "amber" | "violet" | "red" | "teal";
export type Block =
  | { k: "brand"; name: string; tone: Tone; tagline?: string }
  | { k: "h"; text: string }
  | { k: "p"; segs: Seg[] }
  | { k: "button"; link: string; text: string; tone: Tone }
  | { k: "qr"; link: string; caption: string }
  | { k: "facts"; rows: [string, string][] }
  | { k: "sig"; lines: string[] }
  | { k: "quote"; head: string; segs: Seg[] }
  | { k: "small"; segs: Seg[] }
  /** A remote picture: blocked until the reader allows pictures, as mail clients do. */
  | { k: "img"; alt: string; tone: Tone; text: string; sub?: string; link?: string };

export interface DomainFacts {
  /** A registrable domain or an IPv4 address. */
  domain: string;
  registered: string | null;
  registrar: string;
  mx: string[];
  spf: string;
  dmarc: string;
  a: string;
  hosting: string;
}

export interface Click {
  user: string; at: string; kind: "link" | "attachment"; host: string; proxy: "allowed" | "blocked";
  /** The browser sent a form (a password) to the page. */
  posted: boolean;
  signIn?: { at: string; ip: string; country: string; result: "success" | "failure"; app: string };
}
export interface Sandbox { verdict: "malicious" | "suspicious" | "clean"; behaviors: string[] }

export interface PhishSign { where: "header" | "body" | "link" | "attachment" | "domain" | "trace" | "clicks"; what: string; why: string }

export interface PhishSample {
  id: string;
  title: string;
  verdict: PhishVerdict;
  difficulty: "easy" | "medium" | "hard";
  kind: string;
  reporter: string;
  reportNote: string;
  reportedAt: string;
  message: {
    fromName: string; fromAddr: string; to: string[]; cc?: string[]; replyTo?: string; subject: string; date: string;
    external: boolean;
    blocks: Block[]; links: MailLink[]; attachments: MailAttachment[];
  };
  headers: [string, string][];
  /** What the analyst has to look up (served on request in a shift, never in the report itself). */
  investigation: {
    trace: { recipients: string[]; inbox: number; junk: number; quarantined: number };
    clicks: Click[];
    sandbox: Record<string, Sandbox>;
    domains: DomainFacts[];
    required: StepKey[];
  };
  answer: { summary: string; signs: PhishSign[]; actions: ResponseAction[] };
}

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

/** The registrable domain of a host (two labels), or the address itself. */
export function registrable(host: string): string {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "");
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return h;
  return h.split(".").slice(-2).join(".");
}
export const hostOf = (href: string) => { try { return new URL(href).hostname; } catch { return ""; } };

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

interface Auth { spf: "pass" | "fail" | "softfail" | "none"; dkim: "pass" | "fail" | "none"; dkimD?: string; dmarc: "pass" | "fail" | "none"; dmarcAction?: "none" | "quarantine" | "reject"; compauth: "pass" | "fail" | "softpass"; reason: string }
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
  const ar = `spf=${auth.spf} (sender IP is ${r.senderIp}) smtp.mailfrom=${mailFromDomain}; dkim=${auth.dkim}${auth.dkim === "pass" ? " (signature was verified)" : auth.dkim === "none" ? " (message not signed)" : " (signature did not verify)"} header.d=${auth.dkimD ?? (auth.dkim === "none" ? "none" : fromDomain)};dmarc=${auth.dmarc} action=${auth.dmarcAction ?? "none"} header.from=${fromDomain};compauth=${auth.compauth} reason=${auth.reason}`;
  const rspf = auth.spf === "pass" ? `Pass (protection.outlook.com: domain of ${mailFromDomain} designates ${r.senderIp} as permitted sender)`
    : auth.spf === "softfail" ? `SoftFail (protection.outlook.com: domain of transitioning ${mailFromDomain} discourages use of ${r.senderIp} as permitted sender)`
    : auth.spf === "fail" ? `Fail (protection.outlook.com: domain of ${mailFromDomain} does not designate ${r.senderIp} as permitted sender)`
    : `None (protection.outlook.com: ${mailFromDomain} does not designate permitted sender hosts)`;
  return [
    ...recv,
    ["Authentication-Results", ar],
    ["Received-SPF", `${rspf} receiver=protection.outlook.com; client-ip=${r.senderIp}; helo=${r.senderHelo}; pr=C`],
    ...(auth.dkim !== "none" ? [["DKIM-Signature", `v=1; a=rsa-sha256; c=relaxed/relaxed; d=${auth.dkimD ?? fromDomain}; s=${fnv(id) % 2 ? "s1" : "selector1"}; t=${Math.floor(t0.getTime() / 1000)}; h=From:To:Subject:Date:Message-ID:MIME-Version:Content-Type; bh=${b64ish(id + "bh", 43)}=; b=${b64ish(id + "b", 64)}`] as [string, string]] : []),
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

/** Clicks on a credential lure: none, a click the proxy blocked, or a click with a password and a sign-in from the attacker. */
function lureClicks(r: Rng, w: World, recipients: string[], host: string, sentAt: string, attackerIp: string, country: string, kind: Click["kind"] = "link"): Click[] {
  const roll = r.next();
  if (roll < 0.25) return [];
  const pool = recipients.length > 1 ? recipients.slice(1) : recipients;
  const u1 = r.pick(pool);
  const t1 = plusMin(sentAt, r.int(4, 30));
  if (roll < 0.5) return [{ user: u1, at: t1, kind, host, proxy: "allowed", posted: false }];
  const out: Click[] = [{ user: u1, at: t1, kind, host, proxy: "allowed", posted: true, signIn: { at: plusMin(t1, r.int(3, 25)), ip: attackerIp, country, result: "success", app: "OfficeHome" } }];
  if (roll > 0.8) out.push({ user: r.pick(pool.filter(x => x !== u1).length ? pool.filter(x => x !== u1) : pool), at: plusMin(t1, r.int(5, 40)), kind, host, proxy: "allowed", posted: false });
  return out;
}

/** The reporter's note: one that hints, one neutral, one that leans the wrong way. */
const noteOf = (r: Rng, notes: [string, string, string]) => r.pick(notes);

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
  const companyFacts: DomainFacts = { domain: w.domain, registered: "2004-06-11", registrar: "MarkMonitor Inc.", mx: [exo(w).protection], spf: "v=spf1 include:spf.protection.outlook.com include:service-now.com -all", dmarc: `v=DMARC1; p=none; rua=mailto:dmarc@${w.domain}`, a: w.officeIp, hosting: "Microsoft 365 (mail)" };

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
      links: [{ id: "l1", text: lure.btn, href: `https://${dom}/${lure.path}?u=${encodeURIComponent(u0.email)}&sid=${hex(id + seed, 16)}` }],
      attachments: [],
    });
    const trace = traceOf(w, r, u0.email, total);
    const clicks = lureClicks(r, w, trace.recipients, dom, m.date, `198.51.100.${r.int(100, 199)}`, r.pick(["Nigeria", "Netherlands", "United States"]));
    const signed = clicks.some(c => c.signIn?.result === "success");
    out.push({
      id, title: "IT lure from a look-alike domain", verdict: "malicious", difficulty: "easy", kind: "Credential harvesting",
      reporter: u0.email, reportNote: noteOf(r, ["IT never emails about this kind of thing. Is this real?", "Got this just now, please check.", "Probably fine, it has our logo, but I wanted to be sure."]), reportedAt: at(31), message: m,
      headers: headerSet(w, id, m, `bounce@${dom}`, { spf: "pass", dkim: "pass", dmarc: "pass", compauth: "pass", reason: "100" },
        { senderIp: ip, senderHelo: `mail.${dom}`, senderPtr: `mail.${dom}`, country: "US", mailer: "PHPMailer 6.9.1 (https://github.com/PHPMailer/PHPMailer)" }),
      investigation: {
        trace, clicks, sandbox: {},
        domains: [{ domain: dom, registered: daysBefore(base, age), registrar: r.pick(["NameSilo, LLC", "NameCheap, Inc.", "Hostinger Operations, UAB"]), mx: [`mail.${dom}`], spf: `v=spf1 ip4:${ip} -all`, dmarc: "v=DMARC1; p=none", a: ip, hosting: "DigitalOcean, LLC (AS14061)" }, companyFacts],
        required: ["headers", `domain:${dom}`, "link:l1", "trace", "clicks"],
      },
      answer: {
        summary: `A look-alike of the company's domain (${dom}, registered ${age} day${age === 1 ? "" : "s"} ago) sends an IT lure to ${total} people; the button opens a login page on the same domain. Authentication passes because the attacker owns the domain.${signed ? " One recipient entered a password and the account then signed in from the attacker's address: reset it." : clicks.length ? " A recipient opened the page but sent no password." : " Nobody clicked."}`,
        signs: [
          { where: "header", what: `From: servicedesk@${dom}`, why: `The company's IT mails from ${w.domain}; this domain only contains the company name.` },
          { where: "domain", what: `${dom} registered ${age} day${age === 1 ? "" : "s"} ago`, why: "A brand-new domain mailing many employees is a campaign, not IT." },
          { where: "header", what: "spf=pass, dkim=pass, dmarc=pass", why: "They prove only that the mail came from the domain it names, not that the domain is the company's." },
          { where: "link", what: `Safe Links decodes to ${dom}/${lure.path}`, why: "A sign-in page outside the company's sign-in service, with the user's address pre-filled." },
          { where: "header", what: "X-Mailer: PHPMailer", why: "A web script, not the company's ticketing system." },
          { where: "trace", what: `${total} recipients`, why: "The scope of the purge." },
          ...(signed ? [{ where: "clicks" as const, what: "Form post, then a sign-in from the attacker's address", why: "The password was given away: reset and revoke sessions." }] : []),
        ],
        actions: ["purge", "block_sender", "block_url", ...(signed ? ["reset_users" as const] : []), "notify_user"],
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
    const fake = r.pick(v.fakes);
    const age = r.int(5, 20);
    const inv = `${v.name.split(" ").map(x => x[0]).join("")}-${r.int(20000, 29999)}`;
    const amount = `GBP ${r.int(18, 96)},${String(r.int(0, 999)).padStart(3, "0")}.00`;
    const free = r.pick(["protonmail.com", "outlook.com", "gmx.com"]);
    const contact = r.pick(["Emma Rowe", "James Patel", "Sophie Klein"]);
    const m = wrap({
      fromName: `Accounts Receivable | ${v.name}`, fromAddr: `ar@${fake}`, to: [f0.email], cc: [f1.email], replyTo: `${realStem}.ar@${free}`,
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
      headers: headerSet(w, id, m, `ar@${fake}`, { spf: "pass", dkim: "none", dmarc: "none", compauth: "softpass", reason: "201" },
        { senderIp: ip, senderHelo: `smtp.${fake}`, senderPtr: `vps-${ip.split(".")[3]}.hosting.example`, country: "LT", mailer: "Microsoft Outlook 16.0" }),
      investigation: {
        trace: traceOf(w, r, f0.email, 2), clicks: [], sandbox: {},
        domains: [
          { domain: fake, registered: daysBefore(base, age), registrar: "Hostinger Operations, UAB", mx: [`mx1.${fake}`], spf: `v=spf1 ip4:${ip} ~all`, dmarc: "(no record)", a: ip, hosting: "Hostinger International (AS47583)" },
          { domain: v.real, registered: "2011-04-19", registrar: "MarkMonitor Inc.", mx: [`${v.real.replace(".", "-")}.mail.protection.outlook.com`], spf: "v=spf1 include:spf.protection.outlook.com -all", dmarc: "v=DMARC1; p=reject", a: "192.0.2.201", hosting: "Microsoft 365" },
          { domain: free, registered: "2013-08-14", registrar: "Gandi SAS", mx: [`mx.${free}`], spf: `v=spf1 include:_spf.${free} ~all`, dmarc: "v=DMARC1; p=quarantine", a: "192.0.2.77", hosting: "Free mail provider" },
        ],
        required: ["headers", `domain:${fake}`],
      },
      answer: {
        summary: `A copy of a real supplier thread from a ${age}-day-old look-alike (${fake}, not ${v.real}) asks finance to change bank details before a payment of ${amount}, and replies go to a free mailbox. No link or file: the request itself is the attack. Tell finance to confirm by phone with a number already on file.`,
        signs: [
          { where: "header", what: `Reply-To: ${realStem}.ar@${free}`, why: "Replies leave the supplier's domain for a free mailbox the attacker reads." },
          { where: "domain", what: `${fake} vs ${v.real}`, why: `A look-alike registered ${age} days ago.` },
          { where: "header", what: "dkim=none, dmarc=none", why: "The real supplier signs its mail and publishes p=reject." },
          { where: "body", what: "Bank change with a deadline", why: "The classic invoice-fraud request." },
          { where: "body", what: "Quoted earlier thread", why: "The attacker read a real thread (a mailbox at the supplier or here is compromised): worth a follow-up." },
        ],
        actions: ["purge", "block_sender", "notify_user"],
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
      links: [{ id: "l1", text: "Open document", href: `https://view.${shareDom}/v/${hex(id + seed, 10)}#${b64ish(id + "u", 16)}` }],
      attachments: [],
    });
    const trace = traceOf(w, r, u3.email, total);
    const clicks = lureClicks(r, w, trace.recipients, shareDom, m.date, "203.0.113.200", "Netherlands");
    const signed = clicks.some(c => c.signIn?.result === "success");
    out.push({
      id, title: "File share from a compromised partner mailbox", verdict: "malicious", difficulty: "hard", kind: "Credential harvesting (compromised supplier)",
      reporter: u3.email, reportNote: noteOf(r, [`I know ${pt.name.split(" ")[0]}, but I wasn't expecting this. The link asks me to sign in.`, "Not sure about this one.", `It's from ${pt.org}, we work with them every week. The page asked for my password, is that normal?`]), reportedAt: at(110), message: m,
      headers: headerSet(w, id, m, m.fromAddr, { spf: "pass", dkim: "pass", dmarc: "pass", compauth: "pass", reason: "100" },
        { senderIp: "192.0.2.144", senderHelo: "EUR03-AM7-obe.outbound.protection.outlook.com", senderPtr: "mail-am7eur03on2144.outbound.protection.outlook.com", country: "GB",
          origin: "PAXPR07MB8841.eurprd07.prod.outlook.com", originIp: "203.0.113.200" },
        [["X-MS-Exchange-Organization-OriginalClientIPAddress", "203.0.113.200"], ["X-Originating-IP", "[203.0.113.200]"]]),
      investigation: {
        trace, clicks, sandbox: {},
        domains: [
          { domain: pt.dom, registered: "2014-02-03", registrar: "Tucows Domains Inc.", mx: [`${pt.dom.replace(".", "-")}.mail.protection.outlook.com`], spf: "v=spf1 include:spf.protection.outlook.com -all", dmarc: "v=DMARC1; p=quarantine", a: "192.0.2.150", hosting: "Microsoft 365" },
          { domain: shareDom, registered: daysBefore(base, r.int(10, 30)), registrar: "NameCheap, Inc.", mx: ["(none)"], spf: "(no record)", dmarc: "(no record)", a: "203.0.113.17", hosting: "Cloud hosting, free tier" },
          { domain: "203.0.113.200", registered: null, registrar: "RIPE NCC allocation", mx: ["(n/a)"], spf: "(n/a)", dmarc: "(n/a)", a: "203.0.113.200", hosting: "M247 Europe SRL (AS9009), a VPN exit" },
        ],
        required: ["headers", "link:l1", `domain:${shareDom}`, "trace", "clicks"],
      },
      answer: {
        summary: `A real partner (${pt.dom}, known for years, all checks pass) sent a share notice to ${total} people here. The link goes to a new domain and the partner's client sent it from a VPN exit, not their office: the partner's mailbox is compromised. Tell the partner through a known contact.${signed ? " A recipient here entered a password and the account signed in from the same VPN exit: reset it." : ""}`,
        signs: [
          { where: "header", what: "spf, dkim, dmarc all pass", why: "The partner's own server sent it: the mailbox is taken over, so authentication cannot help." },
          { where: "link", what: `${shareDom}, a new domain`, why: "A share page on a fresh domain, not the partner's file service." },
          { where: "header", what: "X-Originating-IP 203.0.113.200", why: "The sender's client: a hosting provider's VPN exit, not the partner's office." },
          { where: "trace", what: `${total} recipients here`, why: "A partner sharing one letter with many staff is unusual." },
          ...(signed ? [{ where: "clicks" as const, what: "Sign-in from 203.0.113.200 after the form post", why: "The same infrastructure now holds a password here." }] : []),
        ],
        actions: ["purge", "block_url", ...(signed ? ["reset_users" as const] : []), "notify_user"],
      },
    });
  }

  // 4. QR code: the only link is in a picture.
  {
    const r = R("p04");
    const id = "p04-qr";
    const dom = r.pick(["secure-authportal.app", "mfa-verify-center.com", "account-reverify.net"]);
    const theme = r.pick([
      { name: "Account Security", sub: `${hi(u5)}, re-register your authenticator today`, h: "Multi-factor authentication re-registration required", p: `Your organization ${w.org} requires all users to re-register the authenticator app before 8 December. Scan the code with your phone camera to continue.` },
      { name: "Payroll Portal", sub: "Your December payslip is ready to view", h: "A new document is waiting in the payroll portal", p: `Payslips moved to the new payroll portal for ${w.org.replace(/\.$/, "")}. Scan the code with your phone to sign in and view December.` },
    ]);
    const total = r.int(12, 30);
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
      links: [{ id: "l1", text: "(QR code)", href: `https://login.${dom}/?id=${hex(id + seed, 12)}&e=${b64ish(u5.email, 20)}` }],
      attachments: [],
    });
    const trace = traceOf(w, r, u5.email, total);
    // A QR code is opened on a phone: no proxy record, only the sign-in.
    const clicks = lureClicks(r, w, trace.recipients, dom, m.date, `198.51.100.${r.int(100, 199)}`, "Netherlands").map(c => ({ ...c, proxy: "allowed" as const, host: `${dom} (from a phone, outside the proxy)` }));
    const signed = clicks.some(c => c.signIn?.result === "success");
    out.push({
      id, title: "QR code lure", verdict: "malicious", difficulty: "medium", kind: "Credential harvesting (QR code)",
      reporter: u5.email, reportNote: noteOf(r, ["There's only a QR code, no link. Should I scan it?", "Is this from us?", "I already scanned it on my phone but it asked for my password so I stopped."]), reportedAt: at(150), message: m,
      headers: headerSet(w, id, m, `bounce@notice.${dom}`, { spf: "pass", dkim: "fail", dkimD: `notice.${dom}`, dmarc: "fail", dmarcAction: "none", compauth: "softpass", reason: "202" },
        { senderIp: "203.0.113.61", senderHelo: `smtp.notice.${dom}`, senderPtr: "203-0-113-61.static.hosting.example", country: "NL" }),
      investigation: {
        trace, clicks, sandbox: {},
        domains: [{ domain: dom, registered: daysBefore(base, r.int(2, 8)), registrar: "Dynadot Inc", mx: [`mx.${dom}`], spf: "v=spf1 a mx ip4:203.0.113.61 ~all", dmarc: "v=DMARC1; p=none", a: "203.0.113.62", hosting: "M247 Europe SRL (AS9009)" }],
        required: ["link:l1", `domain:${dom}`, "clicks"],
      },
      answer: {
        summary: `A notice from a new domain hides its only link in a QR code, so it is opened on a personal phone, outside the company's link scanning and proxy. The proxy log cannot show who scanned it; the sign-in log can.${signed ? " One account signed in from the attacker's address after a scan: reset it." : ""}`,
        signs: [
          { where: "body", what: "The only link is in a QR code", why: "Moves the click to a phone the company does not protect." },
          { where: "link", what: `QR decodes to login.${dom}`, why: "Not the company's sign-in service; the user's address is encoded in the URL." },
          { where: "header", what: "Display name vs address", why: "The name claims a known sender, the address does not." },
          { where: "header", what: "dkim=fail, dmarc=fail (action=none)", why: "Delivered only because the sending domain's own policy is p=none." },
          { where: "clicks", what: "No proxy hits", why: "Phones scan outside the proxy: check the sign-in log instead." },
        ],
        actions: ["purge", "block_sender", "block_url", ...(signed ? ["reset_users" as const] : []), "notify_user"],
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
    const clicks = lureClicks(r, w, trace.recipients, "api.formsubmit-relay.net", m.date, `198.51.100.${r.int(100, 199)}`, "Brazil", "attachment");
    const signed = clicks.some(c => c.signIn?.result === "success");
    out.push({
      id, title: "HTML attachment login page", verdict: "malicious", difficulty: "easy", kind: "Credential harvesting (HTML attachment)",
      reporter: f1.email, reportNote: noteOf(r, ["We don't expect any payment from this sender.", "Couldn't open the attachment properly, it just shows a login.", "Is this the new bank portal?"]), reportedAt: at(240), message: m,
      headers: headerSet(w, id, m, `remit@${dom}`, { spf: "softfail", dkim: "none", dmarc: "none", compauth: "fail", reason: "001" },
        { senderIp: "198.51.100.212", senderHelo: "localhost", senderPtr: "(none)", country: "BR" }, [], 5),
      investigation: {
        trace, clicks,
        sandbox: { [file]: { verdict: "malicious", behaviors: [
          "Renders a sign-in form styled as a Microsoft 365 login, with the recipient's address pre-filled",
          "Password field posts to https://api.formsubmit-relay.net/f/" + hex(id, 8),
          "Script is base64-encoded and decoded at load (atob, document.write)",
          "No network requests until the form is submitted",
        ] } },
        domains: [
          { domain: dom, registered: daysBefore(base, r.int(20, 60)), registrar: "PDR Ltd. d/b/a PublicDomainRegistry.com", mx: ["(none)"], spf: "v=spf1 ~all", dmarc: "(no record)", a: "(no address)", hosting: "(not hosted)" },
          { domain: "formsubmit-relay.net", registered: daysBefore(base, r.int(30, 90)), registrar: "NameCheap, Inc.", mx: ["(none)"], spf: "(no record)", dmarc: "(no record)", a: "203.0.113.140", hosting: "Bulletproof hosting (AS204957)" },
        ],
        required: ["headers", `att:${file}`, "clicks"],
      },
      answer: {
        summary: `A generic payment notice with an HTML file that draws a sign-in page and posts the password to formsubmit-relay.net. Sent from a server that calls itself localhost with no valid authentication; Exchange already scored it SCL 5.${signed ? " One recipient submitted the form and the account signed in from Brazil: reset it." : ""}`,
        signs: [
          { where: "attachment", what: file, why: "Remittance advice comes as PDF or in the bank portal; an .html file opens a local login form (sandbox)." },
          { where: "header", what: "helo=localhost, PTR none, spf=softfail", why: "A throwaway sending server." },
          { where: "header", what: "compauth=fail, SCL 5", why: "Spam by Exchange's own score; delivered because of a user safe-sender setting." },
          { where: "body", what: "Generic greeting, no amount", why: "Bulk lure; nothing ties it to a real payment." },
        ],
        actions: ["purge", "block_sender", "block_url", ...(signed ? ["reset_users" as const] : []), "notify_user"],
      },
    });
  }

  // 6. The company's own domain spoofed from outside (DMARC p=none lets it through).
  {
    const r = R("p06");
    const id = "p06-own-spoof";
    const t = r.pick([
      { subject: "2027 salary review and bonus table", p: "The 2027 salary review and bonus table is now available for your department. Please download it and review your entry before Friday.", file: "Bonus_Table_2027.xlsm" },
      { subject: "Updated holiday policy - please acknowledge", p: "The updated holiday policy for 2027 is attached below. Please download it, enable editing and sign the acknowledgement on the last page.", file: "Holiday_Policy_2027.docm" },
    ]);
    const ip = `203.0.113.${r.int(2, 15)}`;
    const total = r.int(40, 80);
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
      links: [{ id: "l1", text: `Download ${t.file}`, href: `http://${ip}/dl/${t.file}` }],
      attachments: [],
    });
    const trace = traceOf(w, r, u2.email, total);
    const dl = r.next() < 0.6 ? [{ user: r.pick(trace.recipients.slice(1)), at: plusMin(m.date, r.int(5, 40)), kind: "link" as const, host: ip, proxy: "allowed" as const, posted: false }] : [];
    out.push({
      id, title: "Own domain spoofed from outside", verdict: "malicious", difficulty: "medium", kind: "Spoofing with a macro download",
      reporter: u2.email, reportNote: noteOf(r, ["Looks like it's from HR but HR uses the portal for this.", "Is HR sending this to everyone?", "It's from our own HR address, so I assume it's real, but the download looks odd."]), reportedAt: at(300), message: m,
      headers: headerSet(w, id, m, `hr@${w.domain}`, { spf: "fail", dkim: "none", dmarc: "fail", dmarcAction: "none", compauth: "fail", reason: "000" },
        { senderIp: ip, senderHelo: `WIN-${b64ish(id + seed, 11).toUpperCase()}`, senderPtr: "(none)", country: "RU" }),
      investigation: {
        trace, clicks: dl, sandbox: {},
        domains: [companyFacts, { domain: ip, registered: null, registrar: "RIPE NCC allocation", mx: ["(n/a)"], spf: "(n/a)", dmarc: "(n/a)", a: ip, hosting: "VPS provider (AS49505), serves the file over plain HTTP" }],
        required: ["headers", "link:l1", "trace", "clicks"],
      },
      answer: {
        summary: `Mail claiming to be HR at ${w.domain} came from an outside server. SPF and DMARC failed, but the company's DMARC policy is p=none, so it was delivered to ${total} people. The link downloads a macro file over HTTP from a bare address.${dl.length ? " One user downloaded it: hand that endpoint to EDR." : ""} Also raise the DMARC policy finding.`,
        signs: [
          { where: "header", what: `From hr@${w.domain} but sent from ${ip}`, why: "The company's mail leaves from Microsoft 365, never from an outside host." },
          { where: "header", what: "spf=fail, dmarc=fail action=none", why: "Authentication failed; the domain's p=none told Exchange not to act." },
          { where: "header", what: "helo=WIN-...", why: "A default Windows machine name on a rented server." },
          { where: "link", what: `http://${ip}/dl/${t.file}`, why: "A macro-enabled file over plain HTTP from a bare address." },
          { where: "body", what: "No [External] tag", why: "The tag rule keys on the sender domain, which is spoofed." },
        ],
        actions: ["purge", "block_url", ...(dl.length ? ["check_hosts" as const] : []), "notify_user"],
      },
    });
  }

  // 7. OAuth consent phishing: the link is the real Microsoft sign-in host.
  {
    const r = R("p07");
    const id = "p07-oauth";
    const app = r.pick([{ name: "DocuView Pro", dom: "docuview-pro.io" }, { name: "FileSync Viewer", dom: "filesync-viewer.com" }, { name: "PDF Review Online", dom: "pdfreview-online.app" }]);
    const clientId = `${hex(id + seed + "c1", 8)}-${hex(id + "c2", 4)}-${hex(id + "c3", 4)}-${hex(id + "c4", 4)}-${hex(id + "c5", 12)}`;
    const doc = r.pick(["Ops_Handover_Dec.docx", "Budget_2027_v3.xlsx", "Board_Pack_Draft.pdf"]);
    const total = r.int(5, 14);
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
      links: [{ id: "l1", text: "Review in Office 365", href: `https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=${clientId}&response_type=code&redirect_uri=https%3A%2F%2Fapp.${app.dom}%2Fauth%2Fcallback&scope=Mail.Read%20Mail.Send%20Files.Read.All%20offline_access&prompt=consent` }],
      attachments: [],
    });
    const trace = traceOf(w, r, u1.email, total);
    const consented = r.next() < 0.5;
    const clicks: Click[] = consented ? [{ user: r.pick(trace.recipients.slice(1).length ? trace.recipients.slice(1) : trace.recipients), at: plusMin(m.date, r.int(5, 50)), kind: "link", host: "login.microsoftonline.com", proxy: "allowed", posted: true,
      signIn: { at: plusMin(m.date, r.int(51, 70)), ip: "198.51.100.150", country: "United States", result: "success", app: `${app.name} (consent granted: Mail.Read, Mail.Send, Files.Read.All)` } }] : [];
    out.push({
      id, title: "OAuth consent lure (illicit app)", verdict: "malicious", difficulty: "hard", kind: "Consent phishing",
      reporter: u1.email, reportNote: noteOf(r, [`${hi(u0)} says they never sent me anything. The link goes to the real Microsoft login though.`, "The link is a real Microsoft page, so is it safe?", "Asked me to allow an app, I didn't. Is that a problem?"]), reportedAt: at(340), message: m,
      headers: headerSet(w, id, m, `bounces+${hex(id, 6)}@em.${app.dom}`, { spf: "pass", dkim: "pass", dkimD: app.dom, dmarc: "pass", compauth: "pass", reason: "100" },
        { senderIp: "198.51.100.150", senderHelo: `o1.em.${app.dom}`, senderPtr: `o1.em.${app.dom}`, country: "US" }, [["List-Unsubscribe", `<https://${app.dom}/unsubscribe/${hex(id, 10)}>`]]),
      investigation: {
        trace, clicks, sandbox: {},
        domains: [
          { domain: app.dom, registered: daysBefore(base, r.int(7, 20)), registrar: "Porkbun LLC", mx: [`mx.em.${app.dom}`], spf: "v=spf1 include:sendgrid.net ~all", dmarc: "v=DMARC1; p=none", a: "203.0.113.120", hosting: "App hosting (AS16509)" },
          { domain: "microsoftonline.com", registered: "1991-05-02", registrar: "MarkMonitor Inc.", mx: ["(n/a)"], spf: "(n/a)", dmarc: "(n/a)", a: "192.0.2.80", hosting: "Microsoft Corporation (AS8075)" },
        ],
        required: ["link:l1", `domain:${app.dom}`, "clicks"],
      },
      answer: {
        summary: `The button opens the real Microsoft sign-in page, but asks for consent for an unknown app (${app.name}, a new domain) to read and send mail and read every file, with a long-lived token. Nothing steals a password and MFA does not stop it.${consented ? " One user granted the consent: revoke the app's grant and the user's sessions (a password reset alone leaves the token)." : ""}`,
        signs: [
          { where: "link", what: "scope=Mail.Read Mail.Send Files.Read.All offline_access", why: "A document viewer has no need to read and send mail; offline_access survives a password change." },
          { where: "link", what: `redirect_uri=app.${app.dom}`, why: "The code goes to a new domain." },
          { where: "link", what: "Host is login.microsoftonline.com", why: "A real host does not make the request safe; read the query." },
          { where: "body", what: "Named colleague as sender", why: "The lure uses a real colleague's name; ask them." },
          ...(consented ? [{ where: "clicks" as const, what: "Consent granted to the app", why: "The app holds a token to the mailbox: revoke it." }] : []),
        ],
        actions: ["purge", "block_sender", ...(consented ? ["reset_users" as const] : []), "notify_user"],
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
    const pw = String(r.int(1000, 9999));
    const phone = `+44 20 7946 0${r.int(100, 999)}`;
    const total = r.int(6, 15);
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
    out.push({
      id, title: "Voicemail or fax ZIP with a password", verdict: "malicious", difficulty: "easy", kind: "Malware delivery",
      reporter: it.email, reportNote: noteOf(r, [`We don't use a ${isFax ? "fax" : "voicemail"} service that emails attachments.`, "Can you check this attachment?", "Someone on my team already opened one of these."]), reportedAt: at(430), message: m,
      headers: headerSet(w, id, m, m.fromAddr, { spf: "none", dkim: "none", dmarc: "none", compauth: "fail", reason: "001" },
        { senderIp: "198.51.100.77", senderHelo: `mail.${dom}`, senderPtr: "(none)", country: "VN" }, [], 4),
      investigation: {
        trace, clicks: opened,
        sandbox: { [file]: { verdict: "malicious", behaviors: [
          `Encrypted ZIP; opened with the password from the body (${pw})`,
          `Contains ${file.replace(".zip", ".js")} (a JScript file, not ${isFax ? "a PDF" : "audio"})`,
          "wscript.exe runs the script, which downloads a DLL from 203.0.113.33 to %APPDATA%",
          "rundll32.exe loads the DLL; beaconing to 203.0.113.33:443 every 60 seconds",
        ] } },
        domains: [{ domain: dom, registered: daysBefore(base, r.int(1, 4)), registrar: "Gname.com Pte. Ltd.", mx: ["(none)"], spf: "(no record)", dmarc: "(no record)", a: "198.51.100.77", hosting: "VPS provider (AS135905)" }],
        required: [`att:${file}`, `domain:${dom}`, "clicks"],
      },
      answer: {
        summary: `A brand-new domain with no authentication sends a ${isFax ? "fax" : "voicemail"} as a password-protected ZIP; the password is in the body so scanning cannot open it. The sandbox shows a script that downloads and runs a DLL.${opened.length ? " One user opened it: hand that endpoint to EDR and look for wscript and rundll32 on it." : ""}`,
        signs: [
          { where: "attachment", what: `${file} with the password in the body`, why: "Encryption hides the content from scanning; the sandbox shows a script, not a recording." },
          { where: "domain", what: `${dom}, days old, no SPF or DMARC`, why: "A throwaway sender." },
          { where: "body", what: "A service the company does not use", why: "The reporter knows the company's phone system." },
        ],
        actions: ["purge", "block_sender", ...(opened.length ? ["check_hosts" as const] : []), "notify_user"],
      },
    });
  }

  // ── Look-alikes that are fine ──

  // 9. Marketing newsletter: pushy, tracked links, bulk.
  {
    const r = R("b09");
    const id = "b09-newsletter";
    const ev = r.pick([{ name: "CloudSummit 2027", dom: "cloudsummit-events.com", city: "Amsterdam" }, { name: "SecOps World", dom: "secopsworld.com", city: "Lisbon" }, { name: "DataConf Europe", dom: "dataconf.eu", city: "Berlin" }]);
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
      links: [
        { id: "l1", text: "Claim my discount", href: `https://click.mail.${ev.dom}/ls/click?upn=${b64ish(id + "a", 40)}` },
        { id: "l2", text: "Unsubscribe", href: `https://click.mail.${ev.dom}/unsub?u=${hex(id + "u", 16)}` },
        { id: "l3", text: "Manage preferences", href: `https://${ev.dom}/preferences?u=${hex(id + "u", 16)}` },
      ],
      attachments: [],
    });
    out.push({
      id, title: "Conference marketing newsletter", verdict: "spam", difficulty: "easy", kind: "Bulk marketing",
      reporter: u4.email, reportNote: noteOf(r, ["Very pushy, looks like a scam.", "Don't know this sender.", "Spam?"]), reportedAt: at(500), message: m,
      headers: headerSet(w, id, m, `bounce-${hex(id, 6)}@mail.${ev.dom}`, { spf: "pass", dkim: "pass", dkimD: ev.dom, dmarc: "pass", compauth: "pass", reason: "100" },
        { senderIp: "192.0.2.33", senderHelo: `mta-33.mail.${ev.dom}`, senderPtr: `mta-33.mail.${ev.dom}`, country: "NL" },
        [["List-Unsubscribe", `<https://click.mail.${ev.dom}/unsub?u=${hex(id + "u", 16)}>, <mailto:unsub@mail.${ev.dom}>`], ["List-Unsubscribe-Post", "List-Unsubscribe=One-Click"], ["Precedence", "bulk"]], 1, 6),
      investigation: {
        trace: traceOf(w, r, u4.email, r.int(2, 5)), clicks: [], sandbox: {},
        domains: [{ domain: ev.dom, registered: "2016-09-02", registrar: "Key-Systems GmbH", mx: [`mx.${ev.dom}`], spf: `v=spf1 include:mail.${ev.dom} -all`, dmarc: "v=DMARC1; p=reject", a: "192.0.2.34", hosting: "Event platform hosting (AS16509)" }],
        required: ["headers", `domain:${ev.dom}`],
      },
      answer: {
        summary: "A long-standing event organizer's marketing mail, signed and aligned for its own domain, with a working one-click unsubscribe. Pushy, not malicious: Exchange already rated it bulk (BCL 6). Tell the user to unsubscribe or block the sender in Outlook.",
        signs: [
          { where: "header", what: "BCL:6, Precedence: bulk, List-Unsubscribe", why: "Marks of a legitimate bulk sender." },
          { where: "domain", what: `${ev.dom} since 2016, DMARC p=reject`, why: "An established sender that protects its own domain." },
          { where: "link", what: `Links decode to click.mail.${ev.dom}`, why: "Its own tracking domain; no sign-in requested." },
        ],
        actions: ["notify_user"],
      },
    });
  }

  // 10. A real IT notice from the company's ticketing system: the mirror of #1.
  {
    const r = R("b10");
    const id = "b10-real-it";
    const inc = `INC00${r.int(90000, 99999)}`;
    const days = r.int(3, 10);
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
      links: [{ id: "l1", text: `https://passwordreset.${w.domain}`, href: `https://passwordreset.${w.domain}/` }],
      attachments: [],
    });
    out.push({
      id, title: "Real password-expiry notice from IT", verdict: "legitimate", difficulty: "medium", kind: "Internal notification",
      reporter: u7.email, reportNote: noteOf(r, ["Got a password email after the phishing training. Is this one real?", "Password expiry email, real or not?", "This looks exactly like the phishing example from training, it must be fake."]), reportedAt: at(560), message: m,
      headers: headerSet(w, id, m, `itservicedesk@${w.domain}`, { spf: "pass", dkim: "pass", dkimD: w.domain, dmarc: "pass", compauth: "pass", reason: "100" },
        { senderIp: "192.0.2.61", senderHelo: `${stem}.service-now.com`, senderPtr: "outbound-61.service-now.com", country: "GB" }),
      investigation: {
        trace: traceOf(w, r, u7.email, 1), clicks: [], sandbox: {},
        domains: [companyFacts],
        required: ["headers", "link:l1"],
      },
      answer: {
        summary: "The company's ticketing system (allowed in the SPF record) sent a ticket-numbered reminder, signed for the company domain. The link is the company's own self-service page, not rewritten by Safe Links (own domain), and the mail asks for nothing.",
        signs: [
          { where: "header", what: `Sent from ${stem}.service-now.com, allowed by include:service-now.com`, why: "The company's own ITSM platform, listed in its SPF record." },
          { where: "header", what: `dkim=pass header.d=${w.domain}`, why: "Signed with the company's key." },
          { where: "link", what: `passwordreset.${w.domain}, text and target agree`, why: "No hidden destination." },
          { where: "body", what: "Ticket number and no password request", why: "Can be checked in the ITSM portal." },
        ],
        actions: ["notify_user"],
      },
    });
  }

  // 11. The company's own phishing-awareness test.
  {
    const r = R("s11");
    const id = "s11-awareness";
    const lure = r.pick([
      { from: "Parcel Delivery", dom: "parcel-tracking-update.com", subject: "We missed you: reschedule your delivery", p: "We tried to deliver your parcel today but nobody was available. A redelivery fee of GBP 1.99 applies.", btn: "Reschedule delivery" },
      { from: "Rewards Team", dom: "staff-rewards-portal.com", subject: "You have a GBP 50 gift card waiting", p: `As a thank-you for this year, ${w.short} staff can claim a GBP 50 gift card until Friday.`, btn: "Claim my gift card" },
    ]);
    const m = wrap({
      fromName: lure.from, fromAddr: `notice@${lure.dom}`, to: [u6.email], subject: lure.subject,
      date: at(700), external: true,
      blocks: [
        { k: "brand", name: lure.from, tone: "amber" },
        { k: "p", segs: [lure.p] },
        { k: "button", link: "l1", text: lure.btn, tone: "amber" },
      ],
      links: [{ id: "l1", text: lure.btn, href: `https://${lure.dom}/r/${hex(id + seed, 12)}?rid=${hex(u6.email, 10)}` }],
      attachments: [],
    });
    out.push({
      id, title: "Company phishing simulation", verdict: "simulation", difficulty: "medium", kind: "Awareness test",
      reporter: u6.email, reportNote: noteOf(r, ["Scam?", "Is this one of the security team's tests?", "This one looks really dangerous, please block it for everyone."]), reportedAt: at(690), message: m,
      headers: headerSet(w, id, m, `notice@${lure.dom}`, { spf: "pass", dkim: "pass", dkimD: lure.dom, dmarc: "pass", compauth: "pass", reason: "100" },
        { senderIp: "198.51.100.10", senderHelo: "sim-mta-10.awareness-platform.example", senderPtr: "sim-mta-10.awareness-platform.example", country: "IE" },
        [["X-PHISHTEST", "AwarenessPlatform campaign Q4"]]),
      investigation: {
        trace: traceOf(w, r, u6.email, r.int(180, 300)), clicks: [], sandbox: {},
        domains: [{ domain: lure.dom, registered: "2025-02-17", registrar: "NameCheap, Inc.", mx: ["(none)"], spf: "v=spf1 ip4:198.51.100.0/27 -all", dmarc: "v=DMARC1; p=reject", a: "198.51.100.12", hosting: "Awareness platform (simulation landing pages)" }],
        required: ["headers"],
      },
      answer: {
        summary: "The security team's own awareness test: sent from the simulation platform's server with its X-PHISHTEST header, to most of the company. Do not purge or block it (that breaks the test); thank the user for reporting.",
        signs: [
          { where: "header", what: "X-PHISHTEST: AwarenessPlatform", why: "The awareness platform stamps every simulation." },
          { where: "header", what: "Sent from sim-mta-10.awareness-platform.example", why: "The awareness vendor's mail server." },
          { where: "trace", what: "Hundreds of recipients at once", why: "Campaign size of a planned test." },
        ],
        actions: ["notify_user"],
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
      links: [{ id: "l1", text: "Review document", href: `https://eu.${dom}/Signing/EmailStart.aspx?a=${hex(id + "a" + seed, 32)}&acct=${hex(w.id, 32)}` }],
      attachments: [],
    });
    out.push({
      id, title: "Expected e-signature request", verdict: "legitimate", difficulty: "hard", kind: "Business service notification",
      reporter: f0.email, reportNote: noteOf(r, ["E-sign emails are used in phishing all the time. Is this safe?", "Is this real?", "Never heard of SignFlow, looks fake."]), reportedAt: at(740), message: m,
      headers: headerSet(w, id, m, `bounces@eu.${dom}`, { spf: "pass", dkim: "pass", dkimD: dom, dmarc: "pass", compauth: "pass", reason: "100" },
        { senderIp: "192.0.2.12", senderHelo: `mailout-eu.${dom}`, senderPtr: `mailout-eu.${dom}`, country: "DE" }),
      investigation: {
        trace: traceOf(w, r, f0.email, 1), clicks: [], sandbox: {},
        domains: [{ domain: dom, registered: "2009-03-30", registrar: "MarkMonitor Inc.", mx: [`mx.${dom}`], spf: "v=spf1 include:_spf.signflow.com -all", dmarc: "v=DMARC1; p=reject", a: "192.0.2.13", hosting: "SignFlow, Inc. (own network)" }],
        required: [`domain:${dom}`, "link:l1"],
      },
      answer: {
        summary: `The company's real e-signature provider, sending from its own long-standing domain with p=reject. The envelope names the company's legal team and a partner the company works with (${partner}). Confirm with Legal if in doubt; nothing in it is malicious.`,
        signs: [
          { where: "domain", what: `${dom} since 2009, p=reject`, why: "The provider's real domain, fully protected." },
          { where: "link", what: `Link decodes to eu.${dom}`, why: "The provider's own signing page; text and target agree." },
          { where: "body", what: `Sender legal@${w.domain}`, why: "An internal team you can call to confirm." },
        ],
        actions: ["notify_user"],
      },
    });
  }

  return out;
}

// ── what the window shows and asks ──────────────────────────────────────────

/** Parsed Received hops, oldest first, with the delay at each hop. */
export function receivedHops(headers: [string, string][]): { from: string; by: string; ip: string; with: string; at: string; delaySec: number }[] {
  const hops = headers.filter(([k]) => k === "Received").map(([, v]) => {
    const from = /from\s+(\S+)/.exec(v)?.[1] ?? "";
    const ip = /\((?:\[)?(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]+:[0-9a-f:]+)(?:\])?\)/i.exec(v)?.[1] ?? "";
    const by = /by\s+(\S+)/.exec(v)?.[1] ?? "";
    const w = /with\s+([A-Za-z ]+?)(?:\s*\(|\s+id|;|$)/.exec(v)?.[1]?.trim() ?? "";
    const at = v.split(";").pop()?.trim() ?? "";
    return { from, by, ip, with: w, at };
  }).reverse();
  return hops.map((h, i) => ({ ...h, delaySec: i === 0 ? 0 : Math.max(0, Math.round((Date.parse(h.at) - Date.parse(hops[i - 1].at)) / 1000)) }));
}

/** The analyst-facing message: no answer, no investigation results. */
export type PublicPhishReport = Pick<PhishSample, "id" | "reporter" | "reportNote" | "reportedAt" | "message" | "headers">;
export function publicReport(s: PhishSample): PublicPhishReport {
  return { id: s.id, reporter: s.reporter, reportNote: s.reportNote, reportedAt: s.reportedAt, message: s.message, headers: s.headers };
}

/** Sender-side domains an analyst can look up without decoding anything (From, Reply-To, Return-Path, DKIM d=). */
export function senderDomains(r: PublicPhishReport): string[] {
  const h = (k: string) => r.headers.find(([x]) => x === k)?.[1] ?? "";
  const addr = (s: string) => /@([^>\s]+)/.exec(s)?.[1];
  const dkim = /header\.d=([^;\s]+)/.exec(h("Authentication-Results"))?.[1];
  return [...new Set([addr(r.message.fromAddr), r.message.replyTo && addr(r.message.replyTo), addr(h("Return-Path")), dkim && dkim !== "none" ? dkim : undefined]
    .filter((d): d is string => !!d).map(registrable))];
}

export type Lookup =
  | { kind: "domain"; facts: DomainFacts | null }
  | { kind: "link"; href: string }
  | { kind: "att"; sandbox: Sandbox }
  | { kind: "trace"; trace: PhishSample["investigation"]["trace"] }
  | { kind: "clicks"; clicks: Click[] };

/** One investigation step, as a server route would answer it in a shift. */
export function lookupPhish(s: PhishSample, step: StepKey): Lookup | null {
  if (step === "trace") return { kind: "trace", trace: s.investigation.trace };
  if (step === "clicks") return { kind: "clicks", clicks: s.investigation.clicks };
  if (step.startsWith("domain:")) { const d = registrable(step.slice(7)); return { kind: "domain", facts: s.investigation.domains.find(x => x.domain === d) ?? null }; }
  if (step.startsWith("link:")) { const l = s.message.links.find(x => x.id === step.slice(5)); return l ? { kind: "link", href: l.href } : null; }
  if (step.startsWith("att:")) { const sb = s.investigation.sandbox[step.slice(4)]; return { kind: "att", sandbox: sb ?? { verdict: "clean", behaviors: ["No malicious behavior observed"] } }; }
  return null;
}

/** Grade: the verdict 50, the response 30 (missing and needless both cost), the investigation 20. */
export function gradePhishDecision(s: PhishSample, verdict: PhishVerdict, actions: ResponseAction[], steps: StepKey[] = s.investigation.required) {
  const verdictRight = verdict === s.verdict;
  const want = new Set(s.answer.actions), got = new Set(actions);
  const missing = [...want].filter(a => !got.has(a));
  const extra = [...got].filter(a => !want.has(a));
  const actionScore = want.size ? Math.max(0, (want.size - missing.length - extra.length * 0.5) / want.size) : 1;
  const done = new Set(steps.map(x => (x.startsWith("domain:") ? `domain:${registrable(x.slice(7))}` : x)));
  const skipped = s.investigation.required.filter(x => !done.has(x.startsWith("domain:") ? `domain:${registrable(x.slice(7))}` : x));
  const invScore = s.investigation.required.length ? 1 - skipped.length / s.investigation.required.length : 1;
  return { score: Math.round((verdictRight ? 50 : 0) + 30 * actionScore + 20 * invScore), verdictRight, missing, extra, skipped };
}
