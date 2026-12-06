/**
 * Reported-message library for the Tier-3 phishing-report window (Tal, 2026-12-06):
 * "users report phishing, the analyst sees their mail as they received it, investigates the header,
 * the visual and the domain, and decides".
 *
 * Every sample is the full message a user reported with the "Report phishing" button: the body as the
 * mail client shows it (structured blocks, rendered by React, never raw HTML), the links with their real
 * targets, the attachments, the raw Internet headers as Exchange Online stamps them, and what the domains
 * in it look like from the outside (registration, MX, SPF, DMARC). Real attacks and look-alikes that are
 * fine sit side by side: an analyst who judges by tone or by "SPF passed" gets some of them wrong.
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

export type ResponseAction = "purge" | "block_sender" | "block_url" | "check_clicks" | "reset_user" | "notify_user";
export const ACTION_LABEL: Record<ResponseAction, string> = {
  purge: "Remove the message from every mailbox",
  block_sender: "Block the sender domain",
  block_url: "Block the link domains at the proxy",
  check_clicks: "Check who clicked or opened it",
  reset_user: "Reset the reporter's password and sessions",
  notify_user: "Reply to the reporter",
};

export interface MailLink { id: string; text: string; href: string }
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
  | { k: "small"; segs: Seg[] };

export interface DomainFacts {
  domain: string;
  /** ISO date, or null when the registry hides it. */
  registered: string | null;
  registrar: string;
  mx: string[];
  spf: string;
  dmarc: string;
  a: string;
  hosting: string;
  /** "Looks like" the company's or a partner's domain. */
  lookalikeOf?: string;
}

export interface PhishSign { where: "header" | "body" | "link" | "attachment" | "domain"; what: string; why: string }

export interface PhishSample {
  id: string;
  /** Staff-side name of the lure. */
  title: string;
  verdict: PhishVerdict;
  difficulty: "easy" | "medium" | "hard";
  kind: string;
  reporter: string;
  /** What the user typed when reporting (public). */
  reportNote: string;
  reportedAt: string;
  message: {
    fromName: string; fromAddr: string; to: string[]; cc?: string[]; replyTo?: string; subject: string; date: string;
    /** The "External" tag the company's transport rule prepends. */
    external: boolean;
    blocks: Block[]; links: MailLink[]; attachments: MailAttachment[];
  };
  /** Raw Internet headers, top to bottom as the client shows them (newest Received first). */
  headers: [string, string][];
  domains: DomainFacts[];
  /** Mailboxes that got the same message (message trace). */
  sameMessageCount: number;
  answer: { summary: string; signs: PhishSign[]; actions: ResponseAction[] };
}

// ── deterministic helpers (no Math.random: the same company and base date always give the same library) ──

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
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  let out = "";
  for (let i = 0; i < n; i++) out += A[fnv(`${seed}#${i}`) % 64];
  return out;
}
const rfc2822 = (d: Date) => d.toUTCString().replace("GMT", "+0000");
const addSec = (d: Date, s: number) => new Date(d.getTime() + s * 1000);
const daysBefore = (d: Date, days: number) => new Date(d.getTime() - days * 86_400_000).toISOString().slice(0, 10);

interface World { id: string; domain: string; org: string; short: string; users: { login: string; email: string; name: string; title: string }[]; officeIp: string; base: Date }

function worldOf(companyId: string, base: Date): World {
  const a = COMPANY_ASSETS[companyId] ?? COMPANY_ASSETS.nexacorp;
  const p = COMPANY_PROFILES.find(x => x.id === companyId) ?? COMPANY_PROFILES[0];
  const users = a.roster.map(r => ({ login: r.name, email: `${r.name}@${a.domain}`, name: nameFromLogin(r.name).replace(/^([A-Z]) /, "$1. "), title: r.title }));
  return { id: companyId, domain: a.domain, org: p.name, short: p.name.split(/\s+/)[0], users, officeIp: a.office?.ip ?? "192.0.2.10", base };
}

/** The Exchange Online tenant's internal names for a company (stable per company). */
function exo(w: World) {
  const n = fnv(w.id);
  const pod = (k: number) => `AM${(n + k) % 9 + 1}PR0${(n >>> k) % 8 + 1}MB${String(1000 + ((n >>> (k + 3)) % 9000)).padStart(4, "0")}`;
  return { mailbox: `${pod(1)}.eurprd04.prod.outlook.com`, hub: `${pod(5)}.eurprd04.prod.outlook.com`, edge: `AM4PEPF0002${(n % 90 + 10).toString(16).toUpperCase()}6C.eurprd04.prod.outlook.com`, edgeIp: `10.167.16.${n % 200 + 20}`, protection: `${w.domain.replace(/\./g, "-")}.mail.protection.outlook.com` };
}

interface Auth { spf: "pass" | "fail" | "softfail" | "none"; dkim: "pass" | "fail" | "none"; dkimD?: string; dmarc: "pass" | "fail" | "bestguesspass" | "none"; dmarcAction?: "none" | "quarantine" | "reject" | "oreject"; compauth: "pass" | "fail" | "softpass" | "none"; reason: string }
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
    ...(auth.dkim !== "none" ? [["DKIM-Signature", `v=1; a=rsa-sha256; c=relaxed/relaxed; d=${auth.dkimD ?? fromDomain}; s=${hex(id + "sel", 2) === "00" ? "s1" : "selector1"}; t=${Math.floor(t0.getTime() / 1000)}; h=From:To:Subject:Date:Message-ID:MIME-Version:Content-Type; bh=${b64ish(id + "bh", 43)}=; b=${b64ish(id + "b", 64)}`] as [string, string]] : []),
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

// ── the library ──────────────────────────────────────────────────────────────

export function phishLibrary(companyId: string, base: Date = new Date("2026-12-06T09:00:00Z")): PhishSample[] {
  const w = worldOf(companyId, base);
  const [u0, u1, u2, u3, u4, u5, u6, u7] = [...w.users, ...w.users];
  const hi = (u: { name: string }) => (/^[A-Z]\. /.test(u.name) ? u.name : u.name.split(" ")[0]);
  const at = (minBefore: number) => new Date(base.getTime() - minBefore * 60_000).toISOString();
  const stem = w.domain.split(".")[0];
  const it = w.users.find(u => /it/i.test(u.title)) ?? u6;
  const fin = w.users.filter(u => /financ|account/i.test(u.title));
  const f0 = fin[0] ?? u0, f1 = fin[1] ?? u4;
  const out: PhishSample[] = [];

  // 1. Password-expiry credential harvest from a look-alike domain the attacker owns: SPF, DKIM and DMARC all pass.
  {
    const id = "p01-pw-expiry";
    const dom = `${stem}-itsupport.com`;
    const m: PhishSample["message"] = {
      fromName: `${w.short} IT Service Desk`, fromAddr: `servicedesk@${dom}`, to: [u0.email], subject: `Action required: your password expires today`,
      date: at(42), external: true,
      blocks: [
        { k: "brand", name: `${w.short} IT`, tone: "blue", tagline: "Service Desk" },
        { k: "h", text: "Your password expires in 3 hours" },
        { k: "p", segs: [`Hello ${hi(u0)},`] },
        { k: "p", segs: [`The password for ${u0.email} expires today at 12:00. To keep your current password and avoid losing access to email and Teams, confirm it below.`] },
        { k: "button", link: "l1", text: "Keep my current password", tone: "blue" },
        { k: "p", segs: ["If you do nothing, your account will be locked and you will need to call the Service Desk."] },
        { k: "sig", lines: [`${w.short} IT Service Desk`, "This is an automated message, please do not reply."] },
      ],
      links: [{ id: "l1", text: "Keep my current password", href: `https://${dom}/owa/auth/keep.php?u=${encodeURIComponent(u0.email)}&sid=${hex(id, 16)}` }],
      attachments: [],
    };
    out.push({
      id, title: "Password expiry from a look-alike IT domain", verdict: "malicious", difficulty: "easy", kind: "Credential harvesting",
      reporter: u0.email, reportNote: "IT never emails about passwords like this. Is this real?", reportedAt: at(31), message: m,
      headers: headerSet(w, id, m, `bounce@${dom}`, { spf: "pass", dkim: "pass", dmarc: "pass", compauth: "pass", reason: "100" },
        { senderIp: "203.0.113.84", senderHelo: `mail.${dom}`, senderPtr: `mail.${dom}`, country: "US", mailer: "PHPMailer 6.9.1 (https://github.com/PHPMailer/PHPMailer)" }),
      domains: [
        { domain: dom, registered: daysBefore(base, 3), registrar: "NameSilo, LLC", mx: [`mail.${dom}`], spf: "v=spf1 ip4:203.0.113.84 -all", dmarc: "v=DMARC1; p=none", a: "203.0.113.84", hosting: "DigitalOcean, LLC (AS14061)", lookalikeOf: w.domain },
      ],
      sameMessageCount: 37,
      answer: {
        summary: `A look-alike of the company's domain (${dom}, registered 3 days ago) sends a password-expiry lure whose button opens a login page on the same domain. The authentication checks pass because the attacker owns the domain.`,
        signs: [
          { where: "header", what: `From: servicedesk@${dom}`, why: `The company's IT mails from ${w.domain}; this domain only contains the company name.` },
          { where: "domain", what: `${dom} registered 3 days ago`, why: "A brand-new domain sending to 37 employees is a campaign, not IT." },
          { where: "header", what: "spf=pass, dkim=pass, dmarc=pass", why: "They prove only that the mail came from the domain it names, not that the domain is the company's." },
          { where: "link", what: `Button opens ${dom}/owa/auth/keep.php`, why: "A sign-in page outside the company's own sign-in service, with the user's address pre-filled." },
          { where: "header", what: "X-Mailer: PHPMailer", why: "A web script, not the company's ticketing system." },
          { where: "body", what: "Urgency and a lockout threat", why: "Pressure to act before checking." },
        ],
        actions: ["purge", "block_sender", "block_url", "check_clicks", "notify_user"],
      },
    });
  }

  // 2. Vendor bank-change fraud (BEC) from a look-alike of a real supplier, with a Reply-To elsewhere; no link, no file.
  {
    const id = "p02-vendor-bank";
    const vendor = "brightline-logistics.co";
    const m: PhishSample["message"] = {
      fromName: "Accounts Receivable | Brightline Logistics", fromAddr: `ar@${vendor}`, to: [f0.email], cc: [f1.email], replyTo: "brightline.ar@protonmail.com",
      subject: "RE: Invoice BL-22817 - updated remittance details", date: at(95), external: true,
      blocks: [
        { k: "p", segs: [`Hi ${hi(f0)},`] },
        { k: "p", segs: ["Following our audit, our bank details have changed. Please update them on your side before the payment run on Friday so that invoice BL-22817 (GBP 48,250.00) is not delayed."] },
        { k: "facts", rows: [["Account name", "Brightline Logistics Ltd"], ["Bank", "Metro Commercial Bank"], ["Sort code", "40-11-62"], ["Account", "71880214"]] },
        { k: "p", segs: ["Kindly confirm by reply once done. The old account will be closed at the end of the week."] },
        { k: "sig", lines: ["Kind regards,", "Emma Rowe", "Accounts Receivable, Brightline Logistics Ltd"] },
        { k: "quote", head: `On 28 Nov 2026, ${f0.name} wrote:`, segs: ["Hi Emma, thanks, BL-22817 is approved and scheduled for the next payment run."] },
      ],
      links: [], attachments: [],
    };
    out.push({
      id, title: "Supplier bank-detail change from a look-alike domain", verdict: "malicious", difficulty: "medium", kind: "Business email compromise (invoice fraud)",
      reporter: f0.email, reportNote: "Our supplier is changing bank details by email. Can you check before I update anything?", reportedAt: at(70), message: m,
      headers: headerSet(w, id, m, `ar@${vendor}`, { spf: "pass", dkim: "none", dmarc: "none", compauth: "softpass", reason: "201" },
        { senderIp: "198.51.100.37", senderHelo: `smtp.${vendor}`, senderPtr: "vps-37.hostinger.example", country: "LT", mailer: "Microsoft Outlook 16.0" }),
      domains: [
        { domain: vendor, registered: daysBefore(base, 9), registrar: "Hostinger Operations, UAB", mx: [`mx1.${vendor}`], spf: "v=spf1 ip4:198.51.100.37 ~all", dmarc: "(no record)", a: "198.51.100.37", hosting: "Hostinger International (AS47583)", lookalikeOf: "brightlinelogistics.com" },
        { domain: "brightlinelogistics.com", registered: "2011-04-19", registrar: "MarkMonitor Inc.", mx: ["brightlinelogistics-com.mail.protection.outlook.com"], spf: "v=spf1 include:spf.protection.outlook.com -all", dmarc: "v=DMARC1; p=reject", a: "192.0.2.201", hosting: "Microsoft 365" },
        { domain: "protonmail.com", registered: "2013-08-14", registrar: "Gandi SAS", mx: ["mail.protonmail.ch"], spf: "v=spf1 include:_spf.protonmail.ch ~all", dmarc: "v=DMARC1; p=quarantine", a: "192.0.2.77", hosting: "Proton AG" },
      ],
      sameMessageCount: 1,
      answer: {
        summary: "A copy of a real supplier thread from a nine-day-old look-alike domain (brightline-logistics.co, not brightlinelogistics.com) asks finance to change bank details, and replies go to a free mailbox. No link or file: the attack is the request itself.",
        signs: [
          { where: "header", what: "Reply-To: brightline.ar@protonmail.com", why: "Replies leave the supplier's domain for a free mailbox the attacker reads." },
          { where: "domain", what: "brightline-logistics.co vs brightlinelogistics.com", why: "A hyphen and a different top-level domain; registered 9 days ago." },
          { where: "header", what: "dkim=none, dmarc=none", why: "The real supplier signs its mail and publishes p=reject." },
          { where: "body", what: "Bank change with a deadline", why: "The classic invoice-fraud request; always confirm by phone with a number already on file." },
          { where: "body", what: "Quoted earlier thread", why: "The attacker read a real thread (a compromised mailbox at the supplier or here). Worth a follow-up." },
        ],
        actions: ["purge", "block_sender", "notify_user"],
      },
    });
  }

  // 3. A real partner's mailbox is compromised: everything authenticates, the link goes to a free file-share page.
  {
    const id = "p03-partner-share";
    const partner = "harlow-advisory.com";
    const m: PhishSample["message"] = {
      fromName: "Daniel Okafor", fromAddr: `d.okafor@${partner}`, to: [u3.email], subject: "Q4 engagement letter - shared with you",
      date: at(130), external: true,
      blocks: [
        { k: "brand", name: "FileDrop", tone: "violet", tagline: "Secure document sharing" },
        { k: "p", segs: ["Daniel Okafor has shared a document with you."] },
        { k: "facts", rows: [["Document", "Q4_Engagement_Letter_signed.pdf"], ["Size", "1.2 MB"], ["Expires", "in 48 hours"]] },
        { k: "button", link: "l1", text: "Open document", tone: "violet" },
        { k: "small", segs: ["You received this because Daniel Okafor shared a file with you."] },
      ],
      links: [{ id: "l1", text: "Open document", href: `https://q4-docs-share.filedrop-cdn.net/v/${hex(id, 10)}#${b64ish(id + "u", 16)}` }],
      attachments: [],
    };
    out.push({
      id, title: "File share from a compromised partner mailbox", verdict: "malicious", difficulty: "hard", kind: "Credential harvesting (compromised supplier)",
      reporter: u3.email, reportNote: "I know Daniel, but I wasn't expecting an engagement letter. The link asks me to sign in.", reportedAt: at(110), message: m,
      headers: headerSet(w, id, m, `d.okafor@${partner}`, { spf: "pass", dkim: "pass", dmarc: "pass", compauth: "pass", reason: "100" },
        { senderIp: "192.0.2.144", senderHelo: "EUR03-AM7-obe.outbound.protection.outlook.com", senderPtr: "mail-am7eur03on2144.outbound.protection.outlook.com", country: "GB",
          origin: `PAXPR07MB8841.eurprd07.prod.outlook.com`, originIp: "203.0.113.200" },
        [["X-MS-Exchange-Organization-OriginalClientIPAddress", "203.0.113.200"], ["X-Originating-IP", "[203.0.113.200]"]]),
      domains: [
        { domain: partner, registered: "2014-02-03", registrar: "Tucows Domains Inc.", mx: [`${partner.replace(".", "-")}.mail.protection.outlook.com`], spf: "v=spf1 include:spf.protection.outlook.com -all", dmarc: "v=DMARC1; p=quarantine", a: "192.0.2.150", hosting: "Microsoft 365" },
        { domain: "filedrop-cdn.net", registered: daysBefore(base, 21), registrar: "NameCheap, Inc.", mx: ["(none)"], spf: "(no record)", dmarc: "(no record)", a: "203.0.113.17", hosting: "Cloud hosting, free tier (AS13335 front)" },
      ],
      sameMessageCount: 14,
      answer: {
        summary: `A real partner (${partner}, known for years, Microsoft 365, all checks pass) sent a share notice to 14 people here. The link goes to a three-week-old domain, and the message was sent from an address the partner never uses. The partner's mailbox is compromised.`,
        signs: [
          { where: "header", what: "spf, dkim, dmarc all pass", why: "The partner's own server sent it: the mailbox is taken over, so authentication cannot help." },
          { where: "link", what: "filedrop-cdn.net, registered 21 days ago", why: "A share page on a new domain, not the partner's own file service." },
          { where: "header", what: "X-Originating-IP 203.0.113.200", why: "The sender's client address; compare with the partner's usual offices (a hosting provider, not their office)." },
          { where: "body", what: "Unexpected document with a 48-hour expiry", why: "The reporter wasn't expecting it; 14 recipients here, not one." },
        ],
        actions: ["purge", "block_url", "check_clicks", "notify_user"],
      },
    });
  }

  // 4. QR code ("quishing"): an MFA re-enrolment notice whose only link is in a QR code.
  {
    const id = "p04-qr-mfa";
    const dom = "secure-authportal.app";
    const m: PhishSample["message"] = {
      fromName: "Microsoft 365 Security", fromAddr: `no-reply@mfa-notice.${dom}`, to: [u5.email], subject: `${hi(u5)}, re-register your authenticator today`,
      date: at(200), external: true,
      blocks: [
        { k: "brand", name: "Account Security", tone: "slate" },
        { k: "h", text: "Multi-factor authentication re-registration required" },
        { k: "p", segs: [`Your organization ${w.org} requires all users to re-register the authenticator app before 8 December. Scan the code with your phone camera to continue.`] },
        { k: "qr", link: "l1", caption: "Scan with your phone camera" },
        { k: "small", segs: ["Reference: MFA-2026-Q4-REG"] },
      ],
      links: [{ id: "l1", text: "(QR code)", href: `https://login.${dom}/?id=${hex(id, 12)}&e=${b64ish(u5.email, 20)}` }],
      attachments: [],
    };
    out.push({
      id, title: "QR code MFA re-registration", verdict: "malicious", difficulty: "medium", kind: "Credential harvesting (QR code)",
      reporter: u5.email, reportNote: "There's only a QR code, no link. Should I scan it?", reportedAt: at(150), message: m,
      headers: headerSet(w, id, m, `bounce@mfa-notice.${dom}`, { spf: "pass", dkim: "fail", dkimD: `mfa-notice.${dom}`, dmarc: "fail", dmarcAction: "none", compauth: "softpass", reason: "202" },
        { senderIp: "203.0.113.61", senderHelo: `smtp.mfa-notice.${dom}`, senderPtr: "203-0-113-61.static.hosting.example", country: "NL" }),
      domains: [
        { domain: dom, registered: daysBefore(base, 5), registrar: "Dynadot Inc", mx: [`mx.${dom}`], spf: "v=spf1 a mx ip4:203.0.113.61 ~all", dmarc: "v=DMARC1; p=none", a: "203.0.113.62", hosting: "M247 Europe SRL (AS9009)" },
      ],
      sameMessageCount: 22,
      answer: {
        summary: "A Microsoft-themed MFA notice from a five-day-old domain hides its only link in a QR code, so it is opened on a personal phone, outside the company's mail link scanning and proxy.",
        signs: [
          { where: "body", what: "The only link is in a QR code", why: "Moves the click to a phone the company does not protect; mail filters do not read most QR images." },
          { where: "link", what: `QR decodes to login.${dom}`, why: "Not the Microsoft sign-in service; the user's address is encoded in the URL." },
          { where: "header", what: "From uses a Microsoft name on secure-authportal.app", why: "Display name says Microsoft, the address does not." },
          { where: "header", what: "dkim=fail, dmarc=fail (action=none)", why: "Delivered only because the domain's own DMARC policy is p=none." },
        ],
        actions: ["purge", "block_sender", "block_url", "notify_user"],
      },
    });
  }

  // 5. HTML attachment that is a local login page (remittance advice).
  {
    const id = "p05-html-remit";
    const dom = "payments-notify.biz";
    const m: PhishSample["message"] = {
      fromName: "Remittance Advice", fromAddr: `remit@${dom}`, to: [f1.email], subject: `Payment advice ${w.short} - REF 0098341`,
      date: at(260), external: true,
      blocks: [
        { k: "p", segs: ["Hello,"] },
        { k: "p", segs: ["Please find attached the remittance advice for the payment sent today. Open the attachment to view the transfer confirmation."] },
        { k: "sig", lines: ["Accounts Payable", "Payment Services"] },
      ],
      links: [],
      attachments: [att(id, "Remittance_Advice_0098341.html", "text/html", 4318)],
    };
    out.push({
      id, title: "HTML attachment login page", verdict: "malicious", difficulty: "easy", kind: "Credential harvesting (HTML attachment)",
      reporter: f1.email, reportNote: "We don't expect any payment from this sender.", reportedAt: at(240), message: m,
      headers: headerSet(w, id, m, `remit@${dom}`, { spf: "softfail", dkim: "none", dmarc: "none", compauth: "fail", reason: "001" },
        { senderIp: "198.51.100.212", senderHelo: "localhost", senderPtr: "(none)", country: "BR" }, [], 5),
      domains: [
        { domain: dom, registered: daysBefore(base, 34), registrar: "PDR Ltd. d/b/a PublicDomainRegistry.com", mx: ["(none)"], spf: "v=spf1 ~all", dmarc: "(no record)", a: "(no address)", hosting: "(not hosted)" },
      ],
      sameMessageCount: 6,
      answer: {
        summary: "A generic payment notice with an HTML attachment. Opened in a browser, the file draws a sign-in page and posts the password to an outside server. Sent from a server that calls itself localhost, with no valid authentication.",
        signs: [
          { where: "attachment", what: "Remittance_Advice_0098341.html", why: "Remittance advice comes as PDF or in the bank portal; an .html file opens a local web page (a login form)." },
          { where: "header", what: "helo=localhost, PTR none, spf=softfail", why: "A misconfigured or throwaway sending server." },
          { where: "header", what: "compauth=fail, SCL 5", why: "Exchange already scored it as spam; it reached the inbox through a user's junk-folder setting." },
          { where: "body", what: "Generic greeting, no amount, no company names", why: "Sent in bulk; nothing ties it to a real payment." },
        ],
        actions: ["purge", "block_sender", "check_clicks", "notify_user"],
      },
    });
  }

  // 6. The company's own domain spoofed from outside (DMARC p=none lets it through).
  {
    const id = "p06-own-spoof";
    const m: PhishSample["message"] = {
      fromName: "HR Team", fromAddr: `hr@${w.domain}`, to: [u2.email, u4.email, u7.email], subject: "2027 salary review and bonus table",
      date: at(320), external: false,
      blocks: [
        { k: "p", segs: ["Dear colleague,"] },
        { k: "p", segs: ["The 2027 salary review and bonus table is now available for your department. Please download it and review your entry before Friday."] },
        { k: "button", link: "l1", text: "Download Bonus_Table_2027.xlsm", tone: "green" },
        { k: "sig", lines: ["HR Team", w.org] },
      ],
      links: [{ id: "l1", text: "Download Bonus_Table_2027.xlsm", href: `http://203.0.113.9/dl/Bonus_Table_2027.xlsm` }],
      attachments: [],
    };
    out.push({
      id, title: "Own domain spoofed from outside", verdict: "malicious", difficulty: "medium", kind: "Spoofing with a macro download",
      reporter: u2.email, reportNote: "Looks like it's from HR but HR uses the portal for this.", reportedAt: at(300), message: m,
      headers: headerSet(w, id, m, `hr@${w.domain}`, { spf: "fail", dkim: "none", dmarc: "fail", dmarcAction: "none", compauth: "fail", reason: "000" },
        { senderIp: "203.0.113.9", senderHelo: "WIN-8KQ2M1V0E3T", senderPtr: "(none)", country: "RU" }),
      domains: [
        { domain: w.domain, registered: "2004-06-11", registrar: "MarkMonitor Inc.", mx: [exo(w).protection], spf: "v=spf1 include:spf.protection.outlook.com include:service-now.com -all", dmarc: "v=DMARC1; p=none; rua=mailto:dmarc@" + w.domain, a: w.officeIp, hosting: "Microsoft 365 (mail)" },
      ],
      sameMessageCount: 58,
      answer: {
        summary: `Mail claiming to be HR at ${w.domain} came from an outside server with no reverse name. SPF and DMARC failed, but the company's DMARC policy is p=none, so it was delivered. The link downloads a macro workbook straight from an IP address. The company's own DMARC policy is the finding to follow up.`,
        signs: [
          { where: "header", what: `From hr@${w.domain} but sent from 203.0.113.9`, why: "The company's mail leaves from Microsoft 365, never from an outside host." },
          { where: "header", what: "spf=fail, dmarc=fail action=none", why: "Authentication failed; the domain's p=none policy told Exchange not to act." },
          { where: "header", what: "helo=WIN-8KQ2M1V0E3T", why: "A default Windows machine name, a sender script on a rented server." },
          { where: "link", what: "http://203.0.113.9/dl/Bonus_Table_2027.xlsm", why: "A macro-enabled file over plain HTTP from a bare IP." },
          { where: "body", what: "No [External] tag", why: "The tag rule keys on the sender domain, which is spoofed; do not rely on it." },
        ],
        actions: ["purge", "block_url", "check_clicks", "notify_user"],
      },
    });
  }

  // 7. OAuth consent phishing: the link is the real Microsoft sign-in host, the app asks for mailbox access.
  {
    const id = "p07-oauth-consent";
    const dom = "docuview-pro.io";
    const clientId = `${hex(id + "c1", 8)}-${hex(id + "c2", 4)}-${hex(id + "c3", 4)}-${hex(id + "c4", 4)}-${hex(id + "c5", 12)}`;
    const m: PhishSample["message"] = {
      fromName: "DocuView Pro", fromAddr: `notifications@${dom}`, to: [u1.email], subject: `${u0.name} sent you "Ops_Handover_Dec.docx" to review`,
      date: at(380), external: true,
      blocks: [
        { k: "brand", name: "DocuView Pro", tone: "teal", tagline: "Review documents in Office 365" },
        { k: "p", segs: [`${u0.name} has asked you to review a document.`] },
        { k: "facts", rows: [["Document", "Ops_Handover_Dec.docx"], ["Message", "Please review before the handover meeting."]] },
        { k: "button", link: "l1", text: "Review in Office 365", tone: "teal" },
        { k: "small", segs: ["You will be asked to sign in with your work account and allow DocuView Pro to open the file."] },
      ],
      links: [{ id: "l1", text: "Review in Office 365", href: `https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=${clientId}&response_type=code&redirect_uri=https%3A%2F%2Fapp.${dom}%2Fauth%2Fcallback&scope=Mail.Read%20Mail.Send%20Files.Read.All%20offline_access&prompt=consent` }],
      attachments: [],
    };
    out.push({
      id, title: "OAuth consent lure (illicit app)", verdict: "malicious", difficulty: "hard", kind: "Consent phishing",
      reporter: u1.email, reportNote: `${hi(u0)} says they never sent me anything. The link goes to the real Microsoft login though.`, reportedAt: at(340), message: m,
      headers: headerSet(w, id, m, `bounces+${hex(id, 6)}@em.${dom}`, { spf: "pass", dkim: "pass", dkimD: dom, dmarc: "pass", compauth: "pass", reason: "100" },
        { senderIp: "198.51.100.150", senderHelo: `o1.em.${dom}`, senderPtr: `o1.em.${dom}`, country: "US" }, [["List-Unsubscribe", `<https://${dom}/unsubscribe/${hex(id, 10)}>`]]),
      domains: [
        { domain: dom, registered: daysBefore(base, 12), registrar: "Porkbun LLC", mx: [`mx.em.${dom}`], spf: "v=spf1 include:sendgrid.net ~all", dmarc: "v=DMARC1; p=none", a: "203.0.113.120", hosting: "Vercel-style app hosting (AS16509 front)" },
        { domain: "login.microsoftonline.com", registered: "1991-05-02", registrar: "MarkMonitor Inc.", mx: ["(n/a)"], spf: "(n/a)", dmarc: "(n/a)", a: "192.0.2.80", hosting: "Microsoft Corporation (AS8075)" },
      ],
      sameMessageCount: 9,
      answer: {
        summary: "The button opens the real Microsoft sign-in page, but asks the user to give an unknown app (registered by a 12-day-old domain) the right to read and send mail and read every file, with a long-lived token. Nothing here steals a password: the token is the prize, and MFA does not stop it.",
        signs: [
          { where: "link", what: "scope=Mail.Read Mail.Send Files.Read.All offline_access", why: "A document viewer has no need to read and send mail; offline_access keeps the access after a password change." },
          { where: "link", what: `redirect_uri=app.${dom}`, why: "The code goes to a domain registered 12 days ago." },
          { where: "link", what: "Host is login.microsoftonline.com", why: "A real host does not make the request safe; read the query." },
          { where: "body", what: "Named sender denies sending it", why: "The reporter checked with the colleague: the lure used a real name." },
        ],
        actions: ["purge", "block_sender", "check_clicks", "notify_user"],
      },
    });
  }

  // 8. Voicemail lure with a password-protected ZIP (malware delivery).
  {
    const id = "p08-voicemail-zip";
    const dom = "voip-cloudmsg.net";
    const m: PhishSample["message"] = {
      fromName: "Voice Message", fromAddr: `voicemail@${dom}`, to: [it.email], subject: `New voice message from +44 20 7946 0${(fnv(id) % 900 + 100)} (0:47)`,
      date: at(450), external: true,
      blocks: [
        { k: "brand", name: "Cloud Voicemail", tone: "amber" },
        { k: "facts", rows: [["From", `+44 20 7946 0${(fnv(id) % 900 + 100)}`], ["Length", "0:47"], ["Received", "Today"]] },
        { k: "p", segs: ["The recording is attached. Archive password: 4471"] },
      ],
      links: [],
      attachments: [att(id, "VM_0047_message.zip", "application/zip", 318_442)],
    };
    out.push({
      id, title: "Voicemail ZIP with a password", verdict: "malicious", difficulty: "easy", kind: "Malware delivery",
      reporter: it.email, reportNote: "We don't use a voicemail service that emails attachments.", reportedAt: at(430), message: m,
      headers: headerSet(w, id, m, `voicemail@${dom}`, { spf: "none", dkim: "none", dmarc: "none", compauth: "fail", reason: "001" },
        { senderIp: "198.51.100.77", senderHelo: `mail.${dom}`, senderPtr: "(none)", country: "VN" }, [], 4),
      domains: [
        { domain: dom, registered: daysBefore(base, 2), registrar: "Gname.com Pte. Ltd.", mx: ["(none)"], spf: "(no record)", dmarc: "(no record)", a: "198.51.100.77", hosting: "VPS provider (AS135905)" },
      ],
      sameMessageCount: 11,
      answer: {
        summary: "A two-day-old domain with no authentication sends a 'voicemail' as a password-protected ZIP. The password in the body is there so mail scanning cannot open the archive. Inside is a script, not audio.",
        signs: [
          { where: "attachment", what: "VM_0047_message.zip with the password in the body", why: "Encryption hides the content from scanning; audio never needs it." },
          { where: "domain", what: `${dom} registered 2 days ago, no SPF or DMARC`, why: "A throwaway sender." },
          { where: "body", what: "Voicemail service the company does not use", why: "The reporter knows the company's phone system." },
        ],
        actions: ["purge", "block_sender", "check_clicks", "notify_user"],
      },
    });
  }

  // ── Look-alikes that are fine ──

  // 9. Marketing newsletter: pushy, tracked links, bulk; unwanted, not phishing.
  {
    const id = "b09-newsletter";
    const dom = "cloudsummit-events.com";
    const m: PhishSample["message"] = {
      fromName: "CloudSummit 2027", fromAddr: `hello@${dom}`, to: [u4.email], subject: "LAST CHANCE: 60% off your CloudSummit pass ends at midnight",
      date: at(520), external: true,
      blocks: [
        { k: "brand", name: "CloudSummit 2027", tone: "red", tagline: "Amsterdam, 14 to 16 April" },
        { k: "h", text: "Early-bird pricing ends tonight" },
        { k: "p", segs: ["Join 4,000 engineers for three days of talks and workshops. Your 60% discount expires at midnight."] },
        { k: "button", link: "l1", text: "Claim my discount", tone: "red" },
        { k: "small", segs: [{ link: "l2", text: "Unsubscribe" }, " · ", { link: "l3", text: "Manage preferences" }, ` · CloudSummit BV, Herengracht 400, Amsterdam`] },
      ],
      links: [
        { id: "l1", text: "Claim my discount", href: `https://click.mail.${dom}/ls/click?upn=${b64ish(id + "a", 40)}` },
        { id: "l2", text: "Unsubscribe", href: `https://click.mail.${dom}/unsub?u=${hex(id + "u", 16)}` },
        { id: "l3", text: "Manage preferences", href: `https://${dom}/preferences?u=${hex(id + "u", 16)}` },
      ],
      attachments: [],
    };
    out.push({
      id, title: "Conference marketing newsletter", verdict: "spam", difficulty: "easy", kind: "Bulk marketing",
      reporter: u4.email, reportNote: "Very pushy, looks like a scam.", reportedAt: at(500), message: m,
      headers: headerSet(w, id, m, `bounce-${hex(id, 6)}@mail.${dom}`, { spf: "pass", dkim: "pass", dkimD: dom, dmarc: "pass", compauth: "pass", reason: "100" },
        { senderIp: "192.0.2.33", senderHelo: `mta-33.mail.${dom}`, senderPtr: `mta-33.mail.${dom}`, country: "NL" },
        [["List-Unsubscribe", `<https://click.mail.${dom}/unsub?u=${hex(id + "u", 16)}>, <mailto:unsub@mail.${dom}>`], ["List-Unsubscribe-Post", "List-Unsubscribe=One-Click"], ["Precedence", "bulk"]], 1, 6),
      domains: [
        { domain: dom, registered: "2016-09-02", registrar: "Key-Systems GmbH", mx: [`mx.${dom}`], spf: "v=spf1 include:mail.cloudsummit-events.com -all", dmarc: "v=DMARC1; p=reject", a: "192.0.2.34", hosting: "Event platform hosting (AS16509)" },
      ],
      sameMessageCount: 3,
      answer: {
        summary: "A long-standing event organizer's marketing mail, signed and aligned for its own domain, with a working one-click unsubscribe and a postal address. Pushy, not malicious: Exchange already rated it bulk (BCL 6).",
        signs: [
          { where: "header", what: "BCL:6, Precedence: bulk, List-Unsubscribe", why: "Marks of a legitimate bulk sender." },
          { where: "domain", what: `${dom} registered 2016, DMARC p=reject`, why: "An established sender that protects its own domain." },
          { where: "link", what: `Links go to click.mail.${dom}`, why: "Its own tracking domain, not a third party; no sign-in requested." },
        ],
        actions: ["notify_user"],
      },
    });
  }

  // 10. A real IT notice about password expiry, from the company's ticketing system: the mirror of #1.
  {
    const id = "b10-real-it";
    const m: PhishSample["message"] = {
      fromName: `${w.short} IT Service Desk`, fromAddr: `itservicedesk@${w.domain}`, to: [u7.email], subject: "Your password expires in 5 days (INC0093512)",
      date: at(600), external: false,
      blocks: [
        { k: "brand", name: `${w.short} IT`, tone: "blue", tagline: "Service Desk" },
        { k: "p", segs: [`Hello ${hi(u7)},`] },
        { k: "p", segs: ["Your network password expires in 5 days. Change it from any company laptop with Ctrl+Alt+Del, or on the self-service page:"] },
        { k: "p", segs: [{ link: "l1", text: `https://passwordreset.${w.domain}` }] },
        { k: "p", segs: ["IT will never ask for your password by email or phone."] },
        { k: "sig", lines: [`${w.short} IT Service Desk`, "Ticket INC0093512"] },
      ],
      links: [{ id: "l1", text: `https://passwordreset.${w.domain}`, href: `https://passwordreset.${w.domain}/` }],
      attachments: [],
    };
    out.push({
      id, title: "Real password-expiry notice from IT", verdict: "legitimate", difficulty: "medium", kind: "Internal notification",
      reporter: u7.email, reportNote: "Got a password email after the phishing training. Is this one real?", reportedAt: at(560), message: m,
      headers: headerSet(w, id, m, `itservicedesk@${w.domain}`, { spf: "pass", dkim: "pass", dkimD: w.domain, dmarc: "pass", compauth: "pass", reason: "100" },
        { senderIp: "192.0.2.61", senderHelo: `${stem}.service-now.com`, senderPtr: "outbound-61.service-now.com", country: "GB" }),
      domains: [
        { domain: w.domain, registered: "2004-06-11", registrar: "MarkMonitor Inc.", mx: [exo(w).protection], spf: "v=spf1 include:spf.protection.outlook.com include:service-now.com -all", dmarc: `v=DMARC1; p=none; rua=mailto:dmarc@${w.domain}`, a: w.officeIp, hosting: "Microsoft 365 (mail)" },
        { domain: `passwordreset.${w.domain}`, registered: "2004-06-11", registrar: "MarkMonitor Inc.", mx: ["(n/a)"], spf: "(n/a)", dmarc: "(n/a)", a: "192.0.2.90", hosting: "Company self-service portal" },
      ],
      sameMessageCount: 1,
      answer: {
        summary: "The company's ticketing system (allowed in the SPF record) sent a ticket-numbered reminder, signed for the company domain. The link points to the company's own self-service page, the text matches the target, and it asks for nothing by mail.",
        signs: [
          { where: "header", what: `Sent from ${stem}.service-now.com, allowed by include:service-now.com`, why: "The company's own ITSM platform, listed in its SPF record." },
          { where: "header", what: `dkim=pass header.d=${w.domain}`, why: "Signed with the company's key." },
          { where: "link", what: `Text and target are both passwordreset.${w.domain}`, why: "No hidden destination." },
          { where: "body", what: "Ticket number and no password request", why: "Can be checked in the ITSM portal." },
        ],
        actions: ["notify_user"],
      },
    });
  }

  // 11. The company's own phishing-awareness test.
  {
    const id = "s11-awareness-test";
    const dom = "parcel-tracking-update.com";
    const m: PhishSample["message"] = {
      fromName: "Parcel Delivery", fromAddr: `notice@${dom}`, to: [u6.email], subject: "We missed you: reschedule your delivery",
      date: at(700), external: true,
      blocks: [
        { k: "brand", name: "Parcel Delivery", tone: "amber" },
        { k: "p", segs: ["We tried to deliver your parcel today but nobody was available. A redelivery fee of GBP 1.99 applies."] },
        { k: "button", link: "l1", text: "Reschedule delivery", tone: "amber" },
      ],
      links: [{ id: "l1", text: "Reschedule delivery", href: `https://${dom}/r/${hex(id, 12)}?rid=${hex(u6.email, 10)}` }],
      attachments: [],
    };
    out.push({
      id, title: "Company phishing simulation", verdict: "simulation", difficulty: "medium", kind: "Awareness test",
      reporter: u6.email, reportNote: "Parcel scam?", reportedAt: at(690), message: m,
      headers: headerSet(w, id, m, `notice@${dom}`, { spf: "pass", dkim: "pass", dkimD: dom, dmarc: "pass", compauth: "pass", reason: "100" },
        { senderIp: "198.51.100.10", senderHelo: "sim-mta-10.awareness-platform.example", senderPtr: "sim-mta-10.awareness-platform.example", country: "IE" },
        [["X-PHISHTEST", "AwarenessPlatform campaign Q4-parcel"]]),
      domains: [
        { domain: dom, registered: "2025-02-17", registrar: "NameCheap, Inc.", mx: ["(none)"], spf: "v=spf1 ip4:198.51.100.0/27 -all", dmarc: "v=DMARC1; p=reject", a: "198.51.100.12", hosting: "Awareness platform (simulation landing pages)" },
      ],
      sameMessageCount: 240,
      answer: {
        summary: "The security team's own awareness test: sent from the simulation platform's mail server (198.51.100.10, on the tenant's advanced-delivery list for simulations) with the platform's X-PHISHTEST header. The user did the right thing by reporting it.",
        signs: [
          { where: "header", what: "X-PHISHTEST: AwarenessPlatform", why: "The awareness platform stamps every simulation it sends." },
          { where: "header", what: "Sent from sim-mta-10.awareness-platform.example", why: "The awareness vendor's mail server." },
          { where: "body", what: "A classic parcel lure to 240 people", why: "Campaign size of a planned test." },
        ],
        actions: ["notify_user"],
      },
    });
  }

  // 12. An expected e-signature request from the company's real e-sign provider.
  {
    const id = "b12-esign";
    const dom = "signflow.com";
    const m: PhishSample["message"] = {
      fromName: `Legal via SignFlow`, fromAddr: `dse@eu.${dom}`, to: [f0.email], subject: `Please sign: NDA - ${w.short} and Harlow Advisory`,
      date: at(760), external: true,
      blocks: [
        { k: "brand", name: "SignFlow", tone: "green", tagline: "Electronic signatures" },
        { k: "p", segs: [`${w.short} Legal sent you a document to review and sign.`] },
        { k: "facts", rows: [["Document", `NDA - ${w.short} and Harlow Advisory.pdf`], ["Sender", `legal@${w.domain}`], ["Envelope", hex(id, 8).toUpperCase()]] },
        { k: "button", link: "l1", text: "Review document", tone: "green" },
        { k: "small", segs: ["Do not share this email. Alternate signing: go to signflow.com, choose Access documents and enter the security code ", hex(id + "sc", 10).toUpperCase(), "."] },
      ],
      links: [{ id: "l1", text: "Review document", href: `https://eu.${dom}/Signing/EmailStart.aspx?a=${hex(id + "a", 32)}&acct=${hex(w.id, 32)}` }],
      attachments: [],
    };
    out.push({
      id, title: "Expected e-signature request", verdict: "legitimate", difficulty: "hard", kind: "Business service notification",
      reporter: f0.email, reportNote: "E-sign emails are used in phishing all the time. Is this safe?", reportedAt: at(740), message: m,
      headers: headerSet(w, id, m, `bounces@eu.${dom}`, { spf: "pass", dkim: "pass", dkimD: dom, dmarc: "pass", compauth: "pass", reason: "100" },
        { senderIp: "192.0.2.12", senderHelo: `mailout-eu.${dom}`, senderPtr: `mailout-eu.${dom}`, country: "DE" }),
      domains: [
        { domain: dom, registered: "2009-03-30", registrar: "MarkMonitor Inc.", mx: [`mx.${dom}`], spf: "v=spf1 include:_spf.signflow.com -all", dmarc: "v=DMARC1; p=reject", a: "192.0.2.13", hosting: "SignFlow, Inc. (own network)" },
      ],
      sameMessageCount: 1,
      answer: {
        summary: "The company's real e-signature provider, sending from its own long-standing domain with p=reject. The envelope names the company's legal team as sender, and the NDA matches a partner the company works with. Confirm with Legal if in doubt, but nothing in it is malicious.",
        signs: [
          { where: "domain", what: `${dom} since 2009, p=reject`, why: "The provider's real domain, fully protected." },
          { where: "link", what: `Link stays on eu.${dom}`, why: "The provider's own signing page; text and target agree." },
          { where: "body", what: `Sender legal@${w.domain}`, why: "An internal team you can call to confirm." },
        ],
        actions: ["notify_user"],
      },
    });
  }

  return out;
}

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

/** The analyst-facing message (no answer, no staff title). */
export type PublicPhishReport = Omit<PhishSample, "answer" | "title" | "verdict" | "kind" | "difficulty">;
export function publicReport(s: PhishSample): PublicPhishReport {
  const { answer: _a, title: _t, verdict: _v, kind: _k, difficulty: _d, ...pub } = s;
  return pub;
}

/** Grade a decision: the verdict counts most, then the response actions (missing and needless both cost). */
export function gradePhishDecision(s: PhishSample, verdict: PhishVerdict, actions: ResponseAction[]): { score: number; verdictRight: boolean; missing: ResponseAction[]; extra: ResponseAction[] } {
  const verdictRight = verdict === s.verdict;
  const want = new Set(s.answer.actions), got = new Set(actions);
  const missing = [...want].filter(a => !got.has(a));
  const extra = [...got].filter(a => !want.has(a));
  const actionScore = want.size ? Math.max(0, (want.size - missing.length - extra.length * 0.5) / want.size) : 1;
  return { score: Math.round((verdictRight ? 60 : 0) + 40 * actionScore), verdictRight, missing, extra };
}
