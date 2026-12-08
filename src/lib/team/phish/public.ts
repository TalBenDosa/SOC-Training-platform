/**
 * The client-safe half of the reported-message window (Tier-3, Team Training): types, labels and pure helpers
 * the browser needs. No sample, no answer and no grading lives here: those stay in library.ts, which only the
 * server (the phish route and the dev-only preview's server actions) imports.
 *
 * Evidence upgrade (Tal, 2026-12-08): the window no longer hands over the answer. There is no parsed
 * authentication summary, no coloured pass/fail pills and no sandbox verdict. The analyst fills an
 * authentication worksheet from the raw headers and the DNS records, reads raw sandbox reports (which a
 * cloaking kit can fool) and cites the identifiers behind the verdict; a right verdict without them is a guess.
 */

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

/** Investigation steps the window records. `sbx:` is the URL sandbox for a link, `att:` the file sandbox. */
export type StepKey = "headers" | "trace" | "clicks" | `domain:${string}` | `link:${string}` | `sbx:${string}` | `att:${string}`;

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
  /** The apex SPF TXT record, or "(no record)". */
  spf: string;
  /** The _dmarc TXT record, or "(no record)". */
  dmarc: string;
  a: string;
  hosting: string;
  /** Other TXT records in the zone, by full name: SPF of sub-domains and DKIM keys (selector._domainkey). */
  txt?: [string, string][];
}

/** One line of the web proxy log for a user. */
export interface ProxyRow { at: string; method: "GET" | "POST"; url: string; status: number; bytes: number }

export interface Click {
  user: string; at: string; kind: "link" | "attachment"; host: string; proxy: "allowed" | "blocked";
  /** The browser sent a form (a password) to the page. */
  posted: boolean;
  signIn?: { at: string; ip: string; country: string; result: "success" | "failure"; app: string };
  /** What the web proxy logged for this user, in order. */
  proxyLog?: ProxyRow[];
}

/**
 * A raw sandbox report: what the sandbox saw, never a verdict. For a URL: the redirect chain, the final page,
 * the requests, the form target and the certificate. For a file: what it is, the process tree, dropped files
 * and network. A cloaking kit can show the sandbox a harmless page; the proxy log of a real user may differ.
 */
export interface SandboxReport {
  target: string;
  env: string;
  redirects?: { url: string; status: number }[];
  finalTitle?: string;
  screenshot?: string;
  requests?: { method: "GET" | "POST"; url: string; status: number; type: string }[];
  formAction?: string | null;
  tls?: { subject: string; issuer: string; issued: string } | null;
  download?: { name: string; type: string; size: number; sha256: string } | null;
  file?: { type: string; size: number; sha256: string; contents?: string[] };
  processes?: { pid: number; ppid: number; image: string; cmd: string }[];
  dropped?: { path: string; size: number; sha256: string }[];
  network?: { proto: string; dst: string; port: number; detail: string }[];
}

export interface PhishSign { where: "header" | "body" | "link" | "attachment" | "domain" | "trace" | "clicks"; what: string; why: string }

// ── the authentication worksheet ─────────────────────────────────────────────

export type FailedControl = "none" | "spf" | "dkim" | "dmarc_alignment" | "reply_to" | "domain_age" | "display_name";
export const FAILED_LABEL: Record<FailedControl, string> = {
  none: "None: every control held",
  spf: "SPF: the sending IP is not authorised",
  dkim: "DKIM: the signature did not verify",
  dmarc_alignment: "DMARC alignment: no passing check matches the From domain",
  reply_to: "Reply-To: replies go to another domain",
  domain_age: "Domain age: the sending domain is new",
  display_name: "Display name: the name claims someone the address is not",
};
export const FAILED_CONTROLS: FailedControl[] = ["none", "spf", "dkim", "dmarc_alignment", "reply_to", "domain_age", "display_name"];

export type YesNo = "yes" | "no";
export interface Worksheet {
  /** The address that connected to the company's mail gateway (the right Received hop). */
  sendingIp: string;
  returnPathDomain: string;
  fromDomain: string;
  /** The d= of the DKIM-Signature, or "none". */
  dkimDomain: string;
  /** Does the SPF record of the Return-Path domain authorise the sending IP? */
  spfAuthorised: YesNo | "no_record" | "";
  /** Return-Path domain and From domain share the organisational domain (relaxed alignment). */
  spfAligned: YesNo | "";
  /** DKIM d= and From domain share the organisational domain (relaxed alignment). */
  dkimAligned: YesNo | "no_signature" | "";
  /** The p= of the From domain's DMARC record. */
  dmarcPolicy: "none" | "quarantine" | "reject" | "no_record" | "";
  failed: FailedControl[];
  why: string;
}
export type WorksheetField = Exclude<keyof Worksheet, "why">;
export const WS_FIELDS: { key: WorksheetField; label: string; help: string; options?: [string, string][] }[] = [
  { key: "sendingIp", label: "Sending IP", help: "The address that handed the message to our mail gateway (read the Received chain)" },
  { key: "returnPathDomain", label: "Return-Path domain", help: "The envelope sender's domain (SPF checks this one)" },
  { key: "fromDomain", label: "From domain", help: "The domain in the From address the user sees" },
  { key: "dkimDomain", label: "DKIM d=", help: "The signing domain in the DKIM-Signature, or none" },
  { key: "spfAuthorised", label: "IP authorised by SPF?", help: "Look up the Return-Path domain's SPF record (and its includes) in Domains", options: [["yes", "Yes"], ["no", "No"], ["no_record", "No SPF record"]] },
  { key: "spfAligned", label: "SPF aligned with From?", help: "Return-Path and From share the organisational domain", options: [["yes", "Yes"], ["no", "No"]] },
  { key: "dkimAligned", label: "DKIM aligned with From?", help: "DKIM d= and From share the organisational domain", options: [["yes", "Yes"], ["no", "No"], ["no_signature", "No signature"]] },
  { key: "dmarcPolicy", label: "DMARC policy (From domain)", help: "The p= of _dmarc for the From domain", options: [["none", "p=none"], ["quarantine", "p=quarantine"], ["reject", "p=reject"], ["no_record", "No DMARC record"]] },
  { key: "failed", label: "Which control failed", help: "Pick every one that applies, or none" },
];
export const EMPTY_WORKSHEET: Worksheet = { sendingIp: "", returnPathDomain: "", fromDomain: "", dkimDomain: "", spfAuthorised: "", spfAligned: "", dkimAligned: "", dmarcPolicy: "", failed: [], why: "" };

/** An identifier the analyst cites for the verdict: a worksheet field or a check they ran. */
export type EvidenceRef = `ws:${WorksheetField}` | StepKey;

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
    /** Raw sandbox reports: `att:<file>` for files, `sbx:<link id>` for links. */
    sandbox: Record<string, SandboxReport>;
    domains: DomainFacts[];
    required: StepKey[];
  };
  answer: {
    summary: string; signs: PhishSign[]; actions: ResponseAction[];
    /** The true worksheet, field by field (server only). */
    worksheet: Omit<Worksheet, "failed" | "why"> & { failed: { required: FailedControl[]; alsoOk: FailedControl[] } };
    /** The identifiers that prove the verdict: citing `need` of them (valid ones) confirms it. */
    evidence: { refs: EvidenceRef[]; need: number };
  };
}

// ── pure helpers ─────────────────────────────────────────────────────────────

/** The registrable domain of a host (two labels), or the address itself. */
export function registrable(host: string): string {
  const h = host.toLowerCase().trim().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return h;
  return h.split(".").slice(-2).join(".");
}
export const hostOf = (href: string) => { try { return new URL(href).hostname; } catch { return ""; } };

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

/** Sender-side domains an analyst can look up without decoding anything (From, Reply-To, Return-Path, DKIM d=, X-Originating-IP). */
export function senderDomains(r: PublicPhishReport): string[] {
  const h = (k: string) => r.headers.find(([x]) => x === k)?.[1] ?? "";
  const addr = (s: string) => /@([^>\s]+)/.exec(s)?.[1];
  const dkim = /\bd=([^;\s]+)/.exec(h("DKIM-Signature"))?.[1];
  const origin = /\[?(\d{1,3}(?:\.\d{1,3}){3})\]?/.exec(h("X-Originating-IP"))?.[1];
  return [...new Set([addr(r.message.fromAddr), r.message.replyTo && addr(r.message.replyTo), addr(h("Return-Path")), dkim, origin]
    .filter((d): d is string => !!d).map(registrable))];
}

export type Lookup =
  | { kind: "domain"; facts: DomainFacts | null; /** SPF includes named in its records, resolved. */ includes: [string, string][] }
  | { kind: "link"; href: string }
  | { kind: "sandbox"; report: SandboxReport }
  | { kind: "trace"; trace: PhishSample["investigation"]["trace"] }
  | { kind: "clicks"; clicks: Click[] };

/** Domains a check's result names (redirects, requests, form targets, proxy rows): the analyst can look them up next. */
export function domainsInLookup(l: Lookup | null | undefined): string[] {
  if (!l) return [];
  const urls: string[] = [];
  if (l.kind === "link") urls.push(l.href);
  if (l.kind === "sandbox") {
    const r = l.report;
    urls.push(...(r.redirects ?? []).map(x => x.url), ...(r.requests ?? []).map(x => x.url));
    if (r.formAction) urls.push(r.formAction);
  }
  const ips: string[] = [];
  if (l.kind === "clicks") for (const c of l.clicks) { urls.push(...(c.proxyLog ?? []).map(x => x.url)); if (c.signIn) ips.push(c.signIn.ip); }
  return [...new Set([...urls.map(hostOf).filter(Boolean), ...ips].map(registrable))];
}

/** Decision as the window submits it. */
export interface PhishDecisionInput { verdict: PhishVerdict; actions: ResponseAction[]; reply: string; note: string; worksheet: Worksheet; evidence: EvidenceRef[] }
export type EvidenceStatus = "confirmed" | "guess" | "wrong";
export interface WorksheetRow { field: WorksheetField; label: string; given: string; expected: string; right: boolean }
/** What comes back once it is graded (the debrief: only after the decision). */
export interface PhishDecisionResult {
  score: number; verdict_right: boolean; expected_verdict: PhishVerdict; missing: ResponseAction[]; extra: ResponseAction[]; skipped: StepKey[];
  evidence_status?: EvidenceStatus; evidence_valid?: EvidenceRef[]; evidence_key?: EvidenceRef[]; evidence_need?: number;
  worksheet_rows?: WorksheetRow[]; summary?: string; signs?: PhishSign[];
  verdict?: PhishVerdict; actions?: ResponseAction[];
}
export interface PhishReportState { checks: { step: StepKey; result: Lookup | null }[]; decision: PhishDecisionResult | null }

export const STEP_LABEL = (s: StepKey) => s === "headers" ? "read the headers" : s === "trace" ? "message trace" : s === "clicks" ? "proxy and sign-in logs"
  : s.startsWith("domain:") ? `look up ${s.slice(7)}` : s.startsWith("link:") ? `decode link ${s.slice(5)}` : s.startsWith("sbx:") ? `URL sandbox, link ${s.slice(4)}` : `file sandbox, ${s.slice(4)}`;
export const evidenceLabel = (e: EvidenceRef) => e.startsWith("ws:") ? `Worksheet: ${WS_FIELDS.find(f => f.key === e.slice(3))?.label ?? e.slice(3)}` : STEP_LABEL(e as StepKey);
