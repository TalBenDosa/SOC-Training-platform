/** Collect what the tools can look at from a case: every URL, QR payload and spot. */
import type { Block, Inline, PhishCase, TargetKind } from "./types";
import { parseUrl } from "./urlTools";

export interface FoundUrl { url: string; where: string }

function fromInl(inl: Inline[], where: string, out: FoundUrl[]) {
  for (const i of inl) if (typeof i !== "string" && i.t === "link") out.push({ url: i.href, where: `${where}: "${i.text}"` });
}
function fromBlocks(blocks: Block[], out: FoundUrl[], qrs: string[]) {
  for (const b of blocks) {
    if (b.t === "p" || b.t === "h" || b.t === "small") fromInl(b.inl, "Link", out);
    else if (b.t === "list") b.items.forEach(it => fromInl(it, "Link", out));
    else if (b.t === "table") b.rows.forEach(r => r.forEach(c => fromInl(c, "Link", out)));
    else if (b.t === "button") out.push({ url: b.href, where: `Button: "${b.text}"` });
    else if (b.t === "qr") qrs.push(b.payload);
    // Wave R (R11 playtest): where a form posts is read in the page source or the sandbox run, never handed over with the artifact.
    else if (b.t === "hero") { fromInl(b.inl, "Link", out); if (b.sub) fromInl(b.sub, "Link", out); }
    else if (b.t === "footerlinks") b.links.forEach(l => out.push({ url: l.href, where: `Footer link: "${l.text}"` }));
    else if (b.t === "popup") { out.push({ url: b.url, where: `Window "${b.title}", its address line` }); fromBlocks(b.body, out, qrs); }
  }
}

/**
 * Every place a URL appears in the artifact, in reading order. The same URL behind a button
 * and a text link is listed twice (W1-6): where a link sits is part of the evidence.
 */
export function collectCase(c: PhishCase): { urls: FoundUrl[]; qrs: string[] } {
  const urls: FoundUrl[] = [], qrs: string[] = [];
  const a = c.artifact;
  if (a.kind === "email") fromBlocks(a.body, urls, qrs);
  else if (a.kind === "web") { urls.push({ url: a.url, where: "Address bar" }); fromBlocks(a.body, urls, qrs); }
  else a.messages.forEach(m => fromInl(m.inl, `Link in the message of ${m.time.replace(/^Today /, "today ")}`, urls));
  return { urls, qrs };
}

/** Every clickable spot id of a case with a short label, in artifact order. Duplicates are reported. */
export function caseSpots(c: PhishCase): { spots: Map<string, string>; duplicates: string[] } {
  const m = new Map<string, string>();
  const duplicates: string[] = [];
  const add = (id: string | undefined, label: string) => {
    if (!id) return;
    if (m.has(id)) duplicates.push(id);
    m.set(id, label);
  };
  const inl = (xs: Inline[]) => xs.forEach(i => { if (typeof i !== "string" && (i.t === "spot" || i.t === "link")) add(i.spot, i.text); });
  const blocks = (bs: Block[]) => bs.forEach(b => {
    if (b.t === "p" || b.t === "h" || b.t === "small") inl(b.inl);
    else if (b.t === "list") b.items.forEach(inl);
    else if (b.t === "table") b.rows.forEach(r => r.forEach(inl));
    else if (b.t === "form") { add(b.spot, "form"); b.fields.forEach(f => add(f.spot, f.label)); }
    else if (b.t === "popup") { add(b.spot, "popup"); add(b.urlSpot, "popup url"); blocks(b.body); }
    else if (b.t === "footerlinks") b.links.forEach(l => add(l.spot, l.text));
    else if (b.t === "hero") { add(b.spot, "hero"); inl(b.inl); if (b.sub) inl(b.sub); }
    else if ("spot" in b) add(b.spot, b.t);
  });
  const a = c.artifact;
  if (a.kind === "email") {
    add(a.fromSpot, "from"); add(a.replyToSpot, "reply-to"); add(a.dateSpot, "date"); add(a.subjectSpot, "subject");
    a.clientBanners?.forEach(b => add(b.spot, "banner"));
    a.headerSpots?.forEach(h => add(h.spot, `${h.header}: ${h.match}`));
    a.attachments?.forEach(x => add(x.spot, x.name));
    blocks(a.body);
  } else if (a.kind === "web") { add(a.urlSpot, "url"); blocks(a.body); }
  else { add(a.senderSpot, "sender"); a.messages.forEach(msg => inl(msg.inl)); }
  // W2-2: evidence rows in the tools are spots too (neutral ids e1..eN).
  const t = c.tools;
  t.proxyLogs?.forEach(r => add(r.spot, `proxy ${r.time} ${r.method} ${r.url}`));
  t.signInLog?.rows.forEach(r => add(r.spot, `sign-in ${r.time} ${r.user} ${r.eventType}`));
  t.endpointEvents?.rows.forEach(r => add(r.spot, `endpoint ${r.time} ${r.host} ${r.action}`));
  t.mailboxSearch?.rows.forEach(r => add(r.spot, `mail ${r.time} ${r.recipient} ${r.status}`));
  t.businessRecords?.forEach(r => add(r.spot, `${r.system}: ${r.title}`));
  t.auditLogs?.forEach(l => l.rows.forEach(r => add(r.spot, `audit ${r.time} ${r.user ?? ""} ${r.event}`)));
  t.domains.forEach(d => add(d.spot, `WHOIS ${d.domain}`));
  if (t.messageTrace) add(t.messageTrace.spot, `trace recipients ${t.messageTrace.recipients} delivered ${t.messageTrace.delivered}`);
  return { spots: m, duplicates };
}

/**
 * What the learner has opened so far (R2 G3). A URL or domain that sits only in a tool's rows is
 * listed in the URLs tool and offered as a target only after that tool was opened (or, for a
 * sandbox report, after that sandbox run). "all" = everything opened (the gate and the grader).
 *  tabs: tool tabs opened ("headers", "proxy", "endpoint", "mailbox", "signin", "records", "files", "trace");
 *  ran: sandbox runs ("url:<url>", "file:<attachment spot>") and the page source fetch ("source").
 */
/**
 * What the learner has opened so far (R2 G3): tool tabs, sandbox runs ("url:<url>", "file:<spot>")
 * and decoded QR payloads. "all" = everything (the gate, the grader).
 */
export type Found = "all" | { tabs: ReadonlySet<string>; ran: ReadonlySet<string>; decoded?: ReadonlySet<number> };
const decodedIn = (found: Found) => (i: number) => found === "all" || !found.decoded || found.decoded.has(i);

export interface UrlEntry { url: string; where: string; qr?: number }

const SOURCE_LABEL: Record<string, string> = {
  ticket: "From the ticket", headers: "From the message headers", source: "From the page source",
  proxy: "From the proxy log", endpoint: "From the endpoint events", mailbox: "From the mail search",
  signin: "From the sign-in log", records: "From the records", files: "From the attachment analysis",
  trace: "From the message trace", audit: "From the audit logs",
};

function samePagePath(page: string, url: string, source: string): boolean {
  try {
    const p = new URL(page), u = new URL(url);
    return p.host === u.host && u.pathname.length > 1 && (source.includes(`"${u.pathname}"`) || source.includes(`"${u.pathname}${u.search}"`));
  } catch { return false; }
}

/**
 * Where each tools.urls entry that is not on the artifact can be found: "ticket", a tool tab, or
 * "url:<other url>" / "file:<spot>" (a sandbox report). Empty = nowhere (the gate fails it, G13).
 */
export function urlSources(c: PhishCase, url: string): string[] {
  const out: string[] = [];
  const has = (x: unknown) => typeof x === "string" ? x.includes(url) : JSON.stringify(x ?? "").includes(url);
  const a = c.artifact;
  if (has(c.brief) || (a.kind === "web" && has(a.arrivedFrom))) out.push("ticket");
  if (a.kind === "email" && has(a.rawHeaders)) out.push("headers");
  // Wave R: a file the page loads by a path on its own host ("/static/app.js") is found in the source too.
  if (a.kind === "web" && (has(a.source) || samePagePath(a.url, url, a.source))) out.push("source");
  const t = c.tools;
  if (t.proxyLogs?.some(r => has(r))) out.push("proxy");
  if (t.endpointEvents?.rows.some(r => has(r))) out.push("endpoint");
  if (t.mailboxSearch && has(t.mailboxSearch)) out.push("mailbox");
  if (t.signInLog?.rows.some(r => has(r))) out.push("signin");
  if (t.businessRecords?.some(r => has(r))) out.push("records");
  if (t.auditLogs?.some(l => l.rows.some(r => has(r)))) out.push("audit");
  if (t.messageTrace && has(t.messageTrace)) out.push("trace");
  if (a.kind === "email") for (const f of a.attachments ?? []) {
    if (has(f.analysis.details)) out.push("files");
    else if (has(f.analysis.sandbox)) out.push(`file:${f.spot}`);
  }
  for (const u of t.urls) {
    if (u.url === url) continue;
    if (has(u.redirects) || has(u.finalUrl) || has(u.httpRequests) || has(u.formAction)) out.push(`url:${u.url}`);
  }
  return out;
}
// Wave R: the page source is fetched with a tool step ("source" in ran), not read by opening a tab.
const opened = (src: string, found: Found) =>
  found === "all" || src === "ticket" || (/^(url|file):/.test(src) || src === "source" ? found.ran.has(src) : found.tabs.has(src));

/**
 * Every row of the URLs tool, in the order the tool lists them (W1-6): each place a URL sits in
 * the artifact, decoded QR payloads (only once decoded, unless `allDecoded`), then every
 * tools.urls entry found elsewhere, but only once the learner has opened where it is (R2 G3).
 * The gate (G11, G13) uses the same list with everything opened.
 */
export function urlToolEntries(c: PhishCase, decoded: (i: number) => boolean = () => true, found: Found = "all"): UrlEntry[] {
  const { urls, qrs } = collectCase(c);
  const fromQr = qrs.map((p, i) => ({ url: p, where: "QR code payload", qr: i })).filter(x => decoded(x.qr) && /^https?:\/\//i.test(x.url));
  const shown = new Set([...urls.map(x => x.url), ...fromQr.map(x => x.url)]);
  const other: UrlEntry[] = [];
  // Several passes: a URL found in the sandbox report of a URL found only in the proxy log.
  for (let pass = 0; pass < 4; pass++) {
    for (const u of c.tools.urls) {
      if (shown.has(u.url) || qrs.includes(u.url)) continue;
      const src = urlSources(c, u.url).find(x => opened(x, found) && (!x.startsWith("url:") || shown.has(x.slice(4))));
      if (!src) continue;
      shown.add(u.url);
      other.push({ url: u.url, where: src.startsWith("url:") ? "From the sandbox run of another URL" : src.startsWith("file:") ? "From the attachment sandbox run" : SOURCE_LABEL[src] ?? "From other evidence" });
    }
  }
  return [...urls, ...fromQr, ...other];
}

const uniq = (xs: (string | undefined)[]): string[] => {
  const seen = new Set<string>(); const out: string[] = [];
  for (const x of xs) { const v = x?.trim(); if (!v || seen.has(v.toLowerCase())) continue; seen.add(v.toLowerCase()); out.push(v); }
  return out;
};

/** Service principals and machine accounts are not people to scope or reset (R2 G4). */
const SERVICE_ACCOUNT = /^(system|local service|network service|nt authority\\.*|.*\$|anonymous|-)$/i;
/** A user as the logs write it, as a UPN: a bare name gets the organisation's domain (R2 G4). */
const PERSON_LOGIN = /^[a-z][a-z0-9-]*\.[a-z][a-z0-9.-]*$/i;
function upn(c: PhishCase, user: string): string | null {
  const v = user.trim().replace(/^[A-Za-z0-9-]+\\/, "");
  if (!v || SERVICE_ACCOUNT.test(user.trim()) || SERVICE_ACCOUNT.test(v)) return null;
  if (v.includes("@")) return v.toLowerCase();
  // R5 playtest: only a person's directory login (first.last style) becomes "<login>@<org domain>". A cloud
  // user id, a code-hosting handle or a CI account is not a mailbox of the organisation, and inventing one
  // made fake choices such as "3448b4d8-...@pakkasranta.com". Those identities are handled by the actions.
  if (!PERSON_LOGIN.test(v)) return null;
  return c.org?.domain ? `${v.toLowerCase()}@${c.org.domain.toLowerCase()}` : v.toLowerCase();
}
const HOST_RE = /\b[A-Z]{2,5}(?:-[A-Z0-9]{1,5})?-\d{3,4}\b/g;
/**
 * R3 playtest: business-record ids look like host names (INV-2026-1184, PO-2026-0931, CHG-2025-0419,
 * RITM0041187). Only real devices are hosts: an id with a year in the middle, or a document prefix, is not.
 */
// Wave O (R9 playtest, tier1 and tier2): a booking or reservation number (TS-7305-2281, all digits after the prefix) and a
// hash name (SHA-256) are not devices either. Every device name in the cases has letters after its prefix (FH-NB-031).
const NOT_A_HOST = /^(INV|PO|CHG|CRQ|RITM|INC|REQ|TKT|CASE|SR|CR|PR|SO|WO|TASK|PRJ|QT|ORD|BK|DOC|ALR|DLP|SHA|MD)-|^[A-Z]{2,5}-20\d{2}-\d+$|^[A-Z]{2,5}-\d{3,}-\d{3,4}$/;
const deviceIds = (v: string) => (v.match(HOST_RE) ?? []).filter(x => !NOT_A_HOST.test(x));
const USER_FIELD = /^(primary user|user|owner|requested by|ordered by|requester|assigned to)$/i;
const USER_TOKEN = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|\b[a-z]\.[a-z]+\b/g;

/**
 * Scope step candidates (W2-5): every recipient, account and host that appears in the tool rows
 * and records, affected or not, so the list itself gives nothing away. Accounts are UPNs, one
 * entry per person (R2 G4); service principals are left out.
 */
export function scopeCandidates(c: PhishCase): { recipients: string[]; accounts: string[]; hosts: string[] } {
  const t = c.tools;
  const recUsers: string[] = [], recHosts: string[] = [];
  for (const r of t.businessRecords ?? []) {
    recHosts.push(...deviceIds(r.title));
    for (const f of r.fields) {
      recHosts.push(...deviceIds(f.v));
      if (USER_FIELD.test(f.k)) recUsers.push(...(f.v.match(USER_TOKEN) ?? []));
    }
  }
  const users = [
    ...(t.signInLog?.rows.map(r => r.user) ?? []),
    ...(t.proxyLogs?.map(r => r.user) ?? []),
    ...(t.endpointEvents?.rows.map(r => r.user ?? "") ?? []),
    ...(t.auditLogs?.flatMap(l => l.rows.map(r => r.user ?? "")) ?? []),
    ...recUsers,
  ].map(u => upn(c, u) ?? undefined);
  return {
    recipients: uniq(t.mailboxSearch?.rows.map(r => r.recipient) ?? []),
    accounts: uniq(users),
    hosts: uniq([...(t.endpointEvents?.rows.map(r => r.host) ?? []), ...(t.proxyLogs?.map(r => r.host) ?? []), ...recHosts]),
  };
}

/**
 * R7 playtest (tier1): the scope step per level. Advanced and expert: every group. Intermediate: a light
 * step, the accounts group only, offered whenever the case's rows name accounts (so its presence says
 * nothing about the answer). Beginner: none.
 */
export function scopeOptionsAt(c: PhishCase): { recipients: string[]; accounts: string[]; hosts: string[] } {
  if (c.level === "beginner") return { recipients: [], accounts: [], hosts: [] };
  const sc = scopeCandidates(c);
  return c.level === "intermediate" ? { recipients: [], accounts: sc.accounts, hosts: [] } : sc;
}

/** An address list as written in a header: the addr-spec of each mailbox, never the display name or a VERP fragment (R2 G4). */
export function addresses(value: string): string[] {
  const out: string[] = [];
  const angle = [...value.matchAll(/<([^<>\s]+@[^<>\s]+)>/g)].map(m => m[1]);
  if (angle.length) out.push(...angle);
  else out.push(...(value.match(/[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) ?? []));
  return out.map(x => x.replace(/^mailto:/i, "").toLowerCase());
}
const IS_IP = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const PHONE_RE = /\+\d[\d ]{6,}\d/g;
/** Records that only resolve SPF or DKIM (an include target, a provider's key host) are not blockable domains (R2 G4). */
const DNS_HELPER = /^(_[a-z0-9-]+\.|spf\d*\.)|(^|\.)protection\.outlook\.com$|\._domainkey\./i;

/** Text the learner can read so far: the artifact (attachment analysis only once opened), the ticket and the opened tools. */
function visibleText(c: PhishCase, found: Found): string {
  const a = c.artifact;
  const parts: unknown[] = [c.brief];
  if (a.kind === "email") {
    const { attachments, ...rest } = a;
    parts.push(rest, attachments?.map(f => ({ name: f.name, mime: f.mime, sha256: f.sha256 })));
    for (const f of attachments ?? []) {
      if (found === "all" || found.tabs.has("files")) parts.push(f.analysis.magic, f.analysis.details);
      if (found === "all" || found.ran.has(`file:${f.spot}`)) parts.push(f.analysis.sandbox);
    }
  } else parts.push(a);
  const t = c.tools;
  const tab = (id: string) => found === "all" || found.tabs.has(id);
  if (tab("proxy")) parts.push(t.proxyLogs);
  if (tab("endpoint")) parts.push(t.endpointEvents);
  if (tab("mailbox")) parts.push(t.mailboxSearch);
  if (tab("signin")) parts.push(t.signInLog);
  if (tab("records")) parts.push(t.businessRecords);
  if (tab("trace")) parts.push(t.messageTrace);
  if (tab("audit")) parts.push(t.auditLogs);
  for (const u of t.urls) if (found === "all" || found.ran.has(`url:${u.url}`)) parts.push(u.redirects, u.finalUrl, u.httpRequests, u.formAction);
  return JSON.stringify(parts).toLowerCase();
}

/**
 * Domains of tools.domains the learner can know of so far (R2 G3): named in what they can read, a
 * host of a listed URL, or named in the DNS answers of such a domain (an SPF include, a CNAME).
 */
export function knownDomains(c: PhishCase, found: Found = "all"): string[] {
  const text = visibleText(c, found);
  const known = new Set<string>();
  for (const u of urlToolEntries(c, decodedIn(found), found)) { const p = parseUrl(u.url); if (p && !p.isIp) known.add(p.host.toLowerCase()); }
  // R8 playtest: a host under the domain (dl.example.com in a proxy row) names it too, so a preceding dot counts.
  const named = (d: string) => new RegExp(`(^|[^a-z0-9-])${d.replace(/[.*+?^${}()|[\]\\-]/g, "\\$&")}(?![a-z0-9-]|\\.[a-z0-9])`).test(text);
  let grew = true;
  while (grew) {
    grew = false;
    for (const d of c.tools.domains) {
      const n = d.domain.toLowerCase();
      if (known.has(n)) continue;
      const viaDns = c.tools.domains.some(o => known.has(o.domain.toLowerCase()) && JSON.stringify([o.spf, o.mx, o.nameServers, o.dkim]).toLowerCase().includes(n));
      const viaHost = [...known].some(h => h.endsWith(`.${n}`));
      if (named(n) || viaDns || viaHost) { known.add(n); grew = true; }
    }
  }
  return c.tools.domains.map(d => d.domain).filter(d => known.has(d.toLowerCase()));
}

/**
 * Target candidates for actions with a target (W2-4), per kind, from the shipped case only: every
 * sender address in the headers and the mail search, every domain and URL host the learner can
 * know of, every URL listed in the URLs tool, every IP, every account and host in the tool rows,
 * the SMS sender and every number in the thread. `found` limits URLs and domains to what was
 * opened (R2 G3); the gate passes "all".
 */
export function targetCandidates(c: PhishCase, found: Found = "all"): Record<TargetKind, string[]> {
  const a = c.artifact;
  const urls = uniq(urlToolEntries(c, decodedIn(found), found).map(u => u.url));
  const hosts = urls.map(u => parseUrl(u)).filter(p => p && !p.isIp).map(p => p!.host.toLowerCase());
  const scope = scopeCandidates(c);
  const addrs: string[] = [];
  if (a.kind === "email") {
    addrs.push(...addresses(a.fromAddress), ...addresses(a.replyTo ?? ""));
    let name = "";
    const hdr: Record<string, string> = {};
    for (const line of a.rawHeaders.split("\n")) {
      if (line === "") break;
      const m = /^([A-Za-z0-9-]+):\s?(.*)$/.exec(line);
      if (m) { name = m[1].toLowerCase(); hdr[name] = (hdr[name] ? hdr[name] + ", " : "") + m[2]; }
      else if (/^[ \t]/.test(line) && name) hdr[name] += " " + line.trim();
    }
    for (const h of ["from", "reply-to", "return-path", "sender"]) if (hdr[h]) addrs.push(...addresses(hdr[h]));
  }
  // The mail that carried a web or SMS lure is in the mail search: its senders are block targets too.
  for (const r of c.tools.mailboxSearch?.rows ?? []) addrs.push(...addresses(r.sender));
  for (const m of c.tools.mailboxSearch?.messages ?? []) addrs.push(...addresses(m.from));
  const ips: string[] = [...(c.tools.ips?.map(i => i.ip) ?? []), ...(c.tools.signInLog?.rows.map(r => r.clientIp) ?? [])];
  for (const d of c.tools.domains) ips.push(...(d.a ?? []));
  const numbers: string[] = [];
  if (a.kind === "sms") {
    numbers.push(a.sender);
    for (const m of a.messages) for (const i of m.inl) { const txt = typeof i === "string" ? i : "text" in i ? i.text : ""; numbers.push(...(txt.match(PHONE_RE) ?? [])); }
  }
  return {
    address: uniq(addrs),
    domain: uniq([...knownDomains(c, found).map(d => d.toLowerCase()), ...hosts]).filter(d => !DNS_HELPER.test(d)),
    url: urls,
    ip: uniq(ips.filter(ip => IS_IP.test(ip))),
    account: scope.accounts,
    host: scope.hosts,
    number: uniq(numbers),
  };
}
