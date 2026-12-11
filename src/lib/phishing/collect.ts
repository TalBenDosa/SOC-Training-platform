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
    else if (b.t === "form") out.push({ url: b.action, where: "Form action (where the form sends data)" });
    else if (b.t === "hero") { fromInl(b.inl, "Link", out); if (b.sub) fromInl(b.sub, "Link", out); }
    else if (b.t === "footerlinks") b.links.forEach(l => out.push({ url: l.href, where: `Footer link: "${l.text}"` }));
    else if (b.t === "popup") { out.push({ url: b.url, where: `Window inside the page: "${b.title}"` }); fromBlocks(b.body, out, qrs); }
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
  return { spots: m, duplicates };
}

export interface UrlEntry { url: string; where: string; qr?: number }
/**
 * Every row of the URLs tool, in the order the tool lists them (W1-6): each place a URL sits in
 * the artifact, decoded QR payloads (only once decoded, unless `allDecoded`), then every
 * tools.urls entry found elsewhere (the ticket, logs, a later step). The gate (G11) uses the
 * same list, so a URL the key relies on is always one the learner can open.
 */
export function urlToolEntries(c: PhishCase, decoded: (i: number) => boolean = () => true): UrlEntry[] {
  const { urls, qrs } = collectCase(c);
  const fromQr = qrs.map((p, i) => ({ url: p, where: "QR code payload", qr: i })).filter(x => decoded(x.qr) && /^https?:\/\//i.test(x.url));
  const other = c.tools.urls
    .filter(u => !urls.some(x => x.url === u.url) && !qrs.includes(u.url))
    .map(u => ({ url: u.url, where: "From the ticket / other evidence" }));
  return [...urls, ...fromQr, ...other];
}

const uniq = (xs: (string | undefined)[]): string[] => {
  const seen = new Set<string>(); const out: string[] = [];
  for (const x of xs) { const v = x?.trim(); if (!v || seen.has(v.toLowerCase())) continue; seen.add(v.toLowerCase()); out.push(v); }
  return out;
};

/**
 * Scope step candidates (W2-5): every recipient, account and host that appears in the tool rows,
 * affected or not, so the list itself gives nothing away.
 */
export function scopeCandidates(c: PhishCase): { recipients: string[]; accounts: string[]; hosts: string[] } {
  const t = c.tools;
  return {
    recipients: uniq(t.mailboxSearch?.rows.map(r => r.recipient) ?? []),
    accounts: uniq([
      ...(t.signInLog?.rows.map(r => r.user) ?? []),
      ...(t.proxyLogs?.map(r => r.user) ?? []),
      ...(t.endpointEvents?.rows.map(r => r.user) ?? []),
    ]),
    hosts: uniq([...(t.endpointEvents?.rows.map(r => r.host) ?? []), ...(t.proxyLogs?.map(r => r.host) ?? [])]),
  };
}

const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const IS_IP = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const PHONE_RE = /\+\d[\d ]{6,}\d/g;

/**
 * Target candidates for actions with a target (W2-4), per kind, from the shipped case only:
 * every sender address in the headers, every domain and URL host, every URL, every IP, every
 * account and host in the tool rows, the SMS sender and every number in the thread.
 */
export function targetCandidates(c: PhishCase): Record<TargetKind, string[]> {
  const a = c.artifact;
  const urls = uniq(urlToolEntries(c).map(u => u.url));
  const hosts = urls.map(u => parseUrl(u)).filter(p => p && !p.isIp).map(p => p!.host.toLowerCase());
  const scope = scopeCandidates(c);
  const addresses: string[] = [];
  if (a.kind === "email") {
    addresses.push(a.fromAddress, a.replyTo ?? "");
    for (const line of a.rawHeaders.split("\n")) {
      if (line === "") break;
      if (/^(From|Reply-To|Return-Path|Sender):/i.test(line)) addresses.push(...(line.match(EMAIL_RE) ?? []));
    }
  }
  // The mail that carried a web or SMS lure is in the mail search: its senders are block targets too.
  for (const r of c.tools.mailboxSearch?.rows ?? []) addresses.push(...(r.sender.match(EMAIL_RE) ?? []));
  for (const m of c.tools.mailboxSearch?.messages ?? []) addresses.push(...(m.from.match(EMAIL_RE) ?? []));
  const ips: string[] = [...(c.tools.ips?.map(i => i.ip) ?? []), ...(c.tools.signInLog?.rows.map(r => r.clientIp) ?? [])];
  for (const d of c.tools.domains) ips.push(...(d.a ?? []));
  const numbers: string[] = [];
  if (a.kind === "sms") {
    numbers.push(a.sender);
    for (const m of a.messages) for (const i of m.inl) { const txt = typeof i === "string" ? i : "text" in i ? i.text : ""; numbers.push(...(txt.match(PHONE_RE) ?? [])); }
  }
  return {
    address: uniq(addresses.map(x => x.toLowerCase())),
    domain: uniq([...c.tools.domains.map(d => d.domain.toLowerCase()), ...hosts]),
    url: urls,
    ip: uniq(ips.filter(ip => IS_IP.test(ip))),
    account: scope.accounts,
    host: scope.hosts,
    number: uniq(numbers),
  };
}
