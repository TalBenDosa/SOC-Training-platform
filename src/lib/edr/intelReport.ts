/**
 * What a threat-intel lookup shows the analyst: the multi-engine scan, the abuse database, the network or
 * WHOIS / certificate facts, and the relations (passive DNS, files) that tie the value to the rest of the
 * shift. Built from iocIntel.ts, WITHOUT its verdict: no `verdict`, no role, no "source" of the answer. The
 * analyst reads counts, labels and dates and decides, as on a real lookup (2026-12-01).
 *
 * The solo dashboard builds this on the server (POST /api/dashboard/shift/[id]/intel) for a value that is
 * in a row already in the feed, with relations taken only from rows already released. Other surfaces
 * (scenario log, team consoles) build it in the browser from their truth table and the one event at hand.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import { serviceAddressesOf, statedNetFacts, statedVerdicts } from "./ipOwners";
import {
  bestEventFor, domainIntel, iocDigest, extractIocs, hashIntel, ipIntel, isPublicIp, normalizeIoc,
  type EngineResult, type IocTruth, type IocType, type Reputation,
} from "./iocIntel";

export interface IntelResolution { value: string; date: string; via: "your logs" | "reverse DNS" | "passive DNS" }
export interface IntelFile { sha256: string; name?: string; relation: "communicating" | "downloaded" | "contacted" }
export interface IntelRelations {
  /** IP: host names seen on it. Domain: addresses it resolved to. */
  resolutions: IntelResolution[];
  /** Files in the shift that talked to it (IP / domain), or hosts / addresses a file contacted (hash). */
  files: IntelFile[];
  /** Hash only: domains and addresses the file's process contacted in the shift. */
  contacted?: string[];
}

export interface IntelReport {
  type: IocType;
  value: string;
  /** The value the lookup was opened on, when it was a URL. */
  lookedUp?: string;
  scope: "public" | "internal" | "owned";
  reputation?: Reputation;
  ip?: {
    country?: string; asn?: string; isp?: string; usageType?: string; network?: string; hostname?: string;
    abuse: { score: number; totalReports: number; distinctReporters?: number; lastReported?: string; categories: string[]; comments: { date: string; text: string }[] };
  };
  domain?: {
    registrar?: string; creationDate?: string; ageDays: number;
    whois?: { updatedDate: string; expiryDate: string; registrant: string; nameServers: string[] };
    tls?: { issuer: string; subject: string; validFrom: string; validTo: string };
    categories: string[]; tags: string[];
  };
  file?: {
    fileType: string; fileName?: string; originalFileName?: string; malwareName?: string; malwareFamily?: string;
    firstSeen: string; lastSeen: string; tags: string[]; engines: EngineResult[];
    signer?: { name: string; status: string }; names: string[]; prevalence: { label: string; submissions: number };
  };
  relations: IntelRelations;
}

const day = (ts: string | undefined, shift: number) => {
  const ms = Date.parse(ts ?? "");
  return Number.isFinite(ms) ? new Date(ms + shift).toISOString().slice(0, 10) : "";
};
function rawStrings(e: TelemetryEvent, keys: RegExp): string[] {
  const out: string[] = [];
  for (const [k, v] of Object.entries(e.raw ?? {})) {
    if (!keys.test(k)) continue;
    if (typeof v === "string") out.push(...v.split(/[\s,;]+/));
    else if (Array.isArray(v)) for (const x of v) if (typeof x === "string") out.push(x);
  }
  return out;
}
/** Addresses this row says a name resolved to: the DNS answer fields, or the server the request went to. */
function serverIps(e: TelemetryEvent): string[] {
  const answers = [e.dns?.response ?? "", ...rawStrings(e, /^dns\.(answers\.data|resolved_ip)$|^DnsAnswer|^answers?$/)].flatMap(s => s.split(/[\s,;]+/));
  const ips = answers.filter(isPublicIp);
  if (e.event_type !== "dns_query" && !e.dns?.query) {
    for (const v of [e.dst_ip, typeof e.raw?.["destination.ip"] === "string" ? e.raw["destination.ip"] as string : ""]) if (v && isPublicIp(v)) ips.push(v);
  }
  return [...new Set(ips)];
}
function namesOf(e: TelemetryEvent): string[] {
  return [...new Set(extractIocs(e).filter(i => i.type === "domain").map(i => i.value))];
}
function fileOf(e: TelemetryEvent, hash: string): string | undefined {
  if (normalizeIoc("hash", e.process?.hash?.sha256 ?? "") === hash) return e.process?.name;
  if (normalizeIoc("hash", e.file?.sha256 ?? "") === hash) return e.file?.name ?? e.file?.path?.split(/[\\/]/).pop();
  return undefined;
}

/**
 * Relations of a value, read from the rows the analyst already has (`events`). `shiftOf(e)` moves a row's
 * time to the frame the analyst sees it in (the solo feed's clock); identity elsewhere.
 */
export function iocRelations(type: IocType, value: string, events: TelemetryEvent[], shiftOf: (e: TelemetryEvent) => number = () => 0): IntelRelations {
  const n = normalizeIoc(type, value);
  const res = new Map<string, IntelResolution>();
  const files = new Map<string, IntelFile>();
  const contacted = new Set<string>();
  const addRes = (v: string, d: string) => { const cur = res.get(v); if (!cur || (d && d > cur.date)) res.set(v, { value: v, date: d, via: "your logs" }); };
  for (const e of events) {
    const d = day(e.ts, shiftOf(e));
    if (type === "ip") {
      if (!serverIps(e).includes(n)) continue;
      for (const name of namesOf(e)) addRes(name, d);
    } else if (type === "domain") {
      if (!namesOf(e).includes(n)) continue;
      for (const ip of serverIps(e)) addRes(ip, d);
    }
    if (type === "hash") {
      const name = fileOf(e, n);
      if (!name && !extractIocs(e).some(i => i.type === "hash" && i.value === n)) continue;
      // What the file's own process contacted (not what the row's other images did).
      if (normalizeIoc("hash", e.process?.hash?.sha256 ?? "") === n) {
        for (const nm of namesOf(e)) contacted.add(nm);
        for (const ip of [e.dst_ip ?? ""]) if (isPublicIp(ip)) contacted.add(ip);
      }
      continue;
    }
    // Files: the process that made the connection (communicating), the file the request brought (downloaded).
    const proc = normalizeIoc("hash", e.process?.hash?.sha256 ?? "");
    // Every process the rows show reaching it, browser or payload alike (the relation is not the attack's alone).
    if (/^[a-f0-9]{64}$/.test(proc)) files.set(proc, { sha256: proc, name: e.process?.name, relation: "communicating" });
    const f = normalizeIoc("hash", e.file?.sha256 ?? "");
    if (/^[a-f0-9]{64}$/.test(f) && (e.network?.url || e.event_type === "http_request" || /download/i.test(e.event_type ?? ""))) {
      files.set(f, { sha256: f, name: e.file?.name ?? e.file?.path?.split(/[\\/]/).pop(), relation: "downloaded" });
    }
  }
  return {
    resolutions: [...res.values()].sort((a, b) => b.date.localeCompare(a.date)).slice(0, 8),
    files: [...files.values()].slice(0, 6),
    ...(type === "hash" ? { contacted: [...contacted].slice(0, 8) } : {}),
  };
}

/** The report for one lookup. `related`: the rows the relations are read from (default: the event at hand). */
export function intelReport(
  type: IocType, value: string,
  opts: { event?: TelemetryEvent; truth?: IocTruth | null; related?: TelemetryEvent[]; shiftOf?: (e: TelemetryEvent) => number; refDay?: string } = {},
): IntelReport {
  const related = opts.related ?? (opts.event ? [opts.event] : []);
  // Without a row at hand (the solo route), read the value against the row that says most about it, and agree
  // with what the rows carrying an address state about its country and network.
  const n = normalizeIoc(type, value);
  const base = {
    event: opts.event ?? bestEventFor(type, value, related), truth: opts.truth ?? null, refDay: opts.refDay,
    ...(type === "ip" ? { stated: statedNetFacts(n, related) } : {}),
    ...(type !== "hash" ? { verdicts: statedVerdicts(n, related) } : {}),
  };
  if (type === "hash") {
    const h = hashIntel(value, base);
    return {
      type, value: h.hash, scope: "public", reputation: h.reputation,
      file: { fileType: h.fileType, fileName: h.fileName, originalFileName: h.originalFileName, malwareName: h.malwareName,
        malwareFamily: h.malwareFamily, firstSeen: h.firstSeen, lastSeen: h.lastSeen, tags: h.tags, engines: h.engines,
        signer: h.signer, names: h.names, prevalence: h.prevalence },
      relations: iocRelations("hash", h.hash, related, opts.shiftOf),
    };
  }
  if (type === "ip") {
    const i = ipIntel(value, base);
    const relations = iocRelations("ip", i.ip, related, opts.shiftOf);
    if (i.reputation && !i.owned) seedClientFiles(relations, i.ip);
    if (i.hostname && !relations.resolutions.some(r => r.value === i.hostname)) {
      relations.resolutions.push({ value: i.hostname, date: i.reputation?.firstSeen ?? "", via: "reverse DNS" });
    }
    return {
      type, value: i.ip, scope: i.verdict === "internal" ? "internal" : i.owned ? "owned" : "public", reputation: i.reputation,
      ip: { country: i.country, asn: i.asn, isp: i.isp, usageType: i.usageType, network: i.network, hostname: i.hostname,
        abuse: { score: i.confidence, totalReports: i.totalReports, distinctReporters: i.distinctReporters, lastReported: i.lastReported, categories: i.categories, comments: i.comments ?? [] } },
      relations,
    };
  }
  const d = domainIntel(value, base);
  return {
    type, value: d.domain, lookedUp: d.lookedUp,
    scope: d.owned ? "owned" : d.verdict === "internal" ? "internal" : "public", reputation: d.reputation,
    domain: { registrar: d.registrar, creationDate: d.creationDate, ageDays: d.ageDays, whois: d.whois, tls: d.tls, categories: d.categories, tags: d.tags },
    relations: (() => {
      const rel = iocRelations("domain", d.domain, related, opts.shiftOf);
      // A well-known service resolves into its owner's published range, as a passive-DNS service shows it; any
      // other public domain to a documentation address no row and no story of the shift uses (CODE-203).
      if (!rel.resolutions.length && d.reputation) {
        const ips = serviceAddressesOf(d.domain);
        if (!ips.length && !d.owned) { const ip = spareDocAddress(d.domain, related, opts.truth ?? null); if (ip) ips.push(ip); }
        for (const ip of ips) rel.resolutions.push({ value: ip, date: d.reputation.lastAnalysis, via: "passive DNS" });
      }
      if (d.reputation && !d.owned) seedClientFiles(rel, d.domain);
      return rel;
    })(),
  };
}

/** Is the value in one of these rows (the solo route answers only for what the analyst can see)? */
export function valueInRows(type: IocType, value: string, events: TelemetryEvent[]): boolean {
  const n = normalizeIoc(type, value);
  if (!n) return false;
  return events.some(e => extractIocs(e).some(i => i.type === type && i.value === n) || JSON.stringify(e).toLowerCase().includes(n.toLowerCase()));
}

/** The day (YYYY-MM-DD) of the first row carrying the value: the analyst's frame for every date of its lookup (CODE-101). */
export function firstSeenDay(type: IocType, value: string, events: TelemetryEvent[]): string | undefined {
  const n = normalizeIoc(type, value);
  const days = events.filter(e => extractIocs(e).some(i => i.type === type && i.value === n) || JSON.stringify(e).toLowerCase().includes(n.toLowerCase()))
    .map(e => (e.ts ?? "").slice(0, 10)).filter(Boolean).sort();
  return days[0];
}

/** One line for a compact surface (the EDR console's "Look up hash"): counts and facts, no verdict word (CODE-104). */
export function hashScanLine(r: { reputation?: Reputation; file?: { signer?: { name: string; status: string }; prevalence: { label: string } } }): string {
  const rep = r.reputation;
  const parts = [rep ? `${rep.malicious} / ${rep.total} engines flag it malicious${rep.suspicious ? `, ${rep.suspicious} suspicious` : ""}` : "No scan"];
  const lab = rep?.vendors.find(v => v.result)?.result;
  if (lab) parts.push(lab);
  if (r.file?.signer) parts.push(r.file.signer.status === "Valid" ? `signed ${r.file.signer.name}` : r.file.signer.status === "Not signed" ? "not signed" : `${r.file.signer.name} (${r.file.signer.status.toLowerCase()})`);
  if (r.file) parts.push(`prevalence ${r.file.prevalence.label}`);
  return parts.join(" · ");
}

// ─── What the service itself knows, the same for every value (CODE-203) ───────────

function fnvHex(s: string): string {
  let out = "";
  for (let k = 0; out.length < 64; k++) {
    let h = 2166136261 ^ k;
    for (const c of `${s}#${k}`) { h ^= c.charCodeAt(0); h = Math.imul(h, 16777619) >>> 0; }
    out += (h >>> 0).toString(16).padStart(8, "0");
  }
  return out.slice(0, 64);
}
/** Everyday client software a scanning service sees reaching almost any address (one build each, one hash each). */
const CLIENT_FILES = ["chrome.exe", "msedge.exe", "ms-teams.exe", "OneDrive.exe", "OUTLOOK.EXE", "firefox.exe", "Slack.exe", "Zoom.exe"]
  .map(name => ({ name, sha256: fnvHex(`client-build:${name}`) }));
/**
 * Files a scanning service saw communicating with the value: everyday clients, on noise and attack values alike, so
 * the relation is never the attack's word (the story's own payload, from the rows, stays listed first).
 */
function seedClientFiles(rel: IntelRelations, value: string) {
  let h = 2166136261;
  for (const c of value) { h ^= c.charCodeAt(0); h = Math.imul(h, 16777619) >>> 0; }
  if ((h >>> 0) % 100 >= 90) return;
  const n = 1 + ((h >>> 8) % 2);
  for (let k = 0; k < n; k++) {
    const f = CLIENT_FILES[((h >>> (4 * k)) + k * 3) % CLIENT_FILES.length];
    if (!rel.files.some(x => x.sha256 === f.sha256)) rel.files.push({ sha256: f.sha256, name: f.name, relation: "communicating" });
  }
}
const ROWS_TEXT = new WeakMap<TelemetryEvent[], string>();
/** A documentation address for a long-tail domain's passive DNS that no row and no dealt story uses. */
function spareDocAddress(domain: string, rows: TelemetryEvent[], truth: IocTruth | null): string | undefined {
  let text = ROWS_TEXT.get(rows);
  if (text === undefined) { text = rows.map(r => JSON.stringify(r)).join(" "); ROWS_TEXT.set(rows, text); }
  for (let k = 0; k < 12; k++) {
    let h = 2166136261 ^ k;
    for (const c of domain) { h ^= c.charCodeAt(0); h = Math.imul(h, 16777619) >>> 0; }
    const ip = `${(h & 1) ? "198.51.100" : "203.0.113"}.${10 + ((h >>> 3) % 240)}`;
    if (text.includes(`"${ip}"`) || text.includes(`${ip} `) || truth?.entries[iocDigest("ip", ip)]) continue;
    return ip;
  }
  return undefined;
}
