/**
 * Who an address belongs to, for the threat-intel lookup (2026-12-01, lead's live check).
 *
 *  1. REAL ranges. A real, routable address gets its published owner (Google Cloud for 34.72.140.19, GitHub
 *     for 140.82.112.5, ...) by longest-prefix match on ranges the providers publish. A real address not in
 *     this table is "unknown owner": never a pseudo-random residential ISP, which would teach a false fact.
 *     Only the documentation ranges (RFC 5737) the platform's stories use may be given a seeded owner.
 *  2. What the ROWS say. When a released row that carries the address states its country / ISP / ASN /
 *     domain (Okta securityContext + client.geographicalContext, Entra location + autonomousSystemNumber,
 *     FortiGate srccountry / dstcountry, PAN-OS srcloc / dstloc, GuardDuty remoteIpDetails, AWS WAF country,
 *     ECS source/destination geo and as), the lookup agrees with it.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import { documentRows } from "@/lib/logs/native/fieldPaths";
import { countryInfo } from "@/lib/logs/native/sources/_identity-common";
import { geoAddressOf } from "@/lib/sim/addressPlaces";

export interface RealOwner { asn: string; isp: string; usage: string; country: string; cidr: string; major?: boolean }

const DC = "Data Center / Web Hosting / Transit";
const CDN = "Content Delivery Network";
const ISP = "Fixed Line ISP";
type Row = [cidr: string, asn: string, isp: string, usage: string, country: string, major?: boolean];
const T: Row[] = [
  // Google
  ...["34.64.0.0/10", "35.184.0.0/13", "35.192.0.0/12", "35.208.0.0/12", "35.224.0.0/12", "35.240.0.0/13"].map((c): Row => [c, "AS396982", "Google LLC (Google Cloud)", DC, "United States", true]),
  ...["8.8.8.0/24", "8.8.4.0/24", "142.250.0.0/15", "172.217.0.0/16", "216.58.192.0/19", "74.125.0.0/16"].map((c): Row => [c, "AS15169", "Google LLC", DC, "United States", true]),
  // Amazon (AWS, CloudFront)
  ...["3.0.0.0/9", "18.128.0.0/9", "34.192.0.0/12", "34.208.0.0/12", "34.224.0.0/12", "34.240.0.0/13", "52.0.0.0/11", "52.32.0.0/11", "52.64.0.0/12", "52.192.0.0/11", "54.0.0.0/8"].map((c): Row => [c, "AS16509", "Amazon.com, Inc. (AWS)", DC, "United States", true]),
  ...["13.32.0.0/15", "13.224.0.0/14", "99.84.0.0/16"].map((c): Row => [c, "AS16509", "Amazon.com, Inc. (CloudFront)", CDN, "United States", true]),
  // Microsoft (Azure, Microsoft 365)
  ...["13.64.0.0/11", "13.104.0.0/14", "20.32.0.0/11", "20.64.0.0/10", "20.128.0.0/9", "23.96.0.0/13", "40.64.0.0/10",
    "52.96.0.0/14", "52.112.0.0/14", "52.136.0.0/13", "52.160.0.0/11", "52.224.0.0/11", "104.40.0.0/13", "104.208.0.0/13"]
    .map((c): Row => [c, "AS8075", "Microsoft Corporation", DC, "United States", true]),
  // GitHub
  ...["140.82.112.0/20", "192.30.252.0/22", "185.199.108.0/22"].map((c): Row => [c, "AS36459", "GitHub, Inc.", DC, "United States", true]),
  // CDNs
  ...["104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "162.158.0.0/15", "188.114.96.0/20", "198.41.128.0/17", "1.1.1.0/24", "1.0.0.0/24"]
    .map((c): Row => [c, "AS13335", "Cloudflare, Inc.", CDN, "United States", true]),
  ...["151.101.0.0/16", "199.232.0.0/16"].map((c): Row => [c, "AS54113", "Fastly, Inc.", CDN, "United States", true]),
  ...["23.32.0.0/11", "23.192.0.0/11", "2.16.0.0/13", "184.24.0.0/13"].map((c): Row => [c, "AS20940", "Akamai International B.V.", CDN, "United States", true]),
  // SaaS
  ["17.0.0.0/8", "AS714", "Apple Inc.", DC, "United States", true],
  ["13.108.0.0/14", "AS14340", "Salesforce.com, Inc.", DC, "United States", true],
  ["170.114.0.0/16", "AS30103", "Zoom Video Communications, Inc.", DC, "United States", true],
  ["162.125.0.0/16", "AS19679", "Dropbox, Inc.", DC, "United States", true],
  // Hosting / VPS
  ...["159.89.0.0/16", "167.99.0.0/16", "134.209.0.0/16", "138.68.0.0/16", "46.101.0.0/16", "178.62.0.0/16", "207.154.192.0/18"]
    .map((c): Row => [c, "AS14061", "DigitalOcean, LLC", DC, "United States"]),
  ...["5.9.0.0/16", "88.198.0.0/16", "78.46.0.0/15", "136.243.0.0/16", "116.202.0.0/15"].map((c): Row => [c, "AS24940", "Hetzner Online GmbH", DC, "Germany"]),
  ...["95.216.0.0/15", "65.21.0.0/16"].map((c): Row => [c, "AS24940", "Hetzner Online GmbH", DC, "Finland"]),
  ...["51.68.0.0/16", "51.75.0.0/16", "51.77.0.0/16", "51.89.0.0/16", "54.36.0.0/14", "137.74.0.0/16", "145.239.0.0/16", "147.135.0.0/16",
    "149.202.0.0/16", "151.80.0.0/16", "164.132.0.0/16", "176.31.0.0/16", "178.32.0.0/15", "188.165.0.0/16", "37.59.0.0/16", "46.105.0.0/16",
    "91.121.0.0/16", "92.222.0.0/16", "94.23.0.0/16", "5.39.0.0/17", "5.135.0.0/16", "5.196.0.0/16"].map((c): Row => [c, "AS16276", "OVH SAS", DC, "France"]),
  ["62.210.0.0/16", "AS12876", "Scaleway S.A.S.", DC, "France"],
  // Vulnerability-scanning services' published scanner ranges
  ["64.39.96.0/20", "", "Qualys, Inc. (scanner)", DC, "United States"],
  ["146.70.0.0/16", "AS9009", "M247 Europe SRL", DC, "Romania"],
  ["138.199.0.0/16", "AS212238", "Datacamp Limited", DC, "United Kingdom"],
  // Tor exit operators
  ["185.220.100.0/22", "AS60729", "Stiftung Erneuerbare Freiheit (Tor exit relay)", "Anonymous Proxy / TOR Exit Node", "Germany"],
  ["23.129.64.0/24", "AS396507", "Emerald Onion (Tor exit relay)", "Anonymous Proxy / TOR Exit Node", "United States"],
  ["171.25.193.0/24", "AS198093", "DFRI (Tor exit relay)", "Anonymous Proxy / TOR Exit Node", "Sweden"],
  // Access ISPs
  ["73.0.0.0/8", "AS7922", "Comcast Cable Communications, LLC", ISP, "United States"],
  ...["79.192.0.0/10", "80.128.0.0/11", "84.128.0.0/10", "87.128.0.0/10", "91.0.0.0/10", "93.192.0.0/10", "217.224.0.0/11"]
    .map((c): Row => [c, "AS3320", "Deutsche Telekom AG", ISP, "Germany"]),
  ...["81.128.0.0/11", "86.128.0.0/10"].map((c): Row => [c, "AS2856", "British Telecommunications PLC", ISP, "United Kingdom"]),
  ...["90.0.0.0/9", "86.192.0.0/10", "92.128.0.0/10", "2.0.0.0/12"].map((c): Row => [c, "AS3215", "Orange S.A.", ISP, "France"]),
];

const toInt = (ip: string) => ip.split(".").reduce((n, o) => (n * 256) + (Number(o) & 255), 0) >>> 0;
const RANGES = T.map(([cidr, asn, isp, usage, country, major]) => {
  const [base, bits] = cidr.split("/");
  const b = Number(bits);
  const mask = b === 0 ? 0 : (0xffffffff << (32 - b)) >>> 0;
  return { start: (toInt(base) & mask) >>> 0, mask, bits: b, owner: { asn, isp, usage, country, cidr, major } as RealOwner };
}).sort((x, y) => y.bits - x.bits);   // longest prefix first

/** RFC 5737 documentation ranges: the platform's own stand-ins, the only addresses given a seeded owner. */
export function isDocumentationIp(ip: string): boolean {
  return /^(192\.0\.2|198\.51\.100|203\.0\.113)\./.test(ip);
}

/** The published owner of a real address, or undefined (documentation addresses never match). */
export function realOwnerOf(ip: string): RealOwner | undefined {
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip) || isDocumentationIp(ip)) return undefined;
  const n = toInt(ip);
  return RANGES.find(r => ((n & r.mask) >>> 0) === r.start)?.owner;
}

// ─── What the rows state about an address ────────────────────────────────────────

export interface StatedNet { country?: string; asn?: string; isp?: string; asOrg?: string; domain?: string }

/** One product's pairing of an address field with the facts it states about that address (path suffixes). */
interface Rule { ip: string; country?: string; asn?: string; asOrg?: string; isp?: string; domain?: string }
const RULES: Rule[] = [
  { ip: "client.ipAddress", country: "client.geographicalContext.country", asn: "securityContext.asNumber", asOrg: "securityContext.asOrg", isp: "securityContext.isp", domain: "securityContext.domain" },
  { ip: "ipAddress", country: "location.countryOrRegion", asn: "autonomousSystemNumber" },
  { ip: "srcip", country: "srccountry" },
  { ip: "dstip", country: "dstcountry" },
  { ip: "src", country: "srcloc" },
  { ip: "dst", country: "dstloc" },
  { ip: "src", country: "src_country" },
  { ip: "dst", country: "dst_country" },
  { ip: "remoteIpDetails.ipAddressV4", country: "remoteIpDetails.country.countryName", asn: "remoteIpDetails.organization.asn", asOrg: "remoteIpDetails.organization.asnOrg", isp: "remoteIpDetails.organization.isp" },
  { ip: "httpRequest.clientIp", country: "httpRequest.country" },
  { ip: "source.ip", country: "source.geo.country_name", asn: "source.as.number", asOrg: "source.as.organization.name" },
  { ip: "destination.ip", country: "destination.geo.country_name", asn: "destination.as.number", asOrg: "destination.as.organization.name" },
  { ip: "data.srcip", country: "data.srccountry" },
  { ip: "data.srcip", country: "GeoLocation.country_name" },
];

function lookup(pairs: Map<string, string>, suffix: string | undefined): string | undefined {
  if (!suffix) return undefined;
  const exact = pairs.get(suffix);
  if (exact !== undefined) return exact;
  for (const [k, v] of pairs) if (k.endsWith(`.${suffix}`)) return v;
  return undefined;
}
const clean = (v?: string) => {
  const s = (v ?? "").trim();
  return s && s !== "null" && s !== "-" && s.toLowerCase() !== "reserved" && !/^\d+\.\d+\.\d+\.\d+-/.test(s) ? s : undefined;
};
/** Country name as the lookup prints it: an ISO code or a name the identity table knows, else as written. */
export function countryName(v?: string): string | undefined {
  const s = clean(v);
  if (!s) return undefined;
  return countryInfo(s)?.name ?? (/^[A-Za-z][A-Za-z .'-]+$/.test(s) && s.length > 3 ? s : undefined);
}

function factsFrom(pairs: Map<string, string>, ip: string): StatedNet {
  const out: StatedNet = {};
  for (const r of RULES) {
    if (lookup(pairs, r.ip) !== ip) continue;
    out.country ??= countryName(lookup(pairs, r.country));
    out.asn ??= clean(lookup(pairs, r.asn))?.replace(/^AS/i, "");
    out.asOrg ??= clean(lookup(pairs, r.asOrg));
    out.isp ??= clean(lookup(pairs, r.isp));
    out.domain ??= clean(lookup(pairs, r.domain));
  }
  return out;
}
const score = (f: StatedNet) => (f.isp || f.asOrg ? 4 : 0) + (f.asn ? 2 : 0) + (f.country ? 1 : 0) + (f.domain ? 1 : 0);

/**
 * What the rows the analyst can read state about `ip`: the native record (when the row carries one, as the
 * solo feed's wire rows do), else the row's own fields. The row that says most wins.
 */
export function statedNetFacts(ip: string, rows: TelemetryEvent[]): StatedNet {
  let best: StatedNet = {};
  const countries = new Map<string, number>();
  for (const e of rows) {
    const native = (e as { native?: { log?: { record?: Record<string, unknown> } } | null }).native?.log?.record;
    const pairs = new Map<string, string>(native ? documentRows(native) : []);
    for (const [k, v] of Object.entries(e.raw ?? {})) if (typeof v === "string" || typeof v === "number") pairs.set(k, String(v));
    const f = factsFrom(pairs, ip);
    // The row's typed geo describes its far end (addressPlaces geoAddressOf): the source, or a destination it reached.
    if (e.geo && ip === geoAddressOf(e)) {
      f.country ??= countryName(e.geo.country);
      f.asn ??= e.geo.asn !== undefined ? String(e.geo.asn).replace(/^AS/i, "") : undefined;
      f.asOrg ??= clean(e.geo.as_org);
      f.isp ??= clean(e.geo.isp);
    }
    if (f.country) countries.set(f.country, (countries.get(f.country) ?? 0) + 1);
    if (score(f) > score(best)) best = f;
  }
  // Rows that disagree on the country (CODE-206): the one most rows state, then the network row's, then by name.
  const ranked = [...countries].sort((a, b) => b[1] - a[1] || (a[0] === best.country ? -1 : b[0] === best.country ? 1 : a[0].localeCompare(b[0])));
  return ranked.length ? { ...best, country: ranked[0][0] } : best;
}

// ─── Known networks by ASN (a row that states only the number, CODE-206) ─────────

export interface AsnInfo { name: string; usage: string; country?: string }
const HOST = "Data Center / Web Hosting / Transit";
const ASN_NAMES: Record<string, AsnInfo> = {
  "13335": { name: "Cloudflare, Inc.", usage: "Content Delivery Network" }, "15169": { name: "Google LLC", usage: HOST },
  "396982": { name: "Google LLC (Google Cloud)", usage: HOST }, "16509": { name: "Amazon.com, Inc.", usage: HOST },
  "8075": { name: "Microsoft Corporation", usage: HOST }, "36459": { name: "GitHub, Inc.", usage: HOST },
  "54113": { name: "Fastly, Inc.", usage: "Content Delivery Network" }, "20940": { name: "Akamai International B.V.", usage: "Content Delivery Network" },
  "14061": { name: "DigitalOcean, LLC", usage: HOST }, "24940": { name: "Hetzner Online GmbH", usage: HOST, country: "Germany" },
  "16276": { name: "OVH SAS", usage: HOST, country: "France" }, "12876": { name: "Scaleway S.A.S.", usage: HOST, country: "France" },
  "9009": { name: "M247 Europe SRL", usage: HOST }, "60068": { name: "Datacamp Limited", usage: HOST, country: "United Kingdom" },
  "212238": { name: "Datacamp Limited", usage: HOST }, "51167": { name: "Contabo GmbH", usage: HOST, country: "Germany" },
  "197695": { name: "Domain names registrar REG.RU, Ltd", usage: HOST, country: "Russia" }, "49505": { name: "Selectel Ltd.", usage: HOST, country: "Russia" },
  "20473": { name: "The Constant Company, LLC (Vultr)", usage: HOST }, "63949": { name: "Akamai Connected Cloud (Linode)", usage: HOST },
  "45102": { name: "Alibaba (US) Technology Co., Ltd.", usage: HOST }, "49981": { name: "WorldStream B.V.", usage: HOST, country: "Netherlands" },
  "200019": { name: "AlexHost SRL", usage: HOST, country: "Moldova" }, "42708": { name: "GleSYS AB", usage: HOST, country: "Sweden" },
  "200651": { name: "FlokiNET ehf", usage: HOST, country: "Iceland" }, "60729": { name: "Stiftung Erneuerbare Freiheit", usage: "Anonymous Proxy / TOR Exit Node" },
  "7922": { name: "Comcast Cable Communications, LLC", usage: "Fixed Line ISP" }, "3320": { name: "Deutsche Telekom AG", usage: "Fixed Line ISP" },
  "2856": { name: "British Telecommunications PLC", usage: "Fixed Line ISP" }, "3215": { name: "Orange S.A.", usage: "Fixed Line ISP" },
  "15895": { name: "Kyivstar PJSC", usage: "Mobile ISP" }, "12849": { name: "Hot-Net Internet Services Ltd.", usage: "Fixed Line ISP" },
  "3303": { name: "Swisscom (Schweiz) AG", usage: "Fixed Line ISP" }, "5432": { name: "Proximus NV", usage: "Fixed Line ISP" },
  "4134": { name: "Chinanet", usage: "Fixed Line ISP" }, "37148": { name: "Globacom Limited", usage: "Mobile ISP" },
  "8926": { name: "Moldtelecom SA", usage: "Fixed Line ISP" }, "4773": { name: "Singtel Mobile", usage: "Mobile ISP" },
  "9829": { name: "BSNL", usage: "Fixed Line ISP" }, "28573": { name: "Claro NXT Telecomunicacoes Ltda", usage: "Mobile ISP" },
  "58224": { name: "Iran Telecommunication Company PJS", usage: "Fixed Line ISP" }, "9121": { name: "Turk Telekom", usage: "Fixed Line ISP" },
  "3352": { name: "Telefonica de Espana", usage: "Fixed Line ISP" }, "3269": { name: "Telecom Italia", usage: "Fixed Line ISP" },
  "812": { name: "Rogers Communications Canada Inc.", usage: "Fixed Line ISP" }, "5384": { name: "Emirates Telecommunications Corporation", usage: "Fixed Line ISP" },
  "2516": { name: "KDDI Corporation", usage: "Fixed Line ISP" }, "8447": { name: "A1 Telekom Austria AG", usage: "Fixed Line ISP" },
  "5610": { name: "O2 Czech Republic", usage: "Fixed Line ISP" }, "8764": { name: "Telia Lietuva, AB", usage: "Fixed Line ISP" },
  "8866": { name: "Vivacom", usage: "Fixed Line ISP" }, "4760": { name: "HKT Limited", usage: "Fixed Line ISP" },
};
/** A known network by its ASN ("AS60068" or "60068"). */
export function asnInfo(asn?: string): AsnInfo | undefined {
  return asn ? ASN_NAMES[asn.replace(/^AS/i, "")] : undefined;
}

// ─── Where a well-known service resolves (passive DNS a real service shows) ──────

const SERVICE_RANGES: [RegExp, string][] = [
  [/(^|\.)microsoftonline\.com$/, "20.190.128.0/18"],
  [/(^|\.)(office\.com|office365\.com|outlook\.com|live\.com)$/, "52.96.0.0/14"],
  [/(^|\.)(microsoft\.com|windows\.net|windowsupdate\.com|azure\.com)$/, "13.107.0.0/16"],
  [/(^|\.)githubusercontent\.com$/, "185.199.108.0/22"],
  [/(^|\.)github\.com$/, "140.82.112.0/20"],
  [/(^|\.)(google\.com|googleapis\.com|gstatic\.com)$/, "142.250.0.0/15"],
  [/(^|\.)s3[.-].*amazonaws\.com$|^s3\.amazonaws\.com$/, "52.216.0.0/15"],
  [/(^|\.)(amazonaws\.com|okta\.com|slack\.com)$/, "3.0.0.0/9"],
  [/(^|\.)cloudfront\.net$/, "13.32.0.0/15"],
  [/(^|\.)zoom\.us$/, "170.114.0.0/16"],
  [/(^|\.)salesforce\.com$/, "13.108.0.0/14"],
  [/(^|\.)dropbox\.com$/, "162.125.0.0/16"],
  [/(^|\.)akamaihd\.net$/, "23.32.0.0/11"],
  [/(^|\.)(apple\.com|icloud\.com)$/, "17.0.0.0/8"],
  [/(^|\.)(cloudflare\.com|openai\.com|npmjs\.org)$/, "104.16.0.0/13"],
  [/(^|\.)sharepoint\.com$/, "13.107.136.0/22"],
  [/(^|\.)pypi\.org$/, "151.101.0.0/16"],
];

/** Addresses a well-known service's host name resolves to, inside the owner's published range (seeded by the name). */
export function serviceAddressesOf(domain: string): string[] {
  const hit = SERVICE_RANGES.find(([re]) => re.test(domain));
  if (!hit) return [];
  const [base, bits] = hit[1].split("/");
  const size = 2 ** (32 - Number(bits));
  let h = 2166136261;
  for (const c of domain) { h ^= c.charCodeAt(0); h = Math.imul(h, 16777619) >>> 0; }
  const start = toInt(base);
  const out: string[] = [];
  for (let k = 0; k < 2; k++) {
    const off = ((h >>> 0) + k * 2654435761) % Math.max(1, size - 2) + 1;
    const n = (start + off) >>> 0;
    out.push([n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join("."));
  }
  return [...new Set(out)];
}

// ─── What the rows' own vendor verdicts say about a value (lead's live check, 2026-12-01) ────

/** A vendor verdict a released row carries for the values on it. */
export type StatedVerdict = "phish" | "malware" | "spam" | "malicious";
export interface StatedVerdicts { kinds: StatedVerdict[]; email: boolean }

// Fields where a product writes its own verdict: MDO ThreatTypes / DetectionMethods, Proofpoint classification,
// Mimecast verdicts, Zscaler / PAN-OS URL category and threat name, FortiGate IPS attack, GuardDuty finding type,
// ECS threat / rule fields, generic verdict fields.
const VERDICT_KEY = /(^|\.)(ThreatTypes|DetectionMethods|ThreatsAndDetectionTech|FileVerdict|ThreatNames?|threat_?types?|threat_?name|threatname|threat\.category|threat\.indicator|verdict|classification|spam_?verdict|urlcategory|url_?category|urlsupercategory|url_class|category|attack|utmevent|finding_?type|DetectionSource|av\.verdict|malware\.name|malware\.family|rule\.name|alert\.signature)$/i;
const NEGATIVE = /^(none|null|clean|benign|\[\]|\{\}|-|0|false|n\/a|not ?spam|allowed|business and economy|.{0,2})$/i;

function verdictsOf(text: string): StatedVerdict[] {
  const out: StatedVerdict[] = [];
  if (/phish|impersonation|credential harvest|spoof/.test(text)) out.push("phish");
  if (/malware|trojan|ransom|spyware|command[- ]and[- ]control|\bc2\b|botnet|beacon|backdoor/.test(text)) out.push("malware");
  if (/\bspam\b|bulk mail/.test(text)) out.push("spam");
  if (/malicious|high[- ]risk|known bad|reputation|blocklist/.test(text)) out.push("malicious");
  return out;
}

/**
 * What the rows carrying `value` say about it through their product's own verdict fields (the native record and
 * the raw fields of the wire row). A blocked phishing email, a URL the proxy categorised as phishing, an IPS
 * block: the value is known bad on the internet, whatever it meant to the company, and the lookup agrees.
 */
export function statedVerdicts(value: string, rows: TelemetryEvent[]): StatedVerdicts {
  const v = value.toLowerCase();
  const kinds = new Set<StatedVerdict>();
  let email = false;
  for (const e of rows) {
    if (!JSON.stringify(e).toLowerCase().includes(v)) continue;
    const native = (e as { native?: { log?: { record?: Record<string, unknown> } } | null }).native?.log?.record;
    const pairs: [string, string][] = [...(native ? documentRows(native) : [])];
    for (const [k, x] of Object.entries(e.raw ?? {})) if (typeof x === "string" || typeof x === "number") pairs.push([k, String(x)]);
    let found = false;
    for (const [k, x] of pairs) {
      if (!VERDICT_KEY.test(k) || NEGATIVE.test(x.trim())) continue;
      for (const kind of verdictsOf(x.toLowerCase())) { kinds.add(kind); found = true; }
    }
    if (found && pairs.some(([k]) => /(^|\.)(SenderFromAddress|SenderIPv4|SenderMailFromDomain|NetworkMessageId|sender|mail_from|P1Sender|SenderIp|from\.address)$/i.test(k))) email = true;
  }
  return { kinds: [...kinds], email };
}

// ─── Lookalike domains (brand word inside an unrelated registered domain) ────────

/** The registered domain (eTLD+1 for the common TLDs, plus the usual two-label public suffixes). */
export function registeredDomain(host: string): string {
  const parts = host.toLowerCase().split(".").filter(Boolean);
  const two = /^(co|com|org|net|gov|ac|edu)\.[a-z]{2}$/.test(parts.slice(-2).join("."));
  return parts.slice(two ? -3 : -2).join(".");
}
const BRAND = /(micros[o0]ft|office ?365|outl[o0]{2}k|[o0]nedrive|sharep[o0]int|[o0]kta|paypa[l1]|app[l1]e-?id|icl[o0]ud|g[o0]{2}g[l1]e|gmai[l1]|github|amaz[o0]n|dr[o0]pb[o0]x|docusign|ad[o0]be|[l1]inkedin|netf[l1]ix|sa[l1]esf[o0]rce|we[l1]{2}s-?farg[o0]|chase|dhl|fedex|ups-|usps)/;
/**
 * A lookalike: a brand word inside a registered domain that is not that brand's own (microsoftsupport-verify.com,
 * paypa1-secure.net, okta-sso-login.com). `isBrandDomain` says whether a registered domain is a brand's real one.
 */
export function isLookalike(host: string, isBrandDomain: (registered: string) => boolean): boolean {
  const reg = registeredDomain(host);
  if (!reg || isBrandDomain(reg)) return false;
  const label = reg.split(".")[0];
  const m = BRAND.exec(label);
  // The bare brand on another TLD (google.de, adobe.io) is the brand's own; a brand word plus more, or a
  // character swap (paypa1, micros0ft), is a lookalike.
  return !!m && (label !== m[0] || /[01]/.test(m[0]));
}
