/**
 * Threat-intel enrichment that agrees with the case the analyst is working.
 *
 * The TI drawer used to decide every verdict from the ONE event it was opened on
 * (a keyword scan of the description, a severity, a couple of vendor fields). On a
 * scenario page the description and MITRE mapping are stripped server-side (F-02),
 * so the scan found nothing and every attacker IOC came back CLEAN — "Comcast
 * residential US", 0/90 — while the Falcon detection next to it said Critical. The
 * same rclone hash was "Malicious" in the EDR console and CLEAN in the drawer, and a
 * domain's WHOIS date changed between the URL lookup and the domain lookup.
 *
 * This module fixes that at the root:
 *
 *  1. TRUTH. `buildIocTruth(bundle)` runs on the SERVER over the full scenario (its
 *     authored `iocs` reputation table + the attack events) and returns a compact map
 *     of IOC → verdict. IOCs seen in the attack incidents enrich as malicious /
 *     suspicious; benign and internal ones as clean / internal. Keys are digests, so
 *     the page source is not a readable list of "the malicious IOCs" — resolving one
 *     requires looking up a value already on screen, which is what the drawer does.
 *
 *  2. DETERMINISM. Every enrichment detail — ASN, registrar, WHOIS age, detection
 *     counts, engine names — is seeded by the IOC VALUE (normalised: a URL resolves
 *     to its hostname), never by the event it was opened from. Same IOC ⇒ same answer
 *     on every surface: scenario log, live feed, EDR console, team consoles.
 *
 *  3. FALLBACK. Without a truth map (live feed, team rooms) the verdict comes from
 *     the event itself — the old vendor-field heuristics plus the event's own
 *     expected_verdict when the surface carries it — still with value-seeded details.
 *
 * Training IOCs are documentation ranges / reserved TLDs; nothing here resolves or
 * contacts anything. It is simulated intel, labelled as such in the UI.
 */
import type { IOC, TelemetryEvent } from "@/lib/sim/types";
import { lookupHash } from "@/lib/sim/hashDatabase";
import { knownGeoForIp } from "@/lib/geo/resolveGeo";
import { ecsTechniqueId, signState, type SignState } from "@/lib/logs/ecsFields";
import { COMPANY_ASSETS } from "@/lib/sim/companyProfilesMeta";
import { docOwnerOfIp } from "@/lib/sim/docAddresses";
import { HOME_CARRIERS, countryInfo } from "@/lib/logs/native/sources/_identity-common";
import { asnInfo, isDocumentationIp, isLookalike, realOwnerOf, registeredDomain, statedNetFacts, statedVerdicts, type StatedNet, type StatedVerdicts } from "./ipOwners";
import {
  urlReputation, extraAvResult, EXTRA_AV_ENGINES, FILE_TOTAL, URL_TOTAL, rrnd, seededOrder, isoMinus,
  type Reputation, type RepTier, type VendorResult,
} from "./iocReputation";
export type { Reputation, VendorResult, VendorCategory } from "./iocReputation";

export type IocType = "ip" | "domain" | "hash";
export type IocVerdict = "malicious" | "suspicious" | "clean" | "internal";
export type IocRole =
  | "c2" | "exfil" | "delivery" | "payload" | "tool" | "tor" | "scan"
  | "web-attack" | "blocked" | "dns-tunnel" | "dga" | "pup"
  /** An address the actor signs in from (a VPS / proxy with stolen credentials). */
  | "signin"
  /** A relay the actor's traffic rides (reverse proxy, LLMjacking proxy, anonymising VPN). */
  | "proxy"
  /** A phishing / spam sender (its domain or its sending address). */
  | "mail-sender";

/** One IOC's truth — short keys, it ships to the client. */
export interface IocTruthEntry {
  v: IocVerdict;
  r?: IocRole;
  t?: string;   // first seen in the case, YYYY-MM-DD (anchors WHOIS / first-seen dates)
  g?: string;   // authored country for an IP, when a log carried one
  a?: number;   // authored domain age in days (domain.registration_age_days)
  o?: string;   // PE OriginalFileName of a hash, when any log carried it (the rename tell)
  n?: string;   // on-disk file name of a hash, from the first log that named it
  /** Bad only by association with the incident (no authored reputation, no vendor verdict on any
   *  log): a real feed often has nothing on such infrastructure yet (TOOL-005). */
  s?: 1;
  /** An address that served a well-known SaaS / cloud host name on the rows (its owner's address space):
   *  clean whatever the incident did with the service (PRO-101). */
  w?: string;
  /** A hash's Authenticode state and subject, from the first log that carried its signature (same answer on every row). */
  k?: { s: SignState; n?: string; i?: 1 };
  /** The company's own published address (an inbound NAT / VIP on its servers), CODE-201. */
  c?: 1;
}
export interface IocTruth {
  version: 1;
  entries: Record<string, IocTruthEntry>;
  /** Scenario incidents that are false positives (from the full bundle, server-side): their
   *  EDR case has no payload and "Resolve as benign" is correct. */
  benignIncidents?: string[];
}

const RANK: Record<IocVerdict, number> = { internal: 0, clean: 1, suspicious: 2, malicious: 3 };

// ─── Normalisation, digests, seeded randomness ─────────────────────────────────

/** Hostname of a URL or bare host — tolerant of scheme-less values ("host/path"). */
export function hostnameOf(v: string): string {
  const s = v.trim().toLowerCase();
  if (!s) return s;
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//.test(s) ? s : `http://${s}`;
  try {
    const h = new URL(withScheme).hostname;
    if (h) return h.replace(/\.$/, "");
  } catch { /* fall through */ }
  return s.split(/[/?#:]/)[0].replace(/\.$/, "");
}

export function normalizeIoc(type: IocType, value: string): string {
  const v = value.trim();
  if (type === "hash") return v.toLowerCase();
  if (type === "ip") return v;
  return hostnameOf(v);
}

function fnv(s: string, seed: number): number {
  let h = seed >>> 0;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619) >>> 0; }
  return h >>> 0;
}
/** Stable, non-reversible key for an IOC (type-scoped, normalised). */
export function iocDigest(type: IocType, value: string): string {
  const n = `${type}:${normalizeIoc(type, value)}`;
  return fnv(n, 2166136261).toString(16).padStart(8, "0") + fnv(n, 0x9747b28c).toString(16).padStart(8, "0");
}
/** Deterministic [0,1) from a value + a salt index (FNV + murmur3 finaliser, so
 *  neighbouring salts are uncorrelated). */
function rnd(value: string, i: number): number {
  let h = fnv(`${value}#${i}`, 0x811c9dc5);
  h ^= h >>> 16; h = Math.imul(h, 0x85ebca6b) >>> 0;
  h ^= h >>> 13; h = Math.imul(h, 0xc2b2ae35) >>> 0;
  h ^= h >>> 16;
  return (h >>> 0) / 4294967296;
}
function pickOf<T>(arr: readonly T[], value: string, i: number): T {
  return arr[Math.floor(rnd(value, i) * arr.length) % arr.length];
}
function between(value: string, i: number, lo: number, hi: number): number {
  return lo + Math.floor(rnd(value, i) * (hi - lo + 1));
}

// ─── Field helpers (shared with the log viewers' "Check …" buttons) ────────────

// Four octets, each 0-255 (TOOL-007: "25.1.3.334", an agent version, read as an address).
const OCTET = "(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";
const IPV4 = new RegExp(`^${OCTET}(?:\\.${OCTET}){3}$`);
export function isInternalIp(ip: string): boolean {
  return /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|169\.254\.|0\.|255\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(ip);
}
export function isPublicIp(val: string): boolean {
  return IPV4.test(val) && !isInternalIp(val);
}
/** Field names that hold a version or build number, never an address ("agentVersion": "1.31.2.4"). */
const VERSION_KEY = /version|build|(?:^|[._])ver$|release/i;
/**
 * Does a native field hold a public IP the analyst can look up? A dotted quad in a version
 * field ("agentVersion", "meta_query_pack_version") is a version, not an address (TOOL-007).
 */
export function isNativeIpCheckField(key: string, val: string): boolean {
  return isPublicIp(val) && !VERSION_KEY.test(key);
}

// ─── Addresses the company owns (TOOL-006) ───────────────────────────────────────

/** A domain of one of the built-in companies (or a subdomain of one). */
export function isOwnedDomain(domain: string): boolean {
  const d = domain.toLowerCase();
  return Object.values(COMPANY_ASSETS).some(a => !!a.domain && (d === a.domain || d.endsWith(`.${a.domain}`)));
}

/** The company that owns a public address (its office egress / NAT address), or null. */
export function ownedIpOf(ip: string): { companyId: string; domain: string; country: string; city: string } | null {
  for (const [companyId, a] of Object.entries(COMPANY_ASSETS)) {
    if (a.office?.ip === ip) return { companyId, domain: a.domain, country: a.office.country, city: a.office.city };
  }
  return null;
}

const IP_FIELD_KEYS = new Set([
  "source.ip", "destination.ip", "source.nat.ip", "destination.nat.ip", "client.ip", "server.ip",
]);
const DOMAIN_FIELD_KEYS = new Set([
  "dns.question.name", "url.domain", "url.full", "source.domain", "destination.domain",
]);

/**
 * Does this field hold a SHA256 the analyst can run a threat-intel check on?
 * Matches the vendors' real field names — CrowdStrike cs.SHA256HashData, Sysmon
 * Hashes, Defender SHA256 — not only "*.sha256".
 */
export function isSha256Field(key: string, val: string) {
  if (!/^[a-f0-9]{64}$/i.test(val)) return false;
  const k = key.toLowerCase();
  return (
    k === "file.hash.sha256" || k.endsWith(".sha256") || k.endsWith("sha256hashdata") || k.endsWith("sha256string") ||
    k.endsWith("sha256") || k.endsWith(".hashes") || k === "hashes"
  );
}
export function isIpCheckField(key: string, val: string) {
  return IP_FIELD_KEYS.has(key) && isPublicIp(val);
}
export function isDomainCheckField(key: string, val: string) {
  if (!DOMAIN_FIELD_KEYS.has(key)) return false;
  return val.includes(".") && !val.includes(" ") && !isPublicIp(val) && val.length > 3;
}

/** Every IOC-shaped value an event carries (structured fields + vendor raw keys). */
export function extractIocs(e: TelemetryEvent): { type: IocType; value: string }[] {
  const out = new Map<string, { type: IocType; value: string }>();
  const add = (type: IocType, value?: unknown) => {
    if (typeof value !== "string" || !value.trim()) return;
    const n = normalizeIoc(type, value);
    if (!n) return;
    if (type === "ip" && !IPV4.test(n)) return;
    if (type === "domain" && (!n.includes(".") || IPV4.test(n))) return;
    if (type === "hash" && !/^[a-f0-9]{64}$/.test(n)) return;
    out.set(`${type}:${n}`, { type, value: n });
  };
  add("ip", e.src_ip); add("ip", e.dst_ip);
  add("domain", e.network?.domain); add("domain", e.network?.url); add("domain", e.dns?.query);
  add("hash", e.process?.hash?.sha256); add("hash", e.file?.sha256);
  for (const [k, v] of Object.entries(e.raw ?? {})) {
    if (typeof v !== "string") continue;
    if (IP_FIELD_KEYS.has(k)) add("ip", v);
    else if (DOMAIN_FIELD_KEYS.has(k)) add("domain", v);
    else if (isSha256Field(k, v)) add("hash", v);
  }
  return [...out.values()];
}

// ─── Per-event signals ──────────────────────────────────────────────────────────

const OFN_KEYS = ["process.original_file_name", "pe.original_file_name", "OriginalFileName",
  "ProcessVersionInfoOriginalFileName", "crowdstrike.OriginalFilename"];

function rawStr(raw: Record<string, unknown> | undefined, ...keys: string[]): string {
  for (const k of keys) { const v = raw?.[k]; if (typeof v === "string" && v.trim()) return v.trim(); }
  return "";
}

/**
 * True when `hash` is the image hash of this event's own process AND that image is
 * a trusted OS-vendor binary (Microsoft / Apple signed, or living in the system
 * directories). A LOLBin used in an attack — powershell, cmd, rundll32 — is still
 * a clean file: blocking its hash would break Windows, so it must never inherit an
 * incident's guilt by association (review of finding #2, content C1).
 */
/** ECS signing state as the one word the heuristics below match on (adhoc = signed, no trusted publisher). */
const SIGN_WORD: Record<SignState, string> = { trusted: "trusted", untrusted: "adhoc", revoked: "revoked", unsigned: "unsigned" };
/** One key of MDE's AdditionalFields JSON string (DeviceEvents AntivirusDetection names the threat there). */
function mdeAdditionalField(raw: Record<string, unknown> | undefined, key: string): string {
  const s = raw?.["AdditionalFields"];
  if (typeof s !== "string" || !s.startsWith("{")) return "";
  try { const v = (JSON.parse(s) as Record<string, unknown>)[key]; return v === undefined || v === null ? "" : String(v); } catch { return ""; }
}

function signWord(raw: Record<string, unknown> | undefined, ...prefixes: string[]): string {
  for (const p of prefixes) { const st = signState(raw, p); if (st) return SIGN_WORD[st]; }
  return rawStr(raw, "mde.SignatureStatus").toLowerCase();
}

function isTrustedSystemImage(e: TelemetryEvent, hash: string): boolean {
  const raw = e.raw;
  const own = [e.process?.hash?.sha256, rawStr(raw, "crowdstrike.SHA256HashData"), rawStr(raw, "process.hash.sha256"),
    rawStr(raw, "SHA256"), rawStr(raw, "InitiatingProcessSHA256")]
    .filter((x): x is string => !!x).map(x => x.toLowerCase());
  if (!own.includes(hash.toLowerCase())) return false;
  const sig = signWord(raw, "process");
  if (/unsigned|invalid|revoked|adhoc/.test(sig)) return false;
  const subject = rawStr(raw, "process.code_signature.subject_name", "mde.Signer");
  const path = (e.process?.path ?? rawStr(raw, "process.executable", "crowdstrike.ImageFileName", "FolderPath")).toLowerCase();
  const vendorSigned = /trusted|valid|signed/.test(sig) && /microsoft|apple/i.test(subject);
  const systemDir = /\\windows\\(system32|syswow64)\\|^\/(usr\/(s?bin|libexec)|bin|sbin|system)\//.test(path);
  return vendorSigned || (systemDir && !sig);
}

const SYSTEM_IMAGE = /\\windows\\(system32|syswow64|winsxs)\\|\\windows\\explorer\.exe$/i;
const LOLBIN = /^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|schtasks|svchost|explorer|msiexec|wmic|reg|net1?|sc|curl|conhost|taskhostw|dllhost)\.exe$/i;
/** Is `hash` this event's own payload (see eventHeuristic)? */
function ownPayloadHashOf(e: TelemetryEvent, hash: string): boolean {
  const authored = authoredHashes(e);
  if (authored.size) return authored.has(hash.toLowerCase()) && !isTrustedSystemImage(e, hash);
  const path = e.process?.path ?? "";
  const name = e.process?.name ?? path.split(/[\\/]/).pop() ?? "";
  return !(SYSTEM_IMAGE.test(path) || LOLBIN.test(name));
}

/** Every sha256 the event itself was authored with (file, process image, raw sha256 fields). */
function authoredHashes(e: TelemetryEvent): Set<string> {
  const out = new Set<string>();
  const add = (v: unknown) => { if (typeof v === "string" && /^[a-f0-9]{64}$/i.test(v.trim())) out.add(v.trim().toLowerCase()); };
  add(e.file?.sha256); add(e.process?.hash?.sha256);
  for (const [k, v] of Object.entries(e.raw ?? {})) if (/sha256/i.test(k)) add(v);
  return out;
}

/**
 * The attack role an event plays, from its MITRE tactic/technique (typed or raw). Not used for
 * threat-intel labels any more: a feed never knows the role an IOC plays in your incident, and
 * on a raw log the mapping is hidden (TOOL-005). Labels come from authored IOC tags or the
 * vendor's own category on the record.
 */
export function roleFromEvent(e: TelemetryEvent): IocRole | undefined {
  const tactic = `${e.mitre_tactic ?? ""} ${rawStr(e.raw, "crowdstrike.Tactic", "threat.tactic.name")}`.toLowerCase();
  const tech = e.mitre_technique ?? ecsTechniqueId(e.raw) ?? "";
  if (/exfiltration/.test(tactic) || /^T(1567|1041|1048|1537)/.test(tech)) return "exfil";
  if (/command and control/.test(tactic) || /^T(1071|1573|1090|1095|1102|1219|1572)/.test(tech)) return "c2";
  if (/initial access/.test(tactic) || /^T(1566|1189|1204|1195)/.test(tech)) return "delivery";
  if (/execution|stealth|defense impairment|defense evasion|persistence/.test(tactic)) return "payload";
  return undefined;
}

/**
 * The role an IOC plays in the story, from what its row does and the story's own context (Tal, 2026-12-01:
 * "alignment between the story of the scenario and the malicious addresses and how they are shown in the
 * lookup"). Runs on the server over the full story; only the role's real-world vocabulary leaves it (feed
 * categories, engine labels, abuse categories): never the story's title, family, ATT&CK id or text.
 */
export function storyRole(e: TelemetryEvent, type: IocType, value: string, ctx?: { delivery?: ReadonlySet<string> }): IocRole | undefined {
  if (type === "hash") return "payload";
  const raw = e.raw ?? {};
  const et = (e.event_type ?? "").toLowerCase();
  const n = normalizeIoc(type, value);
  const isSrc = type === "ip" && n === e.src_ip;
  const isDst = type === "ip" ? n === e.dst_ip : extractIocs(e).some(i => i.type === "domain" && i.value === n);
  const inbound = isSrc && !!e.dst_ip && (isInternalIp(e.dst_ip) || !!ownedIpOf(e.dst_ip) || companyPublicOf(e) === e.dst_ip);
  const outbound = !!e.src_ip && isInternalIp(e.src_ip) && isDst;
  const port = e.dst_port ?? Number(raw["destination.port"] ?? raw["dstport"] ?? raw["pan.dport"] ?? NaN);
  const out = Number(e.network?.bytes_out ?? raw["network.bytes_out"] ?? raw["source.bytes"] ?? raw["sentbyte"] ?? NaN);
  const inn = Number(e.network?.bytes_in ?? raw["network.bytes_in"] ?? raw["destination.bytes"] ?? raw["rcvdbyte"] ?? NaN);
  const authFail = /fail|denied|invalid|locked|bad ?password/i.test(`${e.authentication?.result ?? ""} ${raw["event.outcome"] ?? ""}`);
  const auth = /auth|sign_?in|logon|login|mfa|session_start/.test(et) || !!e.authentication;
  const url = (e.network?.url ?? "").toLowerCase();
  const text = (e.description ?? "").toLowerCase();
  // 1. Structured facts of the row (CODE-204): direction, event type, port, bytes, auth result, a download.
  if (e.geo?.anonymous || docOwnerOfIp(n)?.anonymous) return /tor/i.test(docOwnerOfIp(n)?.isp ?? "") ? "tor" : "proxy";
  if (/email|mail_/.test(et) && isSrc) return "mail-sender";
  // A host a mail in the story links to is where the lure was delivered from (a credential-phish page is not C2).
  if (ctx?.delivery?.has(n) && !isSrc) return "delivery";
  // A failure only at the second factor means the password was right: the address signed in, it was not refused
  // at the door (Entra 500121/50074/50076, Okta auth_via_mfa FAILURE, an mfa_denied row).
  const mfaOnly = authFail && (/mfa_denied|mfa_fail/.test(et) || /^(500121|50074|50076|50158)$/.test(String(raw["azure.signinlogs.resultType"] ?? ""))
    || /auth_via_mfa|deny_push/.test(String(raw["okta.eventType"] ?? "")));
  if (isSrc && auth) return authFail && !mfaOnly ? "blocked" : "signin";
  if (inbound) {
    if (/waf|web_attack|sqli|injection/.test(et) || raw["waf.attack.type"]) return "web-attack";
    if ([22, 23, 3389, 445, 1433, 3306, 5900, 21, 2202].includes(port) && authFail) return "blocked";
    if ([22, 3389, 2202].includes(port)) return "signin";
    return "scan";
  }
  if (et === "dns_query" && isDst && (n.split(".")[0].length > 40 || /^(txt|null)$/i.test(e.dns?.query_type ?? ""))) return "dns-tunnel";
  if (outbound || (type === "domain" && isDst)) {
    if (e.file || /\.(exe|dll|msi|iso|img|zip|rar|7z|js|hta|vbs|lnk|scr|ps1|bat|docm|xlsm)(\?|$)/.test(url)) return "delivery";
    if (Number.isFinite(out) && out > 5_000_000 && (!Number.isFinite(inn) || out > 4 * inn)) return "exfil";
    if (/http_request|net_conn|connection|dns_query|network|flow|proxy/.test(et)) {
      // 2. Keywords, word-bounded, on the description only, as a last resort.
      if (/\b(phishing|lure|typosquat\w*|look-?alike|credential harvest\w*)\b/.test(text)) return "delivery";
      if (/\b(exfiltrat\w*|uploaded|drop site)\b/.test(text)) return "exfil";
      return "c2";
    }
  }
  if (/\b(phishing|lure|look-?alike)\b/.test(text)) return "delivery";
  if (/\b(beacon\w*|c2|command[- ]and[- ]control)\b/.test(text)) return "c2";
  return undefined;
}

/**
 * The company's own public address on a row: the destination of an inbound session from the internet to a
 * company host (a published NAT / VIP: the firewall translates it to an internal address, or the session lands
 * in the DMZ / trust zone). It is the company's, never an IOC (CODE-201).
 */
export function companyPublicOf(e: TelemetryEvent): string | undefined {
  const src = e.src_ip, dst = e.dst_ip;
  if (!src || !dst || isInternalIp(src) || isInternalIp(dst) || !IPV4.test(dst) || ownedIpOf(src)) return undefined;
  const raw = e.raw ?? {};
  const nat = ["pan.natdst", "destination.nat.ip", "natdst", "xlatedst", "tranip", "data.tranip", "trandst", "translated_dst", "cp.xlatedst"]
    .map(k => String(raw[k] ?? "")).find(v => IPV4.test(v) && isInternalIp(v));
  const zone = String(raw["pan.to_zone"] ?? raw["to_zone"] ?? raw["dstintf"] ?? raw["data.dstintf"] ?? "").toLowerCase();
  const described = /\b(vip|published|translated to 10\.|translated to 172\.|translated to 192\.168\.)/i.test(e.description ?? "");
  return nat || /\b(dmz|trust|inside|internal|lan)\b/.test(zone) || described ? dst : undefined;
}

/** The story says its infrastructure is already known (a commodity C2, a listed scanner): detections run high. */
function storySaysKnown(e: TelemetryEvent): boolean {
  return /known (c2|malware|botnet|actor|scanner|bad)|commodity|threat (feed|intel)|previously (seen|reported)|blocklist|on (the )?(abuse|block) ?list|reputation (feed|list)/i
    .test(`${e.description ?? ""} ${e.fp_explanation ?? ""}`);
}

function roleFromTags(tags?: string[]): IocRole | undefined {
  const t = (tags ?? []).join(" ").toLowerCase();
  if (/exfil|outbound-post|cloud-storage/.test(t)) return "exfil";
  if (/c2|beacon|cobalt|mining-pool/.test(t)) return "c2";
  if (/phish|lookalike|delivery|payload-staging|freeware-distribution|trojanized/.test(t)) return "delivery";
  if (/tor/.test(t)) return "tor";
  if (/rclone|remote-access-tool|renamed|psexec|tool/.test(t)) return "tool";
  return undefined;
}

const TP = (e: TelemetryEvent) => e.expected_verdict === "tp" || e.expected_verdict === "escalate";
const HIGH = (e: TelemetryEvent) => e.severity === "high" || e.severity === "critical";

/**
 * What the event ITSELF says about an IOC — the vendor-field heuristics the drawer
 * has always used (malware family / AV verdict / quarantine / Falcon detection
 * block for a hash; TOR / SQLi / scan / C2 / block for an IP; C2 technique or a
 * young registration for a domain), plus the event's expected_verdict when the
 * surface carries one (the live feed does; the scenario page strips it).
 */
export function eventHeuristic(
  type: IocType, value: string, e: TelemetryEvent,
  // false when the surface holds no attack at all (a pure false-positive case): an unsigned
  // in-house binary on an alert-grade event is exactly what such a case teaches to clear.
  opts: { signatureConvicts?: boolean } = {},
): { v: IocVerdict; r?: IocRole; weak?: boolean } {
  const raw = e.raw ?? {};
  // `weak`: convicted without a vendor verdict on the record (the authored description, the hidden
  // ATT&CK mapping, the surface's answer key, a young registration alone). A feed has little or
  // nothing on such an IOC, and its label never comes from those sources (TOOL-005).
  let res: { v: IocVerdict; r?: IocRole; weak?: boolean } = { v: "clean" };
  if (type === "ip") {
    if (isInternalIp(value)) return { v: "internal" };
    if (ownedIpOf(value)) return { v: "clean" };
    const vendorText = [raw["threat.category"], raw["threat.indicator"], raw["cisco.threat_category"], raw["cp.threat_category"],
      raw["fortinet.threat_category"], raw["pan.threat_category"], raw["ids.category"], raw["okta.risk.reasons"]]
      .filter(Boolean).join(" ").toLowerCase();
    const desc = (e.description ?? "").toLowerCase();
    const waf = String(raw["waf.attack.type"] ?? "").toLowerCase();
    const ids = String(raw["ids.category"] ?? "").toLowerCase();
    const act = String(raw["event.action"] ?? "").toLowerCase();
    const blocked = String(raw["session.blocked"] ?? "").toLowerCase() === "true" || act === "block" || act === "deny" ||
      e.event_type === "net_blocked" || e.event_type === "ids_signature";
    const bad = (t: string) => /\btor\b/.test(t) || /sql|injection/.test(t) || /\bscan|scanner/.test(t) || /botnet|\bc2\b|malware|cobalt/.test(t);
    if (/\btor\b/.test(vendorText) || String(raw["threat.category"] ?? "").toLowerCase() === "tor") res = { v: "malicious", r: "tor" };
    else if (waf.includes("sql") || /sql|injection/.test(vendorText)) res = { v: "malicious", r: "web-attack" };
    else if (/scan|nmap/.test(ids) || /\bscan|scanner/.test(vendorText)) res = { v: "malicious", r: "scan" };
    else if (/botnet|\bc2\b|malware|cobalt/.test(vendorText)) res = { v: "malicious", r: "c2" };
    else if (blocked) res = { v: "malicious", r: "blocked" };
    else if (bad(desc)) res = { v: "malicious", weak: true };
  } else if (type === "domain") {
    const mitre = e.mitre_technique ?? ecsTechniqueId(raw) ?? "";
    const desc = (e.description ?? "").toLowerCase();
    const cat = String(raw["threat.category"] ?? raw["threat.name"] ?? "").toLowerCase();
    const age = Number(raw["domain.registration_age_days"] ?? NaN);
    const c2Tech = ["T1071.001", "T1071.004", "T1568.002", "T1041", "T1048.003"].includes(mitre);
    if (c2Tech || /\b(c2|phish\w*|malware)\b/.test(cat) || /command server|command-and-control|\bc2\b/.test(desc) ||
        (!Number.isNaN(age) && age <= 30) || /registered\s+\d+\s+days?\s+ago/.test(desc)) {
      // The role (what TI calls it) only from the vendor's own category on the record, never from
      // the story's ATT&CK mapping or the authored description (TOOL-005).
      const vendor = /\b(c2|phish\w*|malware)\b/.test(cat);
      const r: IocRole | undefined = /\bphish/.test(cat) ? "delivery" : /\bc2\b/.test(cat) ? "c2" : undefined;
      res = vendor ? { v: "malicious", r } : { v: "malicious", weak: true };
    }
  } else {
    // A hash only carries the event's verdict if it is the event's OWN payload: authored
    // on it and not a trusted system image — or, when nothing was authored, an event whose
    // payload is not a Windows binary / LOLBin (a killed powershell.exe is a bad COMMAND,
    // its image stays clean; the parent's and the host's other hashes are not the payload).
    if (!ownPayloadHashOf(e, value)) return { v: "clean" };
    const family = rawStr(raw, "malware.family", "threat.family");
    const name = (rawStr(raw, "malware.name", "threat.name", "ThreatName") || mdeAdditionalField(raw, "ThreatName"));
    const mtype = rawStr(raw, "malware.type");
    const av = rawStr(raw, "av.verdict");
    // The vendor's own verdict on a file/attachment (Defender for Office 365
    // AttachmentData.FileVerdict, generic file.verdict) — "Malicious" is a detonation result.
    const fileVerdict = rawStr(raw, "data.office365.AttachmentData.FileVerdict", "AttachmentData.FileVerdict", "file.verdict").toLowerCase();
    const quarantine = rawStr(raw, "quarantine.status");
    const result = rawStr(raw, "action_result");
    const vendorDet = rawStr(raw, "crowdstrike.DetectDescription", "crowdstrike.Technique");
    const dispo = rawStr(raw, "crowdstrike.PatternDispositionDescription");
    // The image's own signature; a written file's on a file event, where the hash IS that file.
    const sig = signWord(raw, ...(/^file_/.test(e.event_type ?? "") ? ["process", "file"] : ["process"]));
    const isPUP = mtype === "PUP" || /(^|[^a-z])pup([^a-z]|$)|^pua[:.]/i.test(name);
    // A behavioural alert + an explicit clean AV reputation and no named family is the
    // textbook false-positive signature (in-house tool) — never read it as malware.
    // The key's own word counts the same: a row the answer key calls a false positive is a clean file with a rule on it.
    const cleanRep = (av === "clean" && !family && !name) || e.expected_verdict === "fp";
    const unsignedFlagged = opts.signatureConvicts !== false && /unsigned|invalid|revoked/.test(sig) && (e.is_detection === true || HIGH(e));
    if (isPUP) res = { v: "suspicious", r: "pup" };
    else if (!cleanRep && (family || name || vendorDet || quarantine === "quarantined" || quarantine === "deleted" ||
        result === "quarantined" || result === "process_killed" || /quarantine|kill process|prevention|block/i.test(dispo) ||
        (av && av !== "clean") || fileVerdict === "malicious")) {
      res = { v: "malicious", r: "payload" };
    }
    // Unsigned and on an alert, but no family, no vendor verdict, no block: a reputation
    // service has nothing to convict it on. It reads suspicious, not malicious.
    else if (!cleanRep && unsignedFlagged) res = { v: "suspicious", r: "payload" };
  }
  // The surface's own ground truth (live feed): a true-positive event's IOCs are bad —
  // for a hash only the event's OWN payload (authored on it, not a trusted system
  // image): the record also shows the parent's / the host's other images (explorer.exe,
  // a signed LOLBin), and those must keep reading clean.
  if (res.v !== "internal" && TP(e) && (type !== "hash" || ownPayloadHashOf(e, value)) && RANK[res.v] < RANK.malicious) {
    res = { v: "malicious", r: res.r ?? (type === "hash" ? "payload" : undefined), weak: true };
  }
  return res;
}

// ─── Truth table (server-side, full scenario) ───────────────────────────────────

// Big shared-infrastructure domains a derived verdict must never condemn — a
// real TI feed reports them clean, and blocking them breaks the business.
const BENIGN_DOMAIN = /(^|\.)(microsoft\.com|microsoftonline\.com|office\.com|office365\.com|outlook\.com|live\.com|windows\.net|windowsupdate\.com|azure\.com|google\.com|googleapis\.com|gstatic\.com|apple\.com|icloud\.com|github\.com|githubusercontent\.com|amazonaws\.com|cloudfront\.net|okta\.com|zoom\.us|slack\.com|salesforce\.com|dropbox\.com|akamaihd\.net|cloudflare\.com|openai\.com|anthropic\.com|sharepoint\.com|atlassian\.net|pypi\.org|npmjs\.org|mega\.co\.nz|mega\.nz|mega\.io|backblazeb2\.com|backblaze\.com)$/;
const INTERNAL_DOMAIN = /\.(local|lan|corp|internal|intranet|home\.arpa)$/;
// Provider ranges the geo map already names (Cloudflare / GitHub / Fastly / AWS /
// GCP / Microsoft) — shared infrastructure, never condemned by association alone.
function isSharedProviderIp(ip: string): boolean {
  const city = knownGeoForIp(ip)?.city ?? "";
  return /\((Cloudflare|GitHub|Fastly|AWS|AWS S3|GCP)\)|Redmond|Seattle/.test(city);
}

/** The signature a row carries for `hash`: its process image's, or the written file's on a file event. */
function signOfHash(e: TelemetryEvent, hash: string): { s: SignState; n?: string; i?: 1 } | undefined {
  const own = normalizeIoc("hash", e.process?.hash?.sha256 ?? "") === hash;
  const file = !own && normalizeIoc("hash", e.file?.sha256 ?? "") === hash;
  if (!own && !file) return undefined;
  const st = signState(e.raw, own ? "process" : "file");
  const n = own ? rawStr(e.raw, "process.code_signature.subject_name", "mde.Signer") : rawStr(e.raw, "file.code_signature.subject_name");
  if (st) return n ? { s: st, n } : { s: st };
  // No signature fields on the row: a Windows binary in the system directories is signed by Microsoft Windows.
  // (`i`: inferred from the path, not read off a signature field.)
  return own && isTrustedSystemImage(e, hash) ? { s: "trusted", n: "Microsoft Windows", i: 1 } : undefined;
}

/** The well-known SaaS / cloud host name this row says `ip` served (the row's destination), if any. */
/** The answer a DNS row got for a well-known service's own name (QuickAssist resolving remoteassistance.support.services.microsoft.com): that service's address. */
export function serviceDnsAnswer(e: TelemetryEvent): string | undefined {
  const q = e.dns?.query, ans = e.dns?.response;
  return q && ans && BENIGN_DOMAIN.test(q) && !isInternalIp(ans) ? ans : undefined;
}
export function saasServedBy(e: TelemetryEvent, ip: string): string | undefined {
  const dst = [e.dst_ip, rawStr(e.raw, "destination.ip")].filter(Boolean);
  if (!dst.includes(ip) || isInternalIp(ip) || ownedIpOf(ip)) return undefined;
  if (e.event_type === "dns_query" || e.dns?.query) return undefined;   // a DNS row's destination is the resolver
  return extractIocs(e).find(i => i.type === "domain" && BENIGN_DOMAIN.test(i.value))?.value;
}

/**
 * The scenario's IOC truth table. Precedence:
 *  1. the authored `iocs` reputation (malicious / suspicious / clean) — the answer key;
 *  2. IOCs seen in the scenario's ATTACK incidents — malicious when the event is
 *     attack-grade (a detection, high/critical, a MITRE-mapped or true-positive
 *     event), suspicious when it is supporting telemetry of the same incident
 *     (the lookalike download that preceded the macro, for example);
 *  3. the per-event heuristics for everything else (benign noise stays clean).
 * Internal addresses / the company's own domains are "internal". A benign-control
 * (false-positive) scenario has no malicious IOC and no true-positive event, so
 * nothing is condemned by association.
 */
export function buildIocTruth(bundle: { events: TelemetryEvent[]; iocs?: IOC[] }): IocTruth {
  const events = [...(bundle.events ?? [])].sort((a, b) => (a.ts ?? "").localeCompare(b.ts ?? ""));
  const explicit = new Map<string, IocTruthEntry>();
  for (const ioc of bundle.iocs ?? []) {
    const type: IocType | null = ioc.type === "ip" ? "ip" : ioc.type === "domain" || ioc.type === "url" ? "domain"
      : ioc.type === "sha256" ? "hash" : null;
    if (!type || !ioc.value) continue;
    const v: IocVerdict | null = ioc.reputation === "malicious" ? "malicious" : ioc.reputation === "suspicious" ? "suspicious"
      : ioc.reputation === "clean" ? "clean" : null;
    if (!v) continue;
    explicit.set(iocDigest(type, ioc.value), { v, r: roleFromTags(ioc.tags) });
  }
  const explicitBad = new Set([...explicit].filter(([, e]) => RANK[e.v] >= RANK.suspicious).map(([k]) => k));
  const attackScenario = explicitBad.size > 0 || events.some(TP);

  const attackIncidents = new Set<string>();
  if (attackScenario) {
    for (const e of events) {
      if (!e.incident_id || e.expected_verdict === "fp") continue;
      if (TP(e) || (e.is_detection && HIGH(e)) || extractIocs(e).some(i => explicitBad.has(iocDigest(i.type, i.value))))
        attackIncidents.add(e.incident_id);
    }
  }
  const companyDomains = new Set(events
    .flatMap(e => [e.user_email, e.user?.email])
    .filter((m): m is string => !!m && m.includes("@"))
    .map(m => m.split("@")[1].toLowerCase()));
  const isCompanyDomain = (d: string) => INTERNAL_DOMAIN.test(d) || [...companyDomains].some(c => d === c || d.endsWith(`.${c}`));

  const derived = new Map<string, IocTruthEntry>();
  const merge = (key: string, cand: IocTruthEntry) => {
    const cur = derived.get(key);
    if (!cur) { derived.set(key, cand); return; }
    // The address of a well-known service stays that service's, whatever else rode on it (PRO-101).
    if (cand.w || cur.w) { cur.w = cur.w ?? cand.w; cur.v = "clean"; delete cur.r; delete cur.s; return; }
    if (cand.c || cur.c) { cur.c = 1; cur.v = "clean"; delete cur.r; delete cur.s; return; }
    if (RANK[cand.v] > RANK[cur.v]) { cur.v = cand.v; cur.r = cand.r ?? cur.r; if (cand.s) cur.s = 1; else delete cur.s; }
    else if (cand.v === cur.v) {
      if (!cur.r && cand.r) cur.r = cand.r;
      if (!cand.s) delete cur.s;   // one log with its own verdict is enough
    }
    cur.g = cur.g ?? cand.g;
    cur.a = cur.a ?? cand.a;
    cur.o = cur.o ?? cand.o;
    cur.n = cur.n ?? cand.n;
    cur.k = cur.k ?? cand.k;
  };

  // Where the story's attack mail points (its link's host, and the address that host was served from).
  const deliveryHosts = new Set<string>();
  const mailRow = (e: TelemetryEvent) => /^email_|mail_/.test(e.event_type ?? "") && !(e.expected_verdict === "fp" || e.is_baseline === true);
  for (const e of events) if (mailRow(e)) for (const i of extractIocs(e)) if (i.type === "domain" && !isCompanyDomain(i.value) && !BENIGN_DOMAIN.test(i.value)) deliveryHosts.add(i.value);
  for (const e of events) {
    if (!e.dst_ip || isInternalIp(e.dst_ip) || !e.src_ip || !isInternalIp(e.src_ip)) continue;
    if (extractIocs(e).some(i => i.type === "domain" && deliveryHosts.has(i.value))) deliveryHosts.add(normalizeIoc("ip", e.dst_ip));
  }
  const roleCtx = { delivery: deliveryHosts };

  for (const e of events) {
    const benignEvent = e.expected_verdict === "fp" || e.expected_verdict === "informational" || e.is_baseline === true;
    const inAttack = attackScenario && !benignEvent && (e.incident_id ? attackIncidents.has(e.incident_id) : TP(e));
    const attackGrade = TP(e) || e.is_detection === true || HIGH(e) || !!e.mitre_technique || !!ecsTechniqueId(e.raw);
    const day = (e.ts ?? "").slice(0, 10) || undefined;
    for (const { type, value } of extractIocs(e)) {
      const key = iocDigest(type, value);
      let cand: IocTruthEntry;
      if (type === "ip" && isInternalIp(value)) cand = { v: "internal" };
      // The company's own egress is on the attack's rows too (the victim signs in from the office):
      // it is the company's, never an IOC (TOOL-006).
      else if (type === "ip" && ownedIpOf(value)) cand = { v: "clean" };
      else if (type === "domain" && isCompanyDomain(value)) cand = { v: "internal" };
      else if (type === "domain" && BENIGN_DOMAIN.test(value)) cand = { v: "clean" };
      // The server a well-known SaaS host name was served from on this row: its owner's address (PRO-101).
      else if (type === "ip" && saasServedBy(e, value)) cand = { v: "clean", w: saasServedBy(e, value) };
      // The company's own published address (an RDS NAT, an SSH VIP) on an inbound attack row: owned (CODE-201).
      else if (type === "ip" && companyPublicOf(e) === value) cand = { v: "clean", c: 1 };
      else {
        const h = eventHeuristic(type, value, e, { signatureConvicts: attackScenario });
        cand = { v: h.v, r: h.r, ...(h.weak && RANK[h.v] >= RANK.suspicious ? { s: 1 as const } : {}) };
        const shared = type === "ip" && isSharedProviderIp(value);
        // A file hash only inherits the incident's guilt from an attack-grade event —
        // a benign signed binary that merely appears in low telemetry keeps its own read.
        const trustedImage = type === "hash" && isTrustedSystemImage(e, value);
        if (inAttack && !trustedImage && !(shared && !attackGrade) && (type !== "hash" || attackGrade)) {
          const v: IocVerdict = attackGrade ? "malicious" : "suspicious";
          // A host a file was downloaded from, in an attack incident, is the delivery point.
          const delivered = type !== "hash" && (e.event_type === "http_request" || !!e.network?.url) &&
            (!!e.file || /\.(docm?|xlsm?|pptm|exe|dll|msi|iso|img|zip|rar|7z|js|hta|vbs|lnk|scr)(\?|$)/i.test(e.network?.url ?? "")) ? "delivery" : undefined;
          // No role from the event's ATT&CK mapping (TOOL-005): only what the record shows.
          // The role the IOC plays in the story drives what the lookup calls it (Tal, 2026-12-01).
          if (RANK[v] > RANK[cand.v]) cand = { v, r: h.r ?? delivered ?? storyRole(e, type, value, roleCtx), ...(storySaysKnown(e) ? {} : { s: 1 as const }) };
        }
        // Convicted by the row itself (its answer key, a vendor field): still the story's role, and its freshness.
        if (inAttack && RANK[cand.v] >= RANK.suspicious) {
          cand.r = cand.r ?? storyRole(e, type, value, roleCtx);
          if (storySaysKnown(e)) delete cand.s;
        }
      }
      if (type === "ip" && value === e.src_ip) {
        const g = e.geo?.country?.trim() || rawStr(e.raw, "source.geo.country_name", "GeoLocation.country_name", "data.srccountry");
        if (g) cand.g = g;
      } else if (type === "ip" && value === e.dst_ip) {
        const g = rawStr(e.raw, "destination.geo.country_name");
        if (g) cand.g = g;
      }
      if (type === "domain") {
        const age = Number(e.raw?.["domain.registration_age_days"] ?? NaN);
        if (!Number.isNaN(age)) cand.a = age;
      }
      if (type === "hash") {
        const ofn = rawStr(e.raw, ...OFN_KEYS);
        if (ofn) cand.o = ofn;
        const fname = value === normalizeIoc("hash", e.process?.hash?.sha256 ?? "") ? e.process?.name
          : value === normalizeIoc("hash", e.file?.sha256 ?? "") ? (e.file?.name ?? e.file?.path.split(/[\\/]/).pop()) : undefined;
        if (fname) cand.n = fname;
        const sig = signOfHash(e, value);
        if (sig) cand.k = sig;
      }
      if (!derived.has(key) && day) cand.t = day;
      merge(key, cand);
    }
  }

  const entries: Record<string, IocTruthEntry> = {};
  for (const [k, d] of derived) entries[k] = { ...d };
  for (const [k, x] of explicit) { const { s: _assoc, ...rest } = entries[k] ?? {}; void _assoc; entries[k] = { ...rest, v: x.v, r: x.r ?? rest.r }; }
  return { version: 1, entries };
}

// ─── Assessment (verdict for one lookup) ────────────────────────────────────────

export interface IocAssessment {
  verdict: IocVerdict;
  role?: IocRole;
  /** Date the case first saw it (YYYY-MM-DD) — anchors WHOIS / first-seen. */
  refDate: string;
  country?: string;
  ageDays?: number;
  originalFileName?: string;
  fileName?: string;
  /** Bad only by association with the incident (truth entry `s`): no feed has scored it. */
  byAssociation?: boolean;
  /** The well-known service host name this address served (truth entry `w`). */
  saas?: string;
  /** The company's own published address (truth entry `c`). */
  companyOwned?: boolean;
  /** A hash's signature as the case's logs carried it (truth entry `k`). */
  sign?: { s: SignState; n?: string; i?: 1 };
  source: "hashdb" | "scenario" | "event" | "none";
}

/** How sure the feed is: high = a named family / vendor verdict / authored reputation, medium = reports
 *  without a vendor verdict, low = a weak or single signal, none = no data (TOOL-005). */
export type IntelConfidence = "high" | "medium" | "low" | "none";

/** Signals the EDR console has for a hash when there is no log event at hand. */
export interface ProcessHint { signed?: boolean; flagged?: boolean }

const DEFAULT_REF = "2026-09-01";

/** Options every lookup takes. `refDay`: the analyst's day the value was first seen in the feed (CODE-101): every
 *  date of the lookup anchors to it, so attack and noise values read in one frame. */
export interface IntelOpts {
  event?: TelemetryEvent; truth?: IocTruth | null; process?: ProcessHint; refDay?: string; stated?: StatedNet;
  /** What the rows' own vendor verdict fields say about the value (a blocked phish, a URL category, an IPS block). */
  verdicts?: StatedVerdicts;
}

/**
 * A row's own vendor verdict on the value (lead's live check, 2026-12-01: a blocked phishing email's sender read
 * 0 / 94): the value is known bad on the internet, whatever it meant to the company. `skip`: a well-known service.
 */
function withVendorVerdict(a: IocAssessment, sv: StatedVerdicts | undefined, skip: boolean): IocAssessment {
  if (!sv?.kinds.length || skip || a.verdict === "internal") return a;
  const mailish = sv.kinds.includes("phish") || sv.kinds.includes("spam");
  const role: IocRole | undefined = mailish ? (sv.email ? "mail-sender" : "delivery") : sv.kinds.includes("malware") ? "c2" : undefined;
  return { ...a, verdict: "malicious", role: role ?? a.role, byAssociation: false };
}
/** Registered domains of brands a lookalike imitates that are not in BENIGN_DOMAIN. */
const BRAND_DOMAINS = new Set(["paypal.com", "docusign.com", "docusign.net", "adobe.com", "linkedin.com", "netflix.com", "chase.com",
  "wellsfargo.com", "dhl.com", "fedex.com", "ups.com", "usps.com", "amazon.com", "gmail.com", "onedrive.com", "okta.com", "oktapreview.com", "okta-emea.com"]);
const isBrandDomain = (reg: string) => BENIGN_DOMAIN.test(reg) || BRAND_DOMAINS.has(reg);
/** The built-in companies' own names (nexacorp, globallogis, ...): "login.nexacorp-sso.com" imitates the company. */
const COMPANY_LABELS = Object.values(COMPANY_ASSETS).map(a => (a.domain ?? "").split(".")[0].toLowerCase()).filter(x => x.length >= 5);

export function assessIoc(type: IocType, value: string, opts: IntelOpts = {}): IocAssessment {
  const r = assessIocAt(type, value, opts);
  return opts.refDay ? { ...r, refDate: opts.refDay } : r;
}
function assessIocAt(
  type: IocType, value: string,
  opts: IntelOpts,
): IocAssessment {
  const n = normalizeIoc(type, value);
  const evDay = opts.event?.ts?.slice(0, 10);
  if (type === "ip" && isInternalIp(n)) return { verdict: "internal", refDate: evDay || DEFAULT_REF, source: "none" };
  // The company's own egress: clean on every surface, whatever the row around it (TOOL-006).
  if (type === "ip" && ownedIpOf(n)) return { verdict: "clean", refDate: evDay || DEFAULT_REF, source: "none" };
  if (type === "hash") {
    const db = lookupHash(n);
    if (db) return { verdict: db.malicious ? "malicious" : "clean", role: db.malicious ? "payload" : undefined, refDate: evDay || DEFAULT_REF, source: "hashdb" };
  }
  const t = opts.truth?.entries[iocDigest(type, n)];
  if (t) return { verdict: t.v, role: t.r, refDate: t.t || evDay || DEFAULT_REF, country: t.g, ageDays: t.a, originalFileName: t.o, fileName: t.n, byAssociation: t.s === 1, saas: t.w, sign: t.k, companyOwned: t.c === 1, source: "scenario" };
  if (opts.event) {
    const h = eventHeuristic(type, n, opts.event);
    const age = Number(opts.event.raw?.["domain.registration_age_days"] ?? NaN);
    return { verdict: h.v, role: h.r, refDate: evDay || DEFAULT_REF, ageDays: Number.isNaN(age) ? undefined : age, byAssociation: !!h.weak, source: "event" };
  }
  if (type === "hash" && opts.process) {
    // Same rule as the event heuristic: an unsigned binary the console flagged, with no
    // TI record behind it, is suspicious. Only TI data (a known family, the hash database,
    // the case's truth table) makes a hash malicious.
    if (opts.process.flagged && opts.process.signed === false) return { verdict: "suspicious", role: "payload", refDate: DEFAULT_REF, source: "event" };
  }
  return { verdict: "clean", refDate: evDay || DEFAULT_REF, source: "none" };
}

// ─── Enrichment builders (what the panels render) ───────────────────────────────

function isoMinusDays(day: string, days: number): string {
  const base = Date.parse(`${day}T00:00:00Z`);
  const ms = Number.isNaN(base) ? Date.parse(`${DEFAULT_REF}T00:00:00Z`) : base;
  return new Date(ms - days * 86_400_000).toISOString().slice(0, 10);
}

export interface EngineResult { name: string; detected: boolean; result?: string }

export interface HashIntel {
  hash: string;
  verdict: IocVerdict;
  malicious: boolean;           // verdict is malicious or suspicious
  detected: number;
  total: number;
  malwareName?: string;
  malwareFamily?: string;
  fileType: string;
  fileName?: string;
  originalFileName?: string;
  firstSeen: string;
  lastSeen: string;
  tags: string[];
  /** The twelve engines every file lookup names (the EDR console's short list). */
  engines: EngineResult[];
  /** The multi-engine scan: counts over FILE_TOTAL engines, of which `engines` is a part. */
  reputation: Reputation;
  /** Authenticode signature of the file, when known (PRO-103). */
  signer?: { name: string; status: "Valid" | "Not signed" | "Not trusted" | "Revoked" };
  /** Names the file has been seen under. */
  names: string[];
  /** How common the file is: submissions to the scanning service and a word for it. */
  prevalence: { label: "very high" | "high" | "medium" | "low"; submissions: number };
  confidence: IntelConfidence;
  source: IocAssessment["source"];
}

export const AV_ENGINES = [
  "CrowdStrike Falcon", "Microsoft Defender", "Kaspersky", "Sophos", "ESET-NOD32", "Symantec",
  "Trend Micro", "Bitdefender", "Malwarebytes", "McAfee", "Avast", "SentinelOne",
] as const;

// Known families → the vendor names analysts actually see for them.
const FAMILY_DETECTIONS: Record<string, Partial<Record<(typeof AV_ENGINES)[number], string>>> = {
  CobaltStrike: {
    "CrowdStrike Falcon": "Win/malicious_confidence_100% (W)", "Microsoft Defender": "Backdoor:Win64/CobaltStrike.A!dha",
    "Kaspersky": "Backdoor.Win64.CobaltStrike.gen", "Sophos": "Mal/Cobalt-B", "ESET-NOD32": "Win64/CobaltStrike.A",
    "Symantec": "Backdoor.Cobeacon", "Trend Micro": "TROJ_COBEACON.SM", "Bitdefender": "Gen:Variant.Backdoor.CobaltStrike.1",
  },
  Mimikatz: {
    "CrowdStrike Falcon": "Win/malicious_confidence_100% (W)", "Microsoft Defender": "HackTool:Win32/Mimikatz.A",
    "Kaspersky": "HackTool.Win64.Mimikatz.gen", "Sophos": "HPmal/Mimikatz-A", "ESET-NOD32": "Win64/HackTool.Mimikatz.E",
    "Symantec": "Hacktool.Mimikatz", "Malwarebytes": "HackTool.Mimikatz",
  },
};

// Dual-use admin tools that stay clean on a clean verdict but carry RemoteAdmin / PUA labels on some engines.
const DUAL_USE = new Set(["psexec.exe", "psexesvc.exe", "anydesk.exe", "teamviewerqs.exe", "screenconnect.windowsclient.exe", "rclone.exe"]);
const DUAL_NAMES: Partial<Record<(typeof AV_ENGINES)[number], (label: string) => string>> = {
  "Kaspersky": l => `not-a-virus:HEUR:RemoteAdmin.Win32.${l}.gen`,
  "ESET-NOD32": l => `a variant of Win32/${l}.A potentially unsafe`,
  "Malwarebytes": l => `RiskWare.${l}`,
  "Sophos": l => `${l} (PUA)`,
};
// Real publishers of the dual-use tools (Authenticode subject).
const TOOL_SIGNERS: Record<string, string> = {
  "psexec.exe": "Microsoft Corporation", "psexesvc.exe": "Microsoft Corporation", "anydesk.exe": "AnyDesk Software GmbH", "teamviewerqs.exe": "TeamViewer Germany GmbH", "screenconnect.windowsclient.exe": "ConnectWise, LLC",
};
const TOOL_NAMES: Record<string, string[]> = {
  "psexec.exe": ["PsExec.exe", "PsExec64.exe"], "psexesvc.exe": ["PSEXESVC.exe"], "anydesk.exe": ["AnyDesk.exe"], "teamviewerqs.exe": ["TeamViewerQS.exe"], "screenconnect.windowsclient.exe": ["ScreenConnect.WindowsClient.exe"], "rclone.exe": ["rclone.exe"],
};

// Dual-use tools an operator renames — identified by the PE OriginalFileName.
const TOOL_PROFILES: Record<string, { family: string; label: string; tags: string[] }> = {
  "rclone.exe":   { family: "Rclone (dual-use sync tool)", label: "Rclone", tags: ["rclone", "exfiltration-tool", "dual-use"] },
  "psexec.exe":   { family: "PsExec (Sysinternals)", label: "PsExec", tags: ["psexec", "lateral-movement", "dual-use"] },
  "psexesvc.exe": { family: "PsExec service", label: "PsExec", tags: ["psexec", "lateral-movement", "dual-use"] },
  "anydesk.exe":  { family: "AnyDesk (remote access)", label: "AnyDesk", tags: ["remote-access-tool", "dual-use"] },
  "teamviewerqs.exe": { family: "TeamViewer QuickSupport (remote access)", label: "TeamViewer", tags: ["remote-access-tool", "dual-use"] },
  "screenconnect.windowsclient.exe": { family: "ConnectWise ScreenConnect (remote access)", label: "ScreenConnect", tags: ["remote-access-tool", "dual-use"] },
  "mimikatz.exe": { family: "Mimikatz", label: "Mimikatz", tags: ["credential-theft", "hacktool"] },
};

function engineName(engine: string, label: string, kind: "malware" | "tool" | "grayware", value: string, i: number): string {
  const n = between(value, 40 + i, 1, 9999);
  if (engine === "CrowdStrike Falcon") return kind === "grayware" ? "Win/grayware_confidence_70% (W)" : `Win/malicious_confidence_${between(value, 60, 90, 100)}% (W)`;
  const T = kind === "tool" ? "HackTool" : kind === "grayware" ? "PUA" : "Trojan";
  switch (engine) {
    case "Microsoft Defender": return `${T}:Win64/${label}.${String.fromCharCode(65 + (n % 6))}!MTB`;
    case "Kaspersky": return kind === "tool" ? `not-a-virus:HEUR:RiskTool.Win64.${label}.gen` : `HEUR:${T}.Win64.${label}.gen`;
    case "Sophos": return kind === "tool" ? `${label} (PUA)` : `Mal/Generic-S`;
    case "ESET-NOD32": return `Win64/${kind === "tool" ? "RiskWare" : "Agent"}.${label}.${String.fromCharCode(65 + (n % 20))}`;
    case "Symantec": return kind === "tool" ? "Hacktool" : "Trojan.Gen.MBT";
    case "Trend Micro": return kind === "tool" ? "HKTL_" + label.toUpperCase().slice(0, 8) : "TROJ_GEN.R002C0DH" + (n % 90 + 10);
    case "Bitdefender": return `Gen:Variant.${kind === "tool" ? "Application" : "Trojan"}.${label}.${n}`;
    case "Malwarebytes": return kind === "tool" ? `RiskWare.${label}` : "Malware.AI." + (n * 7919);
    case "McAfee": return kind === "tool" ? `RDN/${label}` : "Artemis!" + value.slice(0, 12).toUpperCase();
    case "Avast": return `Win64:${kind === "tool" ? "Malware-gen" : "Trojan-gen"}`;
    default: return `${T}.Generic.${n}`;
  }
}

export function hashIntel(
  value: string,
  opts: IntelOpts = {},
): HashIntel {
  const hash = normalizeIoc("hash", value);
  const a = assessIoc("hash", hash, opts);
  const raw = opts.event?.raw ?? {};
  const db = lookupHash(hash);
  const ofn = rawStr(raw, ...OFN_KEYS) || a.originalFileName || "";
  const fileName = a.fileName || rawStr(raw, "file.name") || opts.event?.file?.name || opts.event?.process?.name ||
    (opts.event?.file?.path ? opts.event.file.path.split(/[\\/]/).pop() : "") || "";
  const tool = TOOL_PROFILES[(ofn || fileName).toLowerCase()];
  const family = db?.malicious ? db.family : rawStr(raw, "malware.family", "threat.family") || tool?.family || "";
  const name = db?.malicious ? db.name : (rawStr(raw, "malware.name", "threat.name", "ThreatName") || mdeAdditionalField(raw, "ThreatName"));
  const isBad = a.verdict === "malicious" || a.verdict === "suspicious";

  const famKey = Object.keys(FAMILY_DETECTIONS).find(f => family.toLowerCase().includes(f.toLowerCase()));
  const kind: "malware" | "tool" | "grayware" = a.verdict === "suspicious" ? "grayware" : tool ? "tool" : "malware";
  const label = tool?.label ?? (famKey || (family ? family.replace(/[^A-Za-z0-9]/g, "").slice(0, 14) : "Agent")) ?? "Agent";
  // A legitimate admin tool (PsExec, AnyDesk, Rclone) on a clean verdict: a few engines still label it
  // RemoteAdmin / PUA, and the analyst clears it by context (the change ticket), not by "0 detections" (PRO-103).
  const dual = !isBad && !!tool && DUAL_USE.has((ofn || fileName).toLowerCase());
  const engines: EngineResult[] = AV_ENGINES.map((eng, i) => {
    if (!isBad && dual) {
      const r = DUAL_NAMES[eng]?.(label);
      if (!r || (eng !== "Kaspersky" && eng !== "ESET-NOD32" && rnd(hash, 130 + i) >= 0.6)) return { name: eng, detected: false };
      return { name: eng, detected: true, result: r };
    }
    if (!isBad) return { name: eng, detected: false };
    // The EDR on the host and the platform AV always agree with a malicious verdict —
    // a lookup never says "Falcon: no detection" for the binary Falcon just flagged.
    const always = eng === "CrowdStrike Falcon" || (a.verdict === "malicious" && eng === "Microsoft Defender");
    const threshold = a.verdict === "malicious" ? 0.78 : 0.12;
    if (!always && rnd(hash, 100 + i) >= threshold) return { name: eng, detected: false };
    const specific = famKey && a.verdict === "malicious" ? FAMILY_DETECTIONS[famKey][eng] : undefined;
    return { name: eng, detected: true, result: specific ?? engineName(eng, label, kind, hash, i) };
  });
  const named = engines.filter(e => e.detected).length;

  // The full scan: the twelve named engines are part of FILE_TOTAL. A known family is caught by most
  // engines; a file bad only by association with the incident (custom or freshly packed) by fewer; a
  // suspicious one (unsigned, no family) by a handful, as "suspicious" unless it is grayware.
  const known = !!(db?.malicious || family || name || !a.byAssociation);
  const target = a.verdict === "malicious" ? (known ? between(hash, 90, 38, 62) : between(hash, 91, 9, 26))
    : a.verdict === "suspicious" ? named + between(hash, 92, 0, 3)
    : dual ? named + between(hash, 99, 1, 5) : 0;
  const extraN = Math.max(0, Math.min(EXTRA_AV_ENGINES.length, target - named));
  const extras = seededOrder(EXTRA_AV_ENGINES, hash, 700).slice(0, extraN);
  const flagCat = a.verdict === "suspicious" && a.role !== "pup" ? "suspicious" as const : "malicious" as const;
  const vendors: VendorResult[] = [
    ...engines.filter(e => e.detected).map(e => ({ engine: e.name, category: flagCat, result: e.result })),
    ...extras.map((eng, i) => ({ engine: eng, category: flagCat, result: dual ? `PUA.RemoteAdmin.${label}` : extraAvResult(eng, label, kind, hash, i) })),
    ...engines.filter(e => !e.detected).map(e => ({ engine: e.name, category: "unrated" as const })),
  ];
  const flaggedN = named + extraN;
  const mal = flagCat === "malicious" ? flaggedN : 0;
  const sus = flagCat === "suspicious" ? flaggedN : 0;
  const unsupported = between(hash, 93, 3, 6);
  const detected = mal + sus;

  const tags = !isBad ? []
    : db?.malicious ? db.tags
    : tool ? [...tool.tags, ...(ofn && fileName && ofn.toLowerCase() !== fileName.toLowerCase() ? ["renamed-binary"] : [])]
    : a.role === "pup" ? ["pup", "unwanted"]
    : a.role === "exfil" ? ["exfiltration", "trojan"]
    : a.role === "c2" ? ["c2", "beacon"]
    : a.verdict === "suspicious" ? []          // no family and no TI record: nothing to tag it with
    : ["trojan", "malware"];

  // Signature, names and prevalence: what clears (or condemns) a file at work.
  const ev = opts.event;
  const ownImage = !!ev && normalizeIoc("hash", ev.process?.hash?.sha256 ?? "") === hash;
  const path = (ownImage ? ev?.process?.path : ev?.file?.path) ?? "";
  const lower = (ofn || fileName).toLowerCase();
  // A file the case convicts is never "a Windows file" because of where it sits (masquerading in System32).
  // A clean Windows binary signed "Microsoft Corporation" in a system folder (or a known LOLBin such as
  // wscript.exe) is a Windows file too (Tal 2026-12-06: wscript.exe read as a new, rare file).
  const msSystem = (n: string) => /^Microsoft Windows/.test(n) || (/^Microsoft Corporation/.test(n) && (SYSTEM_IMAGE.test(path) || LOLBIN.test(fileName)));
  const systemFile = isBad ? !!a.sign && !a.sign.i && /^Microsoft Windows/.test(a.sign.n ?? "") : a.sign ? msSystem(a.sign.n ?? "") : (!!ev && ownImage && isTrustedSystemImage(ev, hash)) || (SYSTEM_IMAGE.test(path) && LOLBIN.test(fileName))
      || (!!ev && ownImage && msSystem(rawStr(ev.raw, "process.code_signature.subject_name", "mde.Signer")));
  // CODE-202: a new build of a benign tool is new to the service too; some payloads are a kit seen before.
  const firstSeen = db?.malicious ? `${db.first_seen}`.slice(0, 10)
    : isBad ? isoMinusDays(a.refDate, rnd(hash, 9) < 0.35 ? between(hash, 10, 22, 700) : between(hash, 7, 0, 21))
    : systemFile ? isoMinusDays(a.refDate, between(hash, 13, 700, 3200))   // a shipped Windows file: known for years
    : isoMinusDays(a.refDate, rnd(hash, 11) < 0.3 ? between(hash, 12, 0, 21) : between(hash, 8, 22, 2400));
  const reputation: Reputation = {
    malicious: mal, suspicious: sus, harmless: 0, undetected: FILE_TOTAL - detected - unsupported, total: FILE_TOTAL,
    communityScore: dual ? between(hash, 89, 5, 40) : !isBad ? (rrnd(hash, 94) < 0.8 ? 0 : between(hash, 95, 1, 12)) : a.verdict === "suspicious" ? 0 : known ? -between(hash, 96, 5, 80) : -between(hash, 97, 0, 3),
    firstSeen, lastAnalysis: (() => { const d = isoMinus(a.refDate, rnd(hash, 97) < 0.35 ? 0 : between(hash, 98, 0, 20)); return d < firstSeen ? firstSeen : d; })(),
    vendors, tags: [], categories: [],
  };
  const evSig0 = ev ? signOfHash(ev, hash) : undefined;
  const evSig = isBad && evSig0?.i ? undefined : evSig0;
  const sign = isBad && a.sign?.i ? undefined : a.sign;
  const st = sign?.s ?? evSig?.s;
  const subject = (sign ? sign.n : evSig?.n) ?? "";
  const signer: HashIntel["signer"] = TOOL_SIGNERS[lower] ? { name: TOOL_SIGNERS[lower], status: "Valid" }
    : systemFile ? { name: "Microsoft Windows", status: "Valid" }
    : st === "unsigned" ? { name: "File is not signed", status: "Not signed" }
    : st === "revoked" ? { name: subject || "Unknown publisher", status: "Revoked" }
    : st === "untrusted" ? { name: subject || "Unknown publisher", status: "Not trusted" }
    : st === "trusted" && subject ? { name: subject, status: "Valid" }
    : undefined;
  const names = [...new Set([fileName, ofn, ...(TOOL_NAMES[lower] ?? [])].filter(Boolean))].slice(0, 4);
  const prevalence: HashIntel["prevalence"] = systemFile && !isBad ? { label: "very high", submissions: between(hash, 120, 20_000, 400_000) }
    : dual ? { label: "high", submissions: between(hash, 121, 2_000, 40_000) }
    : db?.malicious || (a.verdict === "malicious" && known) ? { label: "medium", submissions: between(hash, 122, 40, 900) }
    : isBad ? { label: "low", submissions: between(hash, 123, 1, 6) }
    : { label: "medium", submissions: between(hash, 124, 20, 3_000) };
  return {
    hash, verdict: a.verdict, malicious: isBad, detected, total: FILE_TOTAL, reputation, signer, names, prevalence,
    malwareName: isBad ? (name || undefined) : undefined,
    malwareFamily: isBad ? (family || (a.role === "pup" ? "PUP.Generic" : undefined)) : undefined,
    fileType: /\.dll$/i.test(fileName) ? "Win32 DLL" : /\.(docm|doc|xlsm|xls)$/i.test(fileName) ? "MS Office document" : "Win32 EXE",
    fileName: fileName || undefined,
    originalFileName: ofn || undefined,
    firstSeen, lastSeen: a.refDate, tags, engines,
    confidence: !isBad ? "none"
      : a.verdict === "suspicious" ? "low"
      : db?.malicious || family || name || !a.byAssociation ? "high" : "medium",
    source: a.source,
  };
}

export interface IpIntel {
  ip: string;
  /** "unknown": nothing on it anywhere yet (rare: fresh infrastructure no engine has scored). */
  verdict: IocVerdict | "unknown";
  abusive: boolean;             // malicious or suspicious, with abuse reports
  /** Abuse confidence score, 0-100. */
  confidence: number;
  /** How sure the feed is overall (TOOL-005). */
  confidenceLabel: IntelConfidence;
  /** The company's own address (its office egress), TOOL-006. */
  owned?: boolean;
  country?: string;
  asn?: string;
  isp?: string;
  usageType?: string;
  /** The routed network the address sits in (CIDR). */
  network?: string;
  /** Reverse DNS (PTR) name, when the network publishes one. */
  hostname?: string;
  totalReports: number;
  /** Distinct reporters behind totalReports. */
  distinctReporters?: number;
  /** Report comments, newest first. */
  comments?: { date: string; text: string }[];
  lastReported?: string;
  categories: string[];
  /** The multi-engine scan (absent for internal and owned addresses). */
  reputation?: Reputation;
  source: IocAssessment["source"];
}

// Hosting / VPS networks — where attacker infrastructure actually lives.
const HOSTING = [
  { asn: "AS9009",   isp: "M247 Europe SRL",               country: "Romania" },
  { asn: "AS14061",  isp: "DigitalOcean, LLC",             country: "Netherlands" },
  { asn: "AS24940",  isp: "Hetzner Online GmbH",           country: "Germany" },
  { asn: "AS16276",  isp: "OVH SAS",                       country: "France" },
  { asn: "AS20473",  isp: "The Constant Company, LLC (Vultr)", country: "United States" },
  { asn: "AS60068",  isp: "Datacamp Limited",              country: "United Kingdom" },
  { asn: "AS49981",  isp: "WorldStream B.V.",              country: "Netherlands" },
  { asn: "AS200019", isp: "AlexHost SRL",                  country: "Moldova" },
  { asn: "AS45102",  isp: "Alibaba (US) Technology Co., Ltd.", country: "Singapore" },
] as const;
const ACCESS = [
  { asn: "AS7922",  isp: "Comcast Cable Communications, LLC", usage: "Residential / ISP", country: "United States" },
  { asn: "AS3320",  isp: "Deutsche Telekom AG",              usage: "Residential / ISP", country: "Germany" },
  { asn: "AS2856",  isp: "British Telecommunications PLC",   usage: "Business / ISP",    country: "United Kingdom" },
  { asn: "AS3215",  isp: "Orange S.A.",                      usage: "Business / ISP",    country: "France" },
] as const;
// The big shared providers the geo map names: their address space is clean on every engine.
const PROVIDERS = [
  { re: /\(Cloudflare\)/,      asn: "AS13335", isp: "Cloudflare, Inc.",      usage: "Content Delivery Network" },
  { re: /\(GitHub\)/,          asn: "AS36459", isp: "GitHub, Inc.",          usage: "Data Center / Web Hosting / Transit" },
  { re: /\(Fastly\)/,          asn: "AS54113", isp: "Fastly, Inc.",          usage: "Content Delivery Network" },
  { re: /\(AWS( S3)?\)/,       asn: "AS16509", isp: "Amazon.com, Inc.",      usage: "Data Center / Web Hosting / Transit" },
  { re: /\(GCP\)/,             asn: "AS396982", isp: "Google LLC",           usage: "Data Center / Web Hosting / Transit" },
  { re: /\(DigitalOcean\)/,    asn: "AS14061", isp: "DigitalOcean, LLC",     usage: "Data Center / Web Hosting / Transit" },
  { re: /^(Redmond|Seattle)$/, asn: "AS8075",  isp: "Microsoft Corporation", usage: "Data Center / Web Hosting / Transit" },
] as const;
/** Published ranges of the real networks the geo map names (the network an address sits in). */
const REAL_RANGES: [string, string][] = [
  ["104.16.", "104.16.0.0/13"], ["140.82.", "140.82.112.0/20"], ["151.101.", "151.101.0.0/16"], ["52.216.", "52.216.0.0/15"],
  ["3.120.", "3.120.0.0/14"], ["20.190.", "20.190.128.0/18"],
];
/** Providers whose shared address space a reputation service whitelists (DigitalOcean is a VPS host, not one). */
const MAJOR_PROVIDER = /Cloudflare|GitHub|Fastly|Amazon|Google|Microsoft/;
// A short carrier name is an acronym (bt, tci, hkt): upper-case it; otherwise capitalise words (CODE-206).
const titleCase = (s: string) => (/^[a-z0-9&-]{2,4}$/i.test(s.trim()) ? s.trim().toUpperCase() : s.replace(/\b[a-z]/g, c => c.toUpperCase()));
/** Abuse-database categories for what an address did. */
const ROLE_ABUSE: Record<string, string[]> = {
  c2: ["Malware C2", "Hacking"], exfil: ["Data Exfiltration", "Hacking"], delivery: ["Phishing", "Malware Distribution"],
  "web-attack": ["Web App Attack", "SQL Injection", "Hacking"], scan: ["Port Scan", "Hacking"], blocked: ["Brute-Force", "Hacking"],
  signin: ["Hacking", "Brute-Force"], "mail-sender": ["Phishing", "Email Spam"], proxy: ["VPN IP", "Open Proxy", "Hacking"], tor: ["Anonymous Proxy", "TOR Exit Node", "Hacking"],
  "dns-tunnel": ["Malware C2", "Hacking"], dga: ["Malware C2"], payload: ["Malware Distribution", "Hacking"],
};
/** What reporters write about such an address (real-world wording, no story names). */
const ROLE_COMMENTS: Record<string, string[]> = {
  c2: ["Outbound beacon from an infected workstation to this address at a fixed interval over HTTPS.",
    "Implant callback traffic, blocked at our proxy.", "C2 heartbeat seen from two endpoints, small requests every minute."],
  exfil: ["Large outbound HTTPS uploads from a corporate host to this VPS outside business hours.",
    "Data staged and uploaded to this address, archive files over TLS.", "Unexpected bulk transfer to unknown cloud storage on this host."],
  delivery: ["Hosts a credential phishing page sent in mass mail to our users.", "Serves a malicious document download linked from a phishing email.",
    "Lookalike login page harvesting credentials."],
  "web-attack": ["SQL injection attempts against /login and /api.", "Web application attack: injection payloads in query parameters.", "Exploit attempts against a public web app."],
  scan: ["Port scan across 22, 3389 and 445.", "Mass scanning of our public range.", "Repeated probes of exposed services."],
  blocked: ["RDP brute-force against our edge.", "Credential stuffing against our SSO.", "SSH brute-force, hundreds of attempts."],
  signin: ["Logins to our SSO with leaked credentials from this VPS.", "Impossible-travel sign-in from this address, account later reset.",
    "Password spray followed by one successful login from this IP."],
  proxy: ["Anonymizing proxy used for account takeover attempts.", "Commercial VPN exit seen in fraudulent logins.", "Anonymizing relay seen in abuse reports."],
  tor: ["Tor exit node.", "Tor exit relay, automated login attempts.", "Anonymous traffic from a Tor exit."],
  "mail-sender": ["Phishing email impersonating a well-known brand sent from this address, SPF and DMARC fail.",
    "Credential phishing campaign, sender spoofing a Microsoft 365 notice.", "Spam run from this host, mail rejected by our gateway."],
  "dns-tunnel": ["DNS tunneling to a domain hosted here.", "High-entropy DNS queries resolving here."],
  dga: ["Algorithmically generated domains resolving to this address."],
  payload: ["Serves malware payloads.", "Hosts a second-stage download."],
  noise: ["Port scan, single event.", "Web spam submission.", "One failed SSH login."],
  "": ["Malicious activity from this address.", "Suspicious traffic reported by our IDS.", "Abuse reported by our SOC."],
};

/** AbuseIPDB-style usage type of a named network. */
function usageOf(name: string, hosting?: boolean): string {
  if (!name.trim()) return hosting ? "Data Center / Web Hosting / Transit" : "Unknown";
  if (hosting || /\b(hosting|cloud|data ?center|datacenter|digitalocean|ovh|hetzner|m247|datacamp|vultr|linode|colocrossing|selectel|glesys|flokinet|alibaba|contabo|amazon\.com|google llc|microsoft corporation)\b/i.test(name)) return "Data Center / Web Hosting / Transit";
  if (/\b(mobile|cellular|wireless|kyivstar|vodafone)\b/i.test(name)) return "Mobile ISP";
  return "Fixed Line ISP";
}

/** The PTR name a network really publishes for its addresses (only where the pattern is well known). */
function reverseDns(ip: string, isp: string): string | undefined {
  const [a, b, c, d] = ip.split(".");
  if (/GitHub/.test(isp)) return `lb-${a}-${b}-${c}-${d}-iad.github.com`;
  if (/Hetzner/.test(isp)) return `static.${d}.${c}.${b}.${a}.clients.your-server.de`;
  if (/OVH/.test(isp)) return `ip${d}.ip-${a}-${b}-${c}.eu`;
  if (/Comcast/.test(isp)) return `c-${a}-${b}-${c}-${d}.hsd1.ca.comcast.net`;
  if (/Deutsche Telekom/.test(isp)) return `p${[a, b, c, d].map(x => Number(x).toString(16).padStart(2, "0")).join("").toUpperCase()}.dip0.t-ipconnect.de`;
  return undefined;
}

/** The scan tier of a public value (never shipped): from the verdict, how it was reached, and who runs it. */
function scanTier(a: IocAssessment, benignKind: "major" | "benign" | "quiet", tor = false): RepTier {
  if (a.verdict === "malicious") return tor ? "tor" : a.byAssociation ? "fresh-mal" : "bad";
  if (a.verdict === "suspicious") return a.byAssociation ? "fresh-sus" : "sus";
  return benignKind;
}

// The owners of the well-known services whose host names the rows name (real ASNs, for a real lesson).
const SAAS_OWNERS = [
  { re: /(^|\.)(github\.com|githubusercontent\.com)$/, asn: "AS36459", isp: "GitHub, Inc.", usage: "Data Center / Web Hosting / Transit" },
  { re: /(^|\.)(microsoft\.com|microsoftonline\.com|office\.com|office365\.com|outlook\.com|live\.com|windows\.net|windowsupdate\.com|azure\.com)$/, asn: "AS8075", isp: "Microsoft Corporation", usage: "Data Center / Web Hosting / Transit" },
  { re: /(^|\.)(google\.com|googleapis\.com|gstatic\.com)$/, asn: "AS15169", isp: "Google LLC", usage: "Data Center / Web Hosting / Transit" },
  { re: /(^|\.)(apple\.com|icloud\.com)$/, asn: "AS714", isp: "Apple Inc.", usage: "Data Center / Web Hosting / Transit" },
  { re: /(^|\.)(amazonaws\.com|cloudfront\.net|okta\.com|slack\.com)$/, asn: "AS16509", isp: "Amazon.com, Inc.", usage: "Data Center / Web Hosting / Transit" },
  { re: /(^|\.)zoom\.us$/, asn: "AS30103", isp: "Zoom Video Communications, Inc.", usage: "Data Center / Web Hosting / Transit" },
  { re: /(^|\.)salesforce\.com$/, asn: "AS14340", isp: "Salesforce.com, Inc.", usage: "Data Center / Web Hosting / Transit" },
  { re: /(^|\.)dropbox\.com$/, asn: "AS19679", isp: "Dropbox, Inc.", usage: "Data Center / Web Hosting / Transit" },
  { re: /(^|\.)akamaihd\.net$/, asn: "AS20940", isp: "Akamai International B.V.", usage: "Content Delivery Network" },
  { re: /(^|\.)(cloudflare\.com|openai\.com|npmjs\.org)$/, asn: "AS13335", isp: "Cloudflare, Inc.", usage: "Content Delivery Network" },
  { re: /(^|\.)sharepoint\.com$/, asn: "AS8075", isp: "Microsoft Corporation", usage: "Data Center / Web Hosting / Transit" },
  { re: /(^|\.)atlassian\.net$/, asn: "AS16509", isp: "Amazon.com, Inc.", usage: "Data Center / Web Hosting / Transit" },
  { re: /(^|\.)pypi\.org$/, asn: "AS54113", isp: "Fastly, Inc.", usage: "Content Delivery Network" },
  { re: /(^|\.)(mega\.co\.nz|mega\.nz|mega\.io)$/, asn: "", isp: "Mega Limited", usage: "Data Center / Web Hosting / Transit" },
  { re: /(^|\.)(backblazeb2\.com|backblaze\.com)$/, asn: "AS40401", isp: "Backblaze Inc", usage: "Data Center / Web Hosting / Transit" },
] as const;

// Services an internet-wide scanner probes, and how an abuse database files its reports.
const PROBE_PORTS: Record<number, string[]> = {
  3389: ["Port Scan", "Brute-Force", "Hacking"], 22: ["Port Scan", "Brute-Force", "SSH"], 23: ["Port Scan", "Brute-Force", "IoT Targeted"],
  445: ["Port Scan", "Hacking"], 1433: ["Port Scan", "Brute-Force"], 3306: ["Port Scan", "Brute-Force"], 5900: ["Port Scan", "Brute-Force"],
  21: ["Port Scan", "FTP Brute-Force"], 25: ["Port Scan", "Email Spam"], 5432: ["Port Scan", "Brute-Force"], 8080: ["Port Scan", "Web App Attack"],
};
/**
 * Is `ip` an internet scanner / brute-forcer on this row (PRO-102)? An outside source probing the company,
 * blocked at the edge or named by the IDS. Such an address is known bad on the internet, irrelevant to
 * the company: the lesson is "bad reputation, blocked, no follow-up = noise".
 */
function scannerOf(e: TelemetryEvent | undefined, ip: string): string[] | undefined {
  if (!e || ip !== e.src_ip || isInternalIp(ip) || ownedIpOf(ip)) return undefined;
  const dst = e.dst_ip ?? "";
  if (dst && !isInternalIp(dst) && !ownedIpOf(dst)) return undefined;
  const raw = e.raw ?? {};
  const action = ["event.action", "action", "fortinet.action", "pan.action", "Action", "cp.action", "data.action", "DeviceAction"]
    .map(k => String(raw[k] ?? "")).join(" ").toLowerCase();
  const blocked = /\b(deny|denied|drop|dropped|block|blocked|reset|reject|rejected)\b/.test(action) || e.event_type === "net_blocked" ||
    String(raw["session.blocked"] ?? "").toLowerCase() === "true";
  const ids = e.event_type === "ids_signature" || /scan|nmap/.test(String(raw["ids.category"] ?? "").toLowerCase());
  const port = e.dst_port ?? Number(raw["destination.port"] ?? raw["dstport"] ?? NaN);
  if (ids) return ["Port Scan", "Hacking"];
  if (blocked && PROBE_PORTS[port]) return PROBE_PORTS[port];
  if (blocked && port !== 443 && port !== 80) return ["Port Scan"];
  return undefined;
}

/**
 * The row a lookup is read against when the caller has none (the solo route): the one that says most about
 * what the value IS (a well-known service's address, an internet scanner), else the first row carrying it.
 */
export function bestEventFor(type: IocType, value: string, events: TelemetryEvent[]): TelemetryEvent | undefined {
  const n = normalizeIoc(type, value);
  const carrying = events.filter(e => extractIocs(e).some(i => i.type === type && i.value === n));
  if (type === "ip") {
    const saas = carrying.find(e => saasServedBy(e, n));
    if (saas) return saas;
    const scan = carrying.find(e => scannerOf(e, n));
    if (scan) return scan;
  }
  return carrying[0] ?? events.find(e => JSON.stringify(e).toLowerCase().includes(n.toLowerCase()));
}

export function ipIntel(value: string, opts: IntelOpts = {}): IpIntel {
  const ip = normalizeIoc("ip", value);
  const a0 = assessIoc("ip", ip, opts);
  // What the address IS decides first (PRO-101): the address of a well-known service the row names stays
  // that service's, clean, whatever the incident did with the service.
  const saasHost = a0.saas || (opts.event ? saasServedBy(opts.event, ip) : undefined);
  const saas = saasHost ? SAAS_OWNERS.find(o => o.re.test(saasHost)) : undefined;
  const a: IocAssessment = saas ? { ...a0, verdict: "clean", role: undefined, byAssociation: false }
    : withVendorVerdict(a0, opts.verdicts ?? (opts.event ? statedVerdicts(ip, [opts.event]) : undefined), !!realOwnerOf(ip)?.major || ownedIpOf(ip) !== null);
  if (a.verdict === "internal") {
    return { ip, verdict: "internal", abusive: false, confidence: 0, confidenceLabel: "none", country: "-", isp: "Internal network (RFC 1918)",
      usageType: "Private address space: corporate LAN", totalReports: 0, categories: [], source: a.source };
  }
  const own = ownedIpOf(ip);
  if (own) {
    return { ip, verdict: "clean", owned: true, abusive: false, confidence: 0, confidenceLabel: "none", country: own.country,
      isp: `${own.domain} (your organization)`, usageType: `Your organization's office egress (NAT) address, ${own.city}`,
      totalReports: 0, categories: [], source: a.source };
  }
  if (a0.companyOwned || (opts.event && companyPublicOf(opts.event) === ip)) {
    return { ip, verdict: "clean", owned: true, abusive: false, confidence: 0, confidenceLabel: "none",
      isp: "Your organization", usageType: "Your organization's published address (inbound NAT / VIP to a company server)",
      totalReports: 0, categories: [], source: a.source };
  }
  const ev = opts.event;
  const geo = knownGeoForIp(ip);
  // What the analyst's own rows state about the address wins: the lookup agrees with the record beside it.
  const stated = opts.stated ?? (ev ? statedNetFacts(ip, [ev]) : {});
  const real = realOwnerOf(ip);
  const geoCountry = stated.country || a.country
    || (ev && ip === ev.src_ip ? (ev.geo?.country?.trim() || rawStr(ev.raw, "source.geo.country_name", "GeoLocation.country_name", "data.srccountry")) : "")
    || (ev && ip === ev.dst_ip ? rawStr(ev.raw, "destination.geo.country_name") : "")
    || real?.country || geo?.country || "";
  const bad = a.verdict === "malicious" || a.verdict === "suspicious";
  const owner = docOwnerOfIp(ip);
  const provider = real?.major ? { asn: real.asn, isp: real.isp, usage: real.usage }
    : saas ? { asn: saas.asn || undefined, isp: saas.isp, usage: saas.usage }
    : real ? undefined : PROVIDERS.find(p => p.re.test(geo?.city ?? ""));
  // A scanner the case never named (the truth table decides the incident's own addresses).
  const scanner = a.source === "scenario" && bad ? undefined : scannerOf(opts.event, ip);
  const torOwner = !!owner && /tor/i.test(owner.isp);
  // Who runs the network: the documented owner, a named provider, else a hosting network for an
  // address the incident used (or a documentation hosting address) and an access ISP for an ordinary one.
  const hostingPool = geoCountry ? HOSTING.filter(h => h.country === geoCountry) : [];
  const accessPool = geoCountry ? ACCESS.filter(x => x.country === geoCountry) : [];
  // Who runs the network, most authoritative first: a real address's published owner (never a guess), the
  // documented owner of a documentation address, the well-known service it served, what the rows state, the
  // country's carrier as the identity records print it, and only then a seeded documentation owner.
  const statedName = stated.isp ?? stated.asOrg;
  const carrier = countryInfo(geoCountry);
  let domain: string | undefined;
  const net: { asn?: string; isp: string; usage: string; country?: string } = real && !real.major
    ? { asn: real.asn || undefined, isp: real.isp, usage: real.usage, country: real.country }
    : owner
    ? { asn: `AS${owner.asn}`, isp: torOwner ? titleCase(owner.asOrg) : titleCase(statedName ?? owner.isp), usage: torOwner ? "Anonymous Proxy / TOR Exit Node" : owner.anonymous ? "Data Center / Web Hosting / Transit (VPN)" : "Data Center / Web Hosting / Transit" }
    : provider ? { asn: provider.asn, isp: provider.isp, usage: provider.usage }
    : statedName || stated.asn ? (() => {
      const known = asnInfo(stated.asn);
      if (known && !statedName) return { asn: `AS${stated.asn}`, isp: known.name, usage: known.usage };
      const name = statedName ?? (carrier && String(carrier.asn) === stated.asn ? carrier.isp : "");
      const sameCarrier = !!carrier && (String(carrier.asn) === stated.asn || carrier.isp === name?.toLowerCase() || carrier.asOrg === name?.toLowerCase());
      // The country's consumer / business line (an office egress, a home connection) publishes its PTR names too.
      const line = carrier ? HOME_CARRIERS[carrier.iso] : undefined;
      const sameLine = !!line && (String(line.asn) === stated.asn || line.isp === name?.toLowerCase() || line.asOrg === name?.toLowerCase());
      domain = stated.domain ?? (sameCarrier ? carrier!.asDomain : sameLine ? line!.domain : undefined);
      return { asn: stated.asn ? `AS${stated.asn}` : sameCarrier ? `AS${carrier!.asn}` : undefined,
        isp: name ? titleCase(name) : "Unknown", usage: usageOf(name ?? "", sameCarrier && carrier!.hosting) };
    })()
    : a.role === "tor" ? { asn: "AS60729", isp: "Tor exit relay", usage: "Anonymous Proxy / TOR Exit Node" }
    : !isDocumentationIp(ip) ? { isp: "Unknown (no registry data for this address)", usage: "Unknown" }
    : carrier && (stated.country || !ip.startsWith("203.0.113.")) ? (() => {
      domain = carrier.asDomain;
      return { asn: `AS${carrier.asn}`, isp: titleCase(carrier.isp), usage: usageOf(carrier.isp, carrier.hosting) };
    })()
    : bad || scanner || ip.startsWith("203.0.113.") ? (() => { const h = pickOf(hostingPool.length ? hostingPool : HOSTING, ip, 3); return { asn: h.asn, isp: h.isp, usage: "Data Center / Web Hosting / Transit", country: h.country }; })()
    : (() => { const x = pickOf(accessPool.length ? accessPool : ACCESS, ip, 1); return { asn: x.asn, isp: x.isp, usage: x.usage, country: x.country }; })();
  const country = stated.country || (saas && !real ? "United States" : real?.country) || geoCountry || net.country || (a.role === "tor" ? "Germany" : "Unknown");
  const [o1, o2, o3] = ip.split(".");
  const network = real?.cidr ?? REAL_RANGES.find(([pre]) => ip.startsWith(pre))?.[1] ?? `${o1}.${o2}.${o3}.0/24`;
  const tor = a.role === "tor" || torOwner || /Tor exit/.test(real?.isp ?? "");
  const hostname = tor ? undefined : reverseDns(ip, net.isp) ?? (domain ? `${ip.split(".").join("-")}.${domain}` : undefined);

  const major = !!real?.major || (!!provider && MAJOR_PROVIDER.test(provider.isp));
  // A major provider's address condemned only by association is still the provider's (PRO-101).
  const providerOnly = major && bad && a.byAssociation;
  const tier: RepTier = saas || providerOnly ? "major"
    : scanner ? "scanner"
    : scanTier(a, major && !bad ? "major" : "benign", tor && a.verdict === "malicious");
  const reputation = urlReputation("ip", ip, tier, { role: a.role, refDate: a.refDate });
  const flags = reputation.malicious + reputation.suspicious;

  // The abuse database reads the same activity the engines do: no flags, no recent reports.
  let confidence = 0, totalReports = 0, lastReported: string | undefined, cats: string[] = [];
  let confidenceLabel: IntelConfidence = "none";
  if (tier === "scanner") {
    confidence = between(ip, 4, 70, 100); totalReports = between(ip, 5, 150, 3200); lastReported = a.refDate; confidenceLabel = "high";
    cats = scanner ?? ["Port Scan"];
  } else if (tier === "tor") {
    confidence = 100; totalReports = between(ip, 2, 1500, 2400); lastReported = a.refDate;
    cats = ["Anonymous Proxy", "TOR Exit Node", "Hacking"]; confidenceLabel = "high";
  } else if (tier === "bad") {
    confidence = between(ip, 4, 78, 100); totalReports = between(ip, 5, 45, 1400); lastReported = a.refDate; confidenceLabel = "high";
    cats = ROLE_ABUSE[a.role ?? ""] ?? ["Malicious Activity", "Hacking"];
  } else if (tier === "sus") {
    confidence = between(ip, 4, 25, 55); totalReports = between(ip, 5, 2, 30); lastReported = a.refDate; confidenceLabel = "low";
    cats = ROLE_ABUSE[a.role ?? ""]?.slice(0, 1) ?? ["Suspicious Activity"];
  } else if (tier === "fresh-mal" || tier === "fresh-sus") {
    // Fresh infrastructure: few reports, and none when no engine has it yet. What reporters saw is what it did.
    if (flags > 0) {
      confidence = Math.min(60, 6 * reputation.malicious + 3 * reputation.suspicious + between(ip, 4, 0, 12));
      totalReports = between(ip, 5, 1, 2 + 3 * flags); lastReported = isoMinusDays(a.refDate, between(ip, 6, 0, 1));
      cats = ROLE_ABUSE[a.role ?? ""]?.slice(0, 2) ?? (reputation.malicious > 0 ? ["Hacking"] : ["Suspicious Activity"]);
      confidenceLabel = tier === "fresh-mal" ? "medium" : "low";
    }
  } else if (flags > 0) {
    // A benign address with a noisy flag or two: old, isolated reports that have aged out of the score.
    confidence = between(ip, 4, 0, 4); totalReports = between(ip, 5, 1, 3);
    lastReported = isoMinusDays(a.refDate, between(ip, 6, 90, 700)); cats = [pickOf(["Port Scan", "Web Spam", "Brute-Force"], ip, 7)];
  }
  const distinctReporters = totalReports ? Math.max(1, Math.min(totalReports, Math.round(totalReports * (0.2 + 0.5 * rnd(ip, 8))))) : undefined;
  // What the reporters wrote: the activity they saw, in their words (role vocabulary, never the story's).
  const commentRole = tier === "scanner" ? (scanner?.includes("Brute-Force") ? "blocked" : "scan") : tier === "tor" ? "tor" : a.role ?? "";
  const pool = totalReports ? (ROLE_COMMENTS[commentRole] ?? (flags > 0 && !bad ? ROLE_COMMENTS.noise : ROLE_COMMENTS[""])) : [];
  const comments = pool.length ? Array.from({ length: Math.min(3, totalReports, pool.length) }, (_, i) => ({
    date: i === 0 && lastReported ? lastReported : isoMinusDays(lastReported ?? a.refDate, between(ip, 70 + i, i, i * 9 + 3)),
    text: pool[(between(ip, 80, 0, pool.length - 1) + i) % pool.length],
  })) : [];
  const verdict: IpIntel["verdict"] = tier === "major" ? "clean" : tier === "scanner" ? "malicious" : bad && flags === 0 && totalReports === 0 ? "unknown" : a.verdict;
  return {
    ip, verdict, abusive: tier !== "major" && (bad || tier === "scanner") && totalReports > 0, confidence, confidenceLabel,
    country, asn: net.asn, isp: net.isp, usageType: net.usage, network, hostname,
    totalReports, distinctReporters, lastReported, categories: cats, comments,
    reputation, source: a.source,
  };
}

export interface DomainIntel {
  domain: string;
  /** The value the lookup was opened on, when it was a URL rather than a bare host. */
  lookedUp?: string;
  /** "unknown": no engine has an opinion on it (a quiet long-tail site, or, rarely, brand-new infrastructure). */
  verdict: IocVerdict | "unknown";
  malicious: boolean;           // malicious or suspicious, and flagged
  /** Engines that flagged it (malicious + suspicious) of `total`. */
  detectionCount: number;
  total: number;
  registrar?: string;
  creationDate?: string;
  ageDays: number;
  /** WHOIS details beyond the registrar and the creation date. */
  whois?: { updatedDate: string; expiryDate: string; registrant: string; nameServers: string[] };
  /** The TLS certificate the site served when it was last scanned. */
  tls?: { issuer: string; subject: string; validFrom: string; validTo: string };
  /** The company's own domain. */
  owned?: boolean;
  categories: string[];
  tags: string[];
  /** The multi-engine scan (absent for an internal zone). */
  reputation?: Reputation;
  confidence: IntelConfidence;
  source: IocAssessment["source"];
}

const BAD_REGISTRARS = ["NameCheap, Inc.", "PDR Ltd. d/b/a PublicDomainRegistry.com", "NICENIC INTERNATIONAL GROUP CO., LIMITED", "Porkbun LLC", "Hostinger Operations, UAB"];
const GOOD_REGISTRARS = ["MarkMonitor Inc.", "CSC Corporate Domains, Inc.", "GoDaddy.com, LLC", "Network Solutions, LLC"];
const NAME_SERVERS: Record<string, string[]> = {
  "NameCheap, Inc.": ["dns1.registrar-servers.com", "dns2.registrar-servers.com"],
  "Porkbun LLC": ["curitiba.ns.porkbun.com", "fortaleza.ns.porkbun.com"],
  "Hostinger Operations, UAB": ["ns1.dns-parking.com", "ns2.dns-parking.com"],
  "GoDaddy.com, LLC": ["ns51.domaincontrol.com", "ns52.domaincontrol.com"],
};
/** The CA a well-known service's certificates come from (its own CA, or the one it is known to use). */
const MAJOR_CA: [RegExp, string][] = [
  [/(^|\.)(microsoft\.com|microsoftonline\.com|office\.com|office365\.com|outlook\.com|live\.com|windows\.net|azure\.com)$/, "Microsoft Azure RSA TLS Issuing CA 03"],
  [/(^|\.)(google\.com|googleapis\.com|gstatic\.com)$/, "Google Trust Services WR2"],
  [/(^|\.)(amazonaws\.com|cloudfront\.net)$/, "Amazon RSA 2048 M02"],
  [/(^|\.)(github\.com|githubusercontent\.com)$/, "Sectigo ECC Domain Validation Secure Server CA"],
  [/(^|\.)(apple\.com|icloud\.com)$/, "Apple Public EV Server RSA CA 2 - G1"],
];
/** The registrar of a brand's domain: fixed per owner, never a coin flip (CODE-208). */
const BRAND_REGISTRAR = (domain: string) =>
  /^(apple\.com|icloud\.com)$/.test(registeredDomain(domain)) ? "CSC Corporate Domains, Inc." : "MarkMonitor Inc.";
/** Registration facts of well-known domains, as their public WHOIS shows them. */
const DOMAIN_FACTS: Record<string, { registrar: string; created: string; registrant: string; ns: string[] }> = {
  "github.com": { registrar: "MarkMonitor Inc.", created: "2007-10-09", registrant: "GitHub, Inc.", ns: ["dns1.p08.nsone.net", "dns2.p08.nsone.net"] },
  "google.com": { registrar: "MarkMonitor Inc.", created: "1997-09-15", registrant: "Google LLC", ns: ["ns1.google.com", "ns2.google.com"] },
  "microsoft.com": { registrar: "MarkMonitor Inc.", created: "1991-05-02", registrant: "Microsoft Corporation", ns: ["ns1-39.azure-dns.com", "ns2-39.azure-dns.net"] },
  "apple.com": { registrar: "CSC Corporate Domains, Inc.", created: "1987-02-19", registrant: "Apple Inc.", ns: ["a.ns.apple.com", "b.ns.apple.com"] },
};
const CF_NS = ["anna", "bob", "carl", "dana", "elle", "fred", "gina", "hank", "ivy", "jack", "kira", "liam"];
// Exact on the registered domain: a lookalike (microsoftsupport-verify.com) never gets the brand's registrant.
const REGISTRANT: [RegExp, string][] = [
  [/^(microsoft\.com|microsoftonline\.com|office\.com|office365\.com|outlook\.com|live\.com|windows\.net|windowsupdate\.com|azure\.com|sharepoint\.com)$/, "Microsoft Corporation"],
  [/^(google\.com|googleapis\.com|gstatic\.com)$/, "Google LLC"], [/^(apple\.com|icloud\.com)$/, "Apple Inc."],
  [/^(github\.com|githubusercontent\.com)$/, "GitHub, Inc."], [/^(amazonaws\.com|cloudfront\.net)$/, "Amazon Technologies, Inc."],
  [/^okta\.com$/, "Okta, Inc."], [/^zoom\.us$/, "Zoom Video Communications, Inc."], [/^slack\.com$/, "Slack Technologies, LLC"],
  [/^salesforce\.com$/, "Salesforce, Inc."], [/^dropbox\.com$/, "Dropbox, Inc."], [/^akamaihd\.net$/, "Akamai Technologies, Inc."],
];

export function domainIntel(value: string, opts: IntelOpts = {}): DomainIntel {
  const domain = normalizeIoc("domain", value);
  const a0 = assessIoc("domain", domain, opts);
  const lookedUp = value.trim().toLowerCase() !== domain ? value.trim() : undefined;
  const owned = isOwnedDomain(domain);
  // WHOIS facts belong to the registered domain: every host under it shares its age, registrar and servers.
  const whoisKey = registeredDomain(domain);
  const major = BENIGN_DOMAIN.test(domain);
  // A brand word inside an unrelated registered domain is a lookalike: young, private, cheap, a phishing host.
  const lookalike = !major && !owned && !INTERNAL_DOMAIN.test(domain) && a0.verdict !== "internal" &&
    (isLookalike(domain, isBrandDomain) || COMPANY_LABELS.some(c => whoisKey.split(".")[0].includes(c)));
  let a = withVendorVerdict(a0, opts.verdicts ?? (opts.event ? statedVerdicts(domain, [opts.event]) : undefined), major || owned);
  if (lookalike && a.verdict === "clean") a = { ...a, verdict: "malicious", role: "delivery", byAssociation: true };
  if (lookalike && (a.verdict === "malicious" || a.verdict === "suspicious")) a = { ...a, role: a.role ?? "delivery" };
  const bad = a.verdict === "malicious" || a.verdict === "suspicious";
  // A quiet long-tail site no vendor has an opinion on: noise has them too, so "no data" is
  // never the attack's own word (TOOL-005).
  const quietSite = a.verdict === "clean" && !major && !INTERNAL_DOMAIN.test(domain) && !owned && rnd(whoisKey, 52) < 0.08;
  // Real registration facts for the well-known services (PRO-103): a wrong registrar or date teaches a wrong fact.
  const facts = DOMAIN_FACTS[domain.split(".").slice(-2).join(".")];
  const factAge = facts ? Math.max(0, Math.round((Date.parse(`${a.refDate}T00:00:00Z`) - Date.parse(`${facts.created}T00:00:00Z`)) / 86_400_000)) : undefined;
  const ageDays = factAge ?? a.ageDays
    // CODE-202: an aged domain bought for the operation, or a compromised older site serving a lure; a
    // lookalike stays young. A share of legitimate sites is new too. Youth is a clue, never a proof.
    ?? (a.verdict === "malicious" && !lookalike && rnd(whoisKey, 63) < (a.role === "delivery" || a.role === "mail-sender" ? 0.25 : 0.4) ? between(whoisKey, 64, 200, 3000)
      : a.verdict === "clean" && !major && !owned && rnd(whoisKey, 65) < 0.3 ? between(whoisKey, 66, 5, 120)
      : a.verdict === "malicious" ? between(whoisKey, 1, 3, 40)
      : a.verdict === "suspicious" ? between(whoisKey, 1, 20, 120)
      : quietSite ? between(whoisKey, 1, 30, 900)
      : between(whoisKey, 1, 1500, 6500));
  const creationDate = facts?.created ?? isoMinusDays(a.refDate, ageDays);
  if (a.verdict === "internal" || INTERNAL_DOMAIN.test(domain)) {
    return { domain, lookedUp, verdict: "internal", malicious: false, detectionCount: 0, total: URL_TOTAL, registrar: "Corporate (internal zone)",
      creationDate, ageDays, owned: owned || undefined, categories: [], tags: [], confidence: "none", source: a.source };
  }
  const tier = scanTier(a, major || owned ? "major" : quietSite ? "quiet" : "benign");
  const reputation = urlReputation("domain", domain, tier, { role: a.role, refDate: a.refDate, ageDays });
  const flags = reputation.malicious + reputation.suspicious;
  const young = ageDays <= 45;

  const categories: string[] = !bad || flags === 0 ? []
    : a.role === "c2" ? ["Command & Control", "Malware C2"]
    : a.role === "exfil" ? ["Data Exfiltration", "Online Storage (unsanctioned)"]
    : a.role === "delivery" ? ["Phishing", "Malware Distribution", ...(lookalike ? ["Lookalike Domain"] : [])]
    : a.role === "dns-tunnel" ? ["DNS Tunneling", "Data Exfiltration"]
    : a.role === "dga" ? ["Domain Generation Algorithm", "Malware C2"]
    : a.role === "mail-sender" ? ["Phishing", "Email Spam", ...(lookalike ? ["Brand Impersonation"] : [])]
    : a.verdict === "malicious" ? ["Malicious", "Suspicious Activity"] : ["Suspicious", "Uncategorized"];
  if (bad && young) categories.push("Newly Registered Domain"); // same window the truth uses for attacker domains
  const tags = !bad ? [] : [
    ...(flags > 0 ? (a.role === "c2" ? ["c2"] : a.role === "exfil" ? ["exfil"] : a.role === "delivery" || a.role === "mail-sender" ? ["phishing"] : []) : []),
    ...(lookalike ? ["lookalike", "brand-impersonation"] : []),
    ...(ageDays <= 30 ? ["recently-registered"] : []),
    "privacy-protected-whois",
  ];
  const registrar = facts ? facts.registrar : bad ? pickOf(BAD_REGISTRARS, whoisKey, 3)
    : major || owned ? BRAND_REGISTRAR(domain)
    : quietSite ? pickOf([...BAD_REGISTRARS, ...GOOD_REGISTRARS], whoisKey, 3)
    : pickOf(GOOD_REGISTRARS, whoisKey, 3);
  const privacy = bad || quietSite || (!major && !owned && rnd(whoisKey, 53) < 0.5);
  const cloudflareNs = bad ? rnd(whoisKey, 54) < 0.45 : !major && !owned && rnd(whoisKey, 54) < 0.3;
  const ns1 = pickOf(CF_NS, whoisKey, 55);
  const nameServers = facts ? facts.ns : cloudflareNs
    ? [ns1, pickOf(CF_NS.filter(n => n !== ns1), domain, 56)].map(n => `${n}.ns.cloudflare.com`)
    : NAME_SERVERS[registrar] ?? [`ns1.${domain.split(".").slice(-2).join(".")}`, `ns2.${domain.split(".").slice(-2).join(".")}`];
  const registrant = facts ? facts.registrant : privacy ? (registrar === "NameCheap, Inc." ? "Withheld for Privacy ehf" : "REDACTED FOR PRIVACY")
    : REGISTRANT.find(([re]) => re.test(registeredDomain(domain)))?.[1] ?? "REDACTED FOR PRIVACY";
  const years = bad || quietSite ? 1 : Math.max(between(whoisKey, 57, 2, 10), Math.ceil((ageDays + 30) / 365));
  // The next anniversary after the lookup for a well-known domain (they renew years ahead; the day is what is stable).
  const expiryDate = facts ? `${Number(a.refDate.slice(0, 4)) + 1 + between(whoisKey, 62, 0, 2)}${facts.created.slice(4)}`
    : isoMinusDays(creationDate, -365 * Math.max(years, Math.ceil((ageDays + 1) / 365)));
  const updatedDate = isoMinusDays(a.refDate, Math.min(ageDays, between(whoisKey, 58, 0, bad ? 2 : 300)));
  // The certificate: a free 90-day certificate on fresh and long-tail sites, an organisation CA on the big ones.
  const freeCa = bad || quietSite || (!major && !owned && rnd(domain, 59) < 0.55);
  const issuer = freeCa ? pickOf(["Let's Encrypt R10", "Let's Encrypt R11", "Let's Encrypt E5", "ZeroSSL RSA Domain Secure Site CA", "Google Trust Services WE1"], domain, 60)
    : (MAJOR_CA.find(([re]) => re.test(domain))?.[1] ?? pickOf(["DigiCert Global G2 TLS RSA SHA256 2020 CA1", "GlobalSign Atlas R3 DV TLS CA 2025 Q1", "Sectigo RSA Domain Validation Secure Server CA"], domain, 60));
  const validFrom = isoMinusDays(a.refDate, Math.min(ageDays, freeCa ? between(domain, 61, 0, 60) : between(domain, 61, 20, 300)));
  const validTo = isoMinusDays(validFrom, freeCa ? -90 : -397);
  const verdict: DomainIntel["verdict"] = quietSite || (bad && flags === 0) ? "unknown" : a.verdict;
  return {
    domain, lookedUp, verdict, malicious: bad && flags > 0, detectionCount: flags, total: URL_TOTAL,
    registrar, creationDate, ageDays,
    whois: { updatedDate, expiryDate, registrant, nameServers },
    tls: { issuer, subject: `CN=${domain}`, validFrom, validTo },
    owned: owned || undefined,
    categories, tags, reputation,
    confidence: !bad || flags === 0 ? "none" : a.verdict === "suspicious" ? "low" : a.byAssociation ? "medium" : "high",
    source: a.source,
  };
}

/** One-line summary for compact surfaces (the EDR console's "Look up hash"). */
export function hashVerdictLabel(h: HashIntel): string {
  if (h.verdict === "clean" && h.detected > 0) return `Dual-use tool: ${h.detected} / ${h.total} engines label it RemoteAdmin / PUA${h.signer ? ` · signed ${h.signer.name}` : ""}`;
  if (h.verdict === "malicious") {
    const falcon = h.engines.find(e => e.name === "CrowdStrike Falcon" && e.detected)?.result;
    return `Malicious: ${h.detected} / ${h.total} engines${h.malwareFamily ? ` · ${h.malwareFamily}` : ""}${falcon ? ` · Falcon: ${falcon}` : ""}`;
  }
  if (h.verdict === "suspicious") {
    const why = h.tags.some(t => t === "pup" || t === "dual-use") ? "grayware / dual-use" : "no known family";
    return `Suspicious: ${h.detected} / ${h.total} engines (${why})`;
  }
  return `Clean: 0 / ${h.total} engines`;
}
