/**
 * The multi-vendor reputation block of a threat-intel lookup (2026-12-01, Tal's live-training report: an
 * IP lookup showed an abuse card with "0 reports" and nothing else, and no vendor score at all).
 *
 * A real analyst reads two kinds of answer side by side: a multi-engine scan ("4 / 94 security vendors
 * flagged this as malicious", which engines and with what label, a community score, when it was last
 * analysed) and an abuse database (abuse confidence, reports). This module builds the first; iocIntel.ts
 * keeps the second and derives it from the same tier, so the two never disagree (a 0 / 94 address never
 * carries an 87% abuse score).
 *
 * Everything is seeded by the IOC value (same lookup, same answer) and by a tier that iocIntel.ts derives
 * from what the analyst's logs and the feed could know. The tier is never shipped: only the counts, the
 * engine rows and the dates are. Fresh attacker infrastructure is flagged by few engines (rarely none),
 * known bad infrastructure by more, benign SaaS by none, and a small share of ordinary benign addresses
 * by one or two noisy engines, as on a real lookup. Engine names are data, not a vendor's look.
 */

export type RepKind = "ip" | "domain" | "hash";
/** How the feed would see the value. Internal to the intel builders; never sent to the browser. */
export type RepTier =
  | "major"      // big SaaS / CDN / cloud provider: 0 flags, high community score
  | "benign"     // ordinary benign party: mostly 0, a small share with 1-2 false-positive flags
  | "quiet"      // long-tail site nobody has scored: 0 flags, few engines even rated it
  | "fresh-mal"  // fresh attacker infrastructure: 1-6 flags, rarely 0
  | "fresh-sus"  // supporting infrastructure of an incident: 0-3, mostly "suspicious"
  | "sus"        // a weak vendor signal on the record
  | "bad"        // known bad (authored reputation, a vendor category on the record): 8-25
  | "scanner"    // internet background noise: a mass scanner / brute-forcer, known bad everywhere, irrelevant here
  | "tor"        // a Tor exit relay
  | "dual-use";  // a file: a legitimate admin tool some engines flag as RemoteAdmin / PUA

/** One engine's answer, as the per-vendor table shows it. */
export type VendorCategory = "malicious" | "suspicious" | "phishing" | "malware" | "clean" | "unrated";
export interface VendorResult { engine: string; category: VendorCategory; result?: string }

export interface Reputation {
  /** Engines whose answer is malicious, phishing or malware. */
  malicious: number;
  suspicious: number;
  /** Engines that rated it clean. */
  harmless: number;
  /** Engines with no opinion (unrated). */
  undetected: number;
  total: number;
  /** Sum of the community's votes: negative is bad, 0 is nobody voted. */
  communityScore: number;
  /** YYYY-MM-DD the scanning service first saw it. */
  firstSeen: string;
  /** YYYY-MM-DD of the last analysis. */
  lastAnalysis: string;
  /** Flagging engines first, then a sample of the rest (the full table is `total` rows). */
  vendors: VendorResult[];
  tags: string[];
  /** Web-category answers of a few engines ("newly registered websites", "information technology"). */
  categories: { engine: string; label: string }[];
}

export const URL_TOTAL = 94;
export const FILE_TOTAL = 72;

// ─── Seeded randomness (independent of iocIntel's salts) ─────────────────────────

function fnv(s: string, seed: number): number {
  let h = seed >>> 0;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619) >>> 0; }
  return h >>> 0;
}
export function rrnd(value: string, i: number): number {
  let h = fnv(`rep:${value}#${i}`, 0x811c9dc5);
  h ^= h >>> 16; h = Math.imul(h, 0x85ebca6b) >>> 0;
  h ^= h >>> 13; h = Math.imul(h, 0xc2b2ae35) >>> 0;
  h ^= h >>> 16;
  return (h >>> 0) / 4294967296;
}
export function rbetween(value: string, i: number, lo: number, hi: number): number {
  return lo + Math.floor(rrnd(value, i) * (hi - lo + 1));
}
export function rpick<T>(arr: readonly T[], value: string, i: number): T {
  return arr[Math.floor(rrnd(value, i) * arr.length) % arr.length];
}
/** A seeded order of `arr` (Fisher-Yates on the value's stream). */
function seededOrder<T>(arr: readonly T[], value: string, salt: number): T[] {
  const out = [...arr];
  for (let i = out.length - 1; i > 0; i--) {
    const j = Math.floor(rrnd(value, salt + i) * (i + 1));
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
}

export function isoMinus(day: string, days: number): string {
  const base = Date.parse(`${day}T00:00:00Z`);
  const ms = Number.isNaN(base) ? Date.parse("2026-09-01T00:00:00Z") : base;
  return new Date(ms - days * 86_400_000).toISOString().slice(0, 10);
}

// ─── Engines (names are data) ────────────────────────────────────────────────────

/** URL / domain / IP scanners, roughly in the order they tend to catch known bad infrastructure. */
const STRONG_URL_ENGINES = [
  "Fortinet", "Kaspersky", "BitDefender", "Sophos", "ESET", "G-Data", "Webroot", "Forcepoint ThreatSeeker",
  "Netcraft", "CyRadar", "Emsisoft", "Lionic", "Certego", "Dr.Web", "Avira", "Trustwave", "Juniper Networks",
  "ArcSight Threat Intelligence", "Xcitium Verdict Cloud", "Heimdal Security", "VIPRE", "Antiy-AVL",
  "Cyble", "Lumu", "Mimecast", "ESTsecurity", "MalwareURL", "AlienVault",
] as const;
const IP_LIST_ENGINES = ["CINS Army", "GreenSnow", "IPsum", "Criminal IP", "Abusix", "BlockList", "EmergingThreats", "ThreatHive", "Snort IP sample list", "StopForumSpam"] as const;
const DOMAIN_LIST_ENGINES = ["URLhaus", "PhishTank", "OpenPhish", "Phishing Database", "Spamhaus", "Google Safebrowsing", "Sucuri SiteCheck", "Quttera", "Yandex Safebrowsing"] as const;
/** Engines that pick up new infrastructure early (and, for the same reason, raise most false positives). */
const EARLY_ENGINES = ["alphaMountain.ai", "CRDF", "Criminal IP", "Seclookup", "Gridinsoft", "SOCRadar", "Bfore.Ai PreCrime", "Trustwave", "Lionic", "Webroot"] as const;
const FP_ENGINES = ["CRDF", "Criminal IP", "alphaMountain.ai", "Seclookup", "Gridinsoft", "SOCRadar", "Bfore.Ai PreCrime", "Quttera"] as const;
/** Engines that rate a well-known site clean (shown under the flagged rows). */
const RATER_ENGINES = ["Forcepoint ThreatSeeker", "Sophos", "BitDefender", "Kaspersky", "Fortinet", "ESET", "Netcraft", "Webroot", "Google Safebrowsing", "Emsisoft"] as const;

const unique = <T,>(xs: readonly T[]) => [...new Set(xs)];

function enginePool(kind: "ip" | "domain", early: boolean): string[] {
  const listed = kind === "ip" ? IP_LIST_ENGINES : DOMAIN_LIST_ENGINES;
  return unique(early ? [...EARLY_ENGINES, ...STRONG_URL_ENGINES, ...listed] : [...STRONG_URL_ENGINES, ...listed, ...EARLY_ENGINES]);
}

/** What a flagging engine calls it. Phishing only for a value whose own evidence is phishing. */
function flagLabel(value: string, i: number, role: string | undefined, kind: "ip" | "domain"): VendorCategory {
  const r = rrnd(value, 300 + i);
  if (role === "delivery" || role === "mail-sender") return kind === "domain" ? (r < 0.6 ? "phishing" : r < 0.9 ? "malicious" : "malware") : (r < 0.7 ? "malicious" : "malware");
  if (role === "c2" || role === "payload" || role === "dga" || role === "exfil" || role === "dns-tunnel") return r < 0.55 ? "malicious" : "malware";
  return r < 0.85 ? "malicious" : "malware";
}

/** Flag counts per tier: [malicious, suspicious]. */
function counts(value: string, tier: RepTier): [number, number] {
  switch (tier) {
    case "major":
    case "quiet":
      return [0, 0];
    case "benign": {
      // A small, realistic share of ordinary benign addresses carry one or two noisy flags.
      if (rrnd(value, 201) >= 0.07) return [0, 0];
      const n = rrnd(value, 202) < 0.7 ? 1 : 2;
      const sus = rrnd(value, 203) < 0.4 ? 1 : 0;
      return [n - Math.min(sus, n), Math.min(sus, n)];
    }
    case "fresh-mal": {
      if (rrnd(value, 204) < 0.06) return [0, 0];             // rare: nobody has scored it yet
      const n = 1 + Math.min(5, Math.floor(Math.pow(rrnd(value, 205), 1.5) * 6));   // 1-6, mostly low
      const sus = n >= 2 && rrnd(value, 206) < 0.5 ? 1 : 0;
      return [n - sus, sus];
    }
    case "fresh-sus": {
      if (rrnd(value, 207) < 0.25) return [0, 0];
      const n = rbetween(value, 208, 1, 3);
      const mal = rrnd(value, 209) < 0.35 ? 1 : 0;
      return [mal, n - mal];
    }
    case "sus":
      return [rbetween(value, 210, 1, 3), rbetween(value, 211, 1, 3)];
    case "bad":
      return [rbetween(value, 212, 8, 25), rbetween(value, 213, 1, 4)];
    case "tor":
      return [rbetween(value, 214, 9, 16), rbetween(value, 215, 2, 5)];
    case "scanner":
      return [rbetween(value, 216, 5, 12), rbetween(value, 217, 0, 3)];
    case "dual-use":
      return [rbetween(value, 218, 3, 9), 0];
  }
}

const BENIGN_WEB_CATEGORIES = ["information technology", "business and economy", "computersandsoftware", "content delivery networks", "web-based email", "collaboration - office"] as const;

/**
 * The reputation block of an IP address or a domain.
 * `firstSeenDays`: how long before `refDate` the scanning service first saw it.
 */
export function urlReputation(kind: "ip" | "domain", value: string, tier: RepTier, opts: { role?: string; refDate: string; ageDays?: number }): Reputation {
  const [mal, sus] = counts(value, tier);
  const fresh = tier === "fresh-mal" || tier === "fresh-sus";
  const pool = tier === "benign" ? [...FP_ENGINES] : enginePool(kind, fresh || tier === "sus");
  const order = seededOrder(pool, value, 400);
  // Known infrastructure: the strongest engines first, in a seeded but stable order.
  const flagged = (tier === "bad" || tier === "tor" || tier === "scanner")
    ? [...seededOrder(pool.slice(0, 14), value, 450), ...seededOrder(pool.slice(14), value, 480)]
    : order;
  const vendors: VendorResult[] = [];
  for (let i = 0; i < mal; i++) vendors.push({ engine: flagged[i], category: tier === "benign" || tier === "scanner" ? "malicious" : flagLabel(value, i, opts.role, kind) });
  for (let i = 0; i < sus; i++) vendors.push({ engine: flagged[mal + i], category: "suspicious" });
  const used = new Set(vendors.map(v => v.engine));
  // The rest of the table: clean for a site the engines know, unrated for a young or quiet one.
  const rest = seededOrder(unique([...RATER_ENGINES, ...STRONG_URL_ENGINES]).filter(e => !used.has(e)), value, 500).slice(0, 6);
  const youngOrQuiet = tier === "quiet" || fresh || (opts.ageDays !== undefined && opts.ageDays <= 45);
  for (const [i, e] of rest.entries()) vendors.push({ engine: e, category: youngOrQuiet && rrnd(value, 520 + i) < 0.5 ? "unrated" : "clean" });

  const harmless = tier === "major" ? rbetween(value, 230, 62, 68)
    : tier === "quiet" ? rbetween(value, 231, 52, 58)
    : fresh ? rbetween(value, 232, 54, 60)
    : rbetween(value, 233, 58, 66) - mal - sus;
  const h = Math.max(0, Math.min(URL_TOTAL - mal - sus, harmless));
  const undetected = URL_TOTAL - mal - sus - h;

  const communityScore = tier === "major" ? rbetween(value, 240, 18, 160)
    : tier === "benign" ? (mal + sus > 0 ? (rrnd(value, 241) < 0.5 ? 0 : -1) : rrnd(value, 242) < 0.7 ? 0 : rbetween(value, 243, 1, 4))
    : tier === "quiet" ? 0
    : fresh ? (rrnd(value, 244) < 0.6 ? 0 : -rbetween(value, 245, 1, 3))
    : tier === "sus" ? -rbetween(value, 246, 1, 6)
    : tier === "scanner" ? -rbetween(value, 248, 2, 30)
    : -rbetween(value, 247, 8, 60);

  // CODE-202: first sightings overlap. Benign values are often new to the service too (a new CDN edge, a new
  // SaaS host, a re-assigned cloud address); some attacker infrastructure is older (a reused VPS, a kit
  // seen before). Youth stays a clue, never a perfect one.
  const recent = rrnd(value, 259);
  const firstSeenDays = tier === "major" ? (kind === "ip" && recent < 0.3 ? rbetween(value, 260, 0, 6) : rbetween(value, 250, 30, 4200))
    : tier === "benign" ? (recent < 0.3 ? rbetween(value, 261, 0, 6) : rbetween(value, 251, 7, 2400))
    : tier === "quiet" ? Math.max(0, Math.min(opts.ageDays ?? 400, recent < 0.4 ? rbetween(value, 262, 0, 6) : rbetween(value, 252, 7, 600)))
    : fresh ? (recent < 0.4 ? rbetween(value, 263, 4, 400) : rbetween(value, 253, 0, 3))
    : tier === "sus" ? rbetween(value, 254, 0, 120)
    : tier === "scanner" ? (recent < 0.3 ? rbetween(value, 264, 0, 6) : rbetween(value, 258, 7, 900))
    : rbetween(value, 255, 0, 400);
  const firstSeen = isoMinus(opts.refDate, opts.ageDays !== undefined && kind === "domain" ? Math.min(firstSeenDays, opts.ageDays) : firstSeenDays);
  // Never analysed before it was first seen (CODE-105).
  const analysed = isoMinus(opts.refDate, rrnd(value, 265) < 0.35 ? 0 : rbetween(value, 256, 0, 20));
  const lastAnalysis = analysed < firstSeen ? firstSeen : analysed;
  // A scanner's flags are plain "malicious" (no phishing / malware label: it is a prober, not a host of content).

  const tags: string[] = tier === "tor" ? ["tor", "anonymizer"] : tier === "scanner" ? ["scanner"] : [];
  const categories: { engine: string; label: string }[] = [];
  if (kind === "domain") {
    if (tier === "major") {
      const c = rpick(BENIGN_WEB_CATEGORIES, value, 260);
      categories.push({ engine: "Forcepoint ThreatSeeker", label: c }, { engine: "Sophos", label: "information technology" }, { engine: "BitDefender", label: "computersandsoftware" });
    } else if (tier === "benign") {
      categories.push({ engine: "Forcepoint ThreatSeeker", label: rpick(["business and economy", "information technology", "shopping", "news and media"], value, 261) });
    } else if (opts.ageDays !== undefined && opts.ageDays <= 45) {
      categories.push({ engine: "Forcepoint ThreatSeeker", label: "newly registered websites" });
      if (mal > 0) categories.push({ engine: "Sophos", label: rpick(["phishing and fraud", "spyware and malware", "uncategorized"], value, 262) });
    } else {
      categories.push({ engine: "Forcepoint ThreatSeeker", label: mal >= 3 ? "malicious web sites" : "uncategorized" });
    }
  }
  return { malicious: mal, suspicious: sus, harmless: h, undetected, total: URL_TOTAL, communityScore, firstSeen, lastAnalysis, vendors, tags, categories };
}

// ─── Files ───────────────────────────────────────────────────────────────────────

/** AV engines besides the twelve iocIntel names on every file lookup. */
export const EXTRA_AV_ENGINES = [
  "Avira", "AhnLab-V3", "Arcabit", "Cynet", "DeepInstinct", "Elastic", "Emsisoft", "WithSecure", "Fortinet", "GData",
  "Google", "Ikarus", "K7AntiVirus", "Lionic", "MaxSecure", "Panda", "Rising", "Skyhigh (SWG)", "Tencent", "Varist",
  "VIPRE", "Zillya", "ZoneAlarm by Check Point", "Xcitium", "Alibaba", "ALYac", "Antiy-AVL", "ClamAV", "Cylance",
  "DrWeb", "Gridinsoft", "Jiangmin", "Kingsoft", "Trellix ENS", "Webroot", "Zoner",
] as const;

export function extraAvResult(engine: string, label: string, kind: "malware" | "tool" | "grayware", value: string, i: number): string {
  const n = rbetween(value, 600 + i, 100, 99999);
  const x = String.fromCharCode(65 + (n % 26));
  if (kind === "grayware") return engine === "Elastic" ? "malicious (moderate confidence)" : `PUA.Win64.${label}.${x}`;
  switch (engine) {
    case "Avira": return kind === "tool" ? `SPR/Tool.${label}.${x}` : `TR/Agent.${n}`;
    case "Fortinet": return kind === "tool" ? `Riskware/${label}` : `W64/Agent.${x}${x}!tr`;
    case "GData": return kind === "tool" ? `Win64.Riskware.${label}.${x}` : `Win64.Trojan.Agent.${x}`;
    case "Ikarus": return kind === "tool" ? `HackTool.Win64.${label}` : "Trojan.Win64.Agent";
    case "ClamAV": return `Win.${kind === "tool" ? "Tool" : "Malware"}.${label}-${n}-0`;
    case "Elastic": return "malicious (high confidence)";
    case "DeepInstinct": return "MALICIOUS";
    case "Cynet": return "Malicious (score: 100)";
    case "Google": return "Detected";
    case "Panda": return kind === "tool" ? "HackingTool/Generic" : "Trj/Chgt.AD";
    case "Alibaba": return `${kind === "tool" ? "HackTool" : "Trojan"}:Win64/${label}.${n % 100}`;
    case "Cylance": return "Unsafe";
    case "DrWeb": return kind === "tool" ? `Tool.${label}.${n % 900}` : `Trojan.Siggen${n % 30}.${n}`;
    case "AhnLab-V3": return `${kind === "tool" ? "HackTool" : "Trojan"}/Win.${label}.C${n}`;
    case "Skyhigh (SWG)": return kind === "tool" ? `${label}!${value.slice(0, 8).toUpperCase()}` : "BehavesLike.Win64.Generic.vh";
    default: return `${kind === "tool" ? "HackTool" : "Trojan"}.Win64.${label}.${x}${n % 10}`;
  }
}

export { seededOrder };
