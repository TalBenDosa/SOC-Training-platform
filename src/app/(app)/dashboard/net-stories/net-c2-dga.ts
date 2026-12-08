/**
 * Round 9, network C2: a domain generation algorithm (DGA). One family, a Team Training variant and a single-player
 * twin that share the technique and nothing else (no person, no outside address, no domain). Authored on the NexaCorp
 * identity; instantiateStory re-homes people, hosts, subnet and domain per session.
 *
 *  family net-c2-dga
 *    team  a startup helper in a user's roaming profile walks a list of character-random names: the company's DNS server
 *          answers NXDOMAIN to twelve of them in about three minutes, then one name answers with an address, and the
 *          firewall and the EDR show the same helper opening TLS sessions to that address. A Sentinel scheduled analytic
 *          (the DNS Essentials "Excessive NXDOMAIN" template, threshold tuned by the SOC) raises the case on the client
 *          address. Look-alike: Chrome's intranet redirect probes on another desk, three random single-label names the
 *          resolver suffixes with the company's own domain, NXDOMAIN in the same record shape.
 *          Seen in: DNS server query/response log (Windows DNS Analytical 257 or Infoblox response log), firewall
 *          sessions, EDR process and network rows, Sentinel SecurityAlert.
 *    solo  a wordlist DGA (whole and broken dictionary words run together, the Gozi / Matsnu / Suppobox class) seen on the
 *          endpoint only: Sysmon Event 22 ties every failed lookup (QueryStatus 9003) to one unsigned process, one name
 *          resolves, Sysmon Event 3 and the firewall show the session. The DNS Essentials "Potential DGA" static
 *          threshold template (tuned) raises it. Look-alike: the browser resolving a CloudFront distribution name, a
 *          random-looking name that is ordinary.
 *
 * Effects only: the records the company's products write. No generator, no seed, no payload. Research, the brief and
 * the evidence ledger: docs/team-stories/round9/net-c2-dga/.
 */
import type { TelemetryEvent, Severity } from "@/lib/sim/types";
import { mdeProcess, mdeNetwork } from "@/lib/sim/emitters/mde";
import { sysmonProcess, sysmonDns, sysmonNetwork } from "@/lib/sim/emitters/sysmon";
import { panConnection } from "@/lib/sim/emitters/paloalto";
import { ipFor } from "@/lib/sim/fabric";
import type { AiStoryDef } from "../ai-stories/wave2";
import { CX, benign, sentinel, withIncident, makeSha256 } from "../ai-stories/wave4-shared";

const C2 = "Command and Control";
const at = (iso: string) => (sec: number) => new Date(Date.parse(iso) + sec * 1000).toISOString();

/** A workstation of the template company, with the address the fabric gives it. */
const desk = (user: string, host: string) => ({ user: `${user}@nexacorp.com`, bare: user, host, ip: ipFor(CX, host) });

/**
 * One query and its answer as the company's DNS server logs it, in the shape both DNS modules read (windows_dns renders
 * an Analytical 257 RESPONSE_SUCCESS with RCODE, infoblox a `responses` line). No dst_ip: the server is the company's own
 * resolver, derived per site by the module.
 */
function dnsAnswer(o: {
  id: string; ts: string; on: { host: string; ip: string }; query: string; rcode: "NXDOMAIN" | "NOERROR"; answer?: string;
  severity: Severity; description: string; mitre?: string; tactic?: string;
}): TelemetryEvent {
  return {
    id: o.id, ts: o.ts, source: "dns", vendor: "Microsoft DNS Server", event_type: "dns_query",
    hostname: o.on.host, src_ip: o.on.ip, severity: o.severity,
    ...(o.mitre ? { mitre_technique: o.mitre } : {}), ...(o.tactic ? { mitre_tactic: o.tactic } : {}),
    dns: { query: o.query, query_type: "A", rcode: o.rcode, ...(o.answer ? { response: o.answer } : {}) },
    description: o.description,
    raw: {
      "dns.question.name": o.query,
      "dns.question.type": "A",
      "dns.question.class": "IN",
      "dns.response_code": o.rcode,
      ...(o.answer ? { "dns.answers.data": o.answer, "dns.answers.ttl": "300", "dns.resolved_ip": o.answer } : {}),
      "source.ip": o.on.ip,
      "event.action": "dns-query",
      "event.outcome": o.rcode === "NOERROR" ? "success" : "failure",
    },
  };
}

/**
 * A Sentinel scheduled analytic from the DNS Essentials solution. AlertName is the rule's name (what the native module
 * writes as "Analytic Rule Name"); DisplayName is the rule's alertDisplayNameFormat with the client address filled in;
 * Techniques are the template's relevantTechniques, not our tag.
 */
function dnsEssentialsAlert(o: {
  id: string; ts: string; rule: string; display: string; detail: string; clientIp: string; startTime: string; endTime: string;
  queryPeriod: string; custom: Record<string, string | string[]>; description: string;
}): TelemetryEvent {
  const e = sentinel({
    id: o.id, ts: o.ts, alertName: o.rule, detail: o.detail, severity: "medium", eventType: "dns_query",
    srcIp: o.clientIp, startTime: o.startTime, endTime: o.endTime, mitre: "T1568.002", tactic: C2,
    entities: [{ "$id": "1", Type: "ip", Address: o.clientIp }], entity: o.clientIp,
    extendedProperties: { "Query Period": o.queryPeriod, ...o.custom }, description: o.description,
  });
  return { ...e, raw: { ...e.raw, DisplayName: o.display, Techniques: ["T1568", "T1008"], CompromisedEntity: o.clientIp } };
}

// ══════════════════════════════════════════════════════════════════════════════
// Team: character-random DGA seen by the company's DNS server
// ══════════════════════════════════════════════════════════════════════════════
function teamDnsBurst(): TelemetryEvent[] {
  const T = at("2026-11-18T08:40:00Z");
  const v = desk("d.cohen", "WS-HR-1182");
  const probe = desk("s.patel", "WS-ACC-4477");
  const helperPath = "C:\\Users\\d.cohen\\AppData\\Roaming\\PrintQueueAssist\\pqassist.exe";
  const helperPid = 7316;
  const c2 = "203.0.113.191";
  // The names the helper asked for, in order. Twelve had no answer; the thirteenth did.
  const tried = [
    "kvthqzmrplexwo.com", "ufzrbnqyhkdtsa.net", "pqmxwlrtgzvbye.org", "hjzkrwvnqtpxld.com", "oyxbtmqfzrkwen.net", "wdlqzpvtkhrmsx.com",
    "gnzxqrkvbtwplu.org", "tcmwyqhzrbxkfo.net", "zrqpkvxhmtnbwe.com", "lxkwzvqrhtpdgm.org", "bvqtrzyxkmhwla.com", "fqzmkxrwptvnhy.net",
  ];
  const live = "rkxwqvzmtbhpnl.com";
  // Seconds after the helper started at which each lookup was answered: irregular gaps of 9 to 22 seconds.
  const gaps = [21, 36, 49, 66, 80, 97, 111, 129, 142, 158, 171, 189];
  const start = 1500; // the helper starts 25 minutes after the probes, at the user's sign-in
  const nx = tried.map((q, i) => dnsAnswer({
    id: `r9dga_t${String(i + 3).padStart(2, "0")}`, ts: T(start + gaps[i]), on: v, query: q, rcode: "NXDOMAIN", severity: "informational",
    mitre: "T1568.002", tactic: C2, description: `${v.host} looked up ${q}; the DNS server answered NXDOMAIN`,
  }));
  const rows: TelemetryEvent[] = [
    // Look-alike: Chrome starting on another desk. Three random single-label names (7 to 15 letters), which the Windows
    // resolver suffixes with the primary DNS suffix, so the company's own zone answers NXDOMAIN to each.
    ...["qhtzmewr", "xbnokfadlvui", "pcjtrsgo"].map((label, i) => benign(dnsAnswer({
      id: `r9dga_tb${i + 1}`, ts: T(i * 0.4), on: probe, query: `${label}.nexacorp.com`, rcode: "NXDOMAIN", severity: "informational",
      description: `${probe.host} looked up ${label}.nexacorp.com; the DNS server answered NXDOMAIN`,
    }), "Chrome's intranet redirect detector: at browser start it asks for three random single-label names of 7 to 15 letters to see whether the network answers names that do not exist. The Windows resolver adds the company's primary DNS suffix, so the company's own zone answers NXDOMAIN. Three names at one instant, under the internal domain, and nothing is resolved or contacted afterwards.")),
    // The helper starts at sign-in, launched by Explorer from the user's roaming profile.
    mdeProcess({
      companyId: CX, id: "r9dga_t01", ts: T(start), host: v.host, srcIp: v.ip, user: v.user,
      processName: "pqassist.exe", processPath: helperPath, cmdline: `"${helperPath}" /background`, pid: helperPid,
      parentName: "explorer.exe", sha256: makeSha256("r9dga:pqassist"), signed: false, integrity: "Medium", severity: "low",
      description: `pqassist.exe started on ${v.host} from the user's AppData\\Roaming folder, parent explorer.exe, unsigned`,
    }),
    ...nx,
    dnsAnswer({
      id: "r9dga_t15", ts: T(start + 203), on: v, query: live, rcode: "NOERROR", answer: c2, severity: "informational",
      mitre: "T1568.002", tactic: C2, description: `${v.host} looked up ${live}; the DNS server answered ${c2}`,
    }),
    { ...mdeNetwork({
      companyId: CX, id: "r9dga_t16", ts: T(start + 204), host: v.host, srcIp: v.ip, user: v.user, remoteIp: c2, remotePort: 443,
      application: "tls", domain: live, initiatingProcess: "pqassist.exe", severity: "medium", mitre: "T1071.001", tactic: C2,
      description: `pqassist.exe on ${v.host} connected to ${c2}:443 (${live})`,
    }), process: { name: "pqassist.exe", pid: helperPid, path: helperPath, parent_name: "explorer.exe" } },
    panConnection({
      companyId: CX, id: "r9dga_t17", ts: T(start + 238), host: v.host, srcIp: v.ip, user: v.user, dstIp: c2, remotePort: 443,
      app: "ssl", action: "allow", end: true, bytesOut: 2214, bytesIn: 5873, elapsedSec: 34, severity: "low", mitre: "T1071.001", tactic: C2,
      description: `TLS session from ${v.host} to ${c2}:443 closed after 34 seconds, 2,214 bytes sent and 5,873 received`,
    }),
    panConnection({
      companyId: CX, id: "r9dga_t18", ts: T(start + 548), host: v.host, srcIp: v.ip, user: v.user, dstIp: c2, remotePort: 443,
      app: "ssl", action: "allow", end: true, bytesOut: 1906, bytesIn: 3120, elapsedSec: 31, severity: "low", mitre: "T1071.001", tactic: C2,
      description: `A second TLS session from ${v.host} to ${c2}:443 closed after 31 seconds`,
    }),
    dnsEssentialsAlert({
      id: "r9dga_t19", ts: T(start + 1440), clientIp: v.ip,
      rule: "Detect excessive NXDOMAIN DNS queries - Static threshold based (ASIM DNS Solution)",
      display: `[Static threshold] Excessive NXDOMAIN DNS Queries has been detected from client IP: '${v.ip}'`,
      detail: "Client is generating excessive amount of DNS queries for non-existent domains. This can be an indication of possible C2 communications.",
      startTime: T(start + gaps[0]), endTime: T(start + gaps[gaps.length - 1]), queryPeriod: "01:00:00",
      custom: { DNSQueries: tried, NXDOMAINthreshold: "10", NXDOMAINCount: String(tried.length) },
      description: `Sentinel analytic: ${tried.length} NXDOMAIN answers to ${v.ip} within one 15-minute bin, above the tuned threshold of 10`,
    }),
  ];
  return withIncident(rows, "inc:net-c2-dga-team");
}

// ══════════════════════════════════════════════════════════════════════════════
// Solo: wordlist DGA seen on the endpoint (Sysmon) and the firewall
// ══════════════════════════════════════════════════════════════════════════════
const PROC_GUID = (n: string) => `{6f2c41a8-${n}-6749-a903-00000000b201}`;

function soloWordlistSysmon(): TelemetryEvent[] {
  const T = at("2026-11-24T13:02:00Z");
  const v = desk("a.kaplan", "WS-SALES-1876");
  const on = { companyId: CX, host: v.host, srcIp: v.ip, user: v.user };
  const appPath = "C:\\Users\\a.kaplan\\AppData\\Local\\Programs\\NoteSnap\\notesnap.exe";
  const appPid = 9452, appGuid = PROC_GUID("3d1e");
  const edgePath = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe";
  const edgePid = 6128, edgeGuid = PROC_GUID("2a07");
  const c2 = "198.51.100.85";
  const cdnName = "d2k7x9qm4fz1ab.cloudfront.net", cdnIp = "52.84.150.23";
  const tried = [
    "harborlanternquieti.com", "meadowsignalcarrie.net", "copperorchardwintel.com", "velvetriverhonestpa.org", "silentharvestmarbl.net",
    "amberfieldnorthwa.com", "gentlestonebridgef.org", "winterlockpaperhol.net", "brightmeadowcanva.com", "hollowpinecastler.org",
  ];
  const live = "northgardenquillet.net";
  const gaps = [14, 27, 43, 55, 70, 84, 99, 111, 126, 140];
  // Sysmon 22 for a name with no answer: QueryStatus 9003 (DNS_ERROR_RCODE_NAME_ERROR), QueryResults "-".
  const failed = (id: string, ts: string, q: string) => {
    const e = sysmonDns({ ...on, id, ts, processName: "notesnap.exe", processPath: appPath, pid: appPid, processGuid: appGuid, domain: q,
      severity: "low", mitre: "T1568.002", tactic: C2, description: `notesnap.exe on ${v.host} asked for ${q}; the lookup failed with status 9003 (name does not exist)` });
    const { "winlog.event_data.QueryResults": _r, "dns.resolved_ip": _ip, ...raw } = e.raw ?? {};
    return { ...e, dns: { query: q, query_type: "A", rcode: "NXDOMAIN" }, raw: { ...raw, "winlog.event_data.QueryStatus": "9003", "dns.response_code": "NXDOMAIN" } };
  };
  const rows: TelemetryEvent[] = [
    sysmonProcess({
      ...on, id: "r9dga_s01", ts: T(0), processName: "notesnap.exe", processPath: appPath, cmdline: `"${appPath}" --tray`, pid: appPid, processGuid: appGuid,
      parentName: "explorer.exe", parentPath: "C:\\Windows\\explorer.exe", sha256: makeSha256("r9dga:notesnap"), signed: false, integrity: "Medium", severity: "low",
      description: `notesnap.exe started on ${v.host} from the user's AppData\\Local\\Programs folder, parent explorer.exe`,
    }),
    // Look-alike: the browser fetching from a CloudFront distribution addressed by its assigned name.
    benign({ ...sysmonDns({ ...on, id: "r9dga_s02", ts: T(6), processName: "msedge.exe", processPath: edgePath, pid: edgePid, processGuid: edgeGuid,
      domain: cdnName, resolvedIp: cdnIp, severity: "low", description: `msedge.exe on ${v.host} resolved ${cdnName} to ${cdnIp}` }),
      dns: { query: cdnName, query_type: "A", rcode: "NOERROR", response: cdnIp } },
      "A CloudFront distribution's assigned domain name (d plus 13 random characters, cloudfront.net) looks generated but is how CloudFront names every distribution. The browser, signed and in Program Files, resolved it once and the answer is in Amazon's CloudFront range; no failed lookups come before it."),
    benign({ ...sysmonNetwork({ ...on, id: "r9dga_s03", ts: T(7), processName: "msedge.exe", processPath: edgePath, pid: edgePid, remoteIp: cdnIp, remotePort: 443,
      remoteHost: cdnName, severity: "low", description: `msedge.exe on ${v.host} connected to ${cdnIp}:443` }) },
      "The browser's session to the CloudFront address it had just resolved."),
    ...tried.map((q, i) => failed(`r9dga_s${String(i + 4).padStart(2, "0")}`, T(gaps[i]), q)),
    { ...sysmonDns({ ...on, id: "r9dga_s14", ts: T(152), processName: "notesnap.exe", processPath: appPath, pid: appPid, processGuid: appGuid, domain: live,
      resolvedIp: c2, severity: "low", mitre: "T1568.002", tactic: C2, description: `notesnap.exe on ${v.host} resolved ${live} to ${c2}` }),
      dns: { query: live, query_type: "A", rcode: "NOERROR", response: c2 } },
    sysmonNetwork({ ...on, id: "r9dga_s15", ts: T(153), processName: "notesnap.exe", processPath: appPath, pid: appPid, remoteIp: c2, remotePort: 443,
      remoteHost: live, severity: "low", mitre: "T1071.001", tactic: C2, description: `notesnap.exe on ${v.host} connected to ${c2}:443` }),
    panConnection({
      ...on, id: "r9dga_s16", ts: T(196), dstIp: c2, remotePort: 443, app: "ssl", action: "allow", end: true, bytesOut: 1748, bytesIn: 4410, elapsedSec: 42,
      severity: "low", mitre: "T1071.001", tactic: C2, description: `TLS session from ${v.host} to ${c2}:443 closed after 42 seconds`,
    }),
    dnsEssentialsAlert({
      id: "r9dga_s17", ts: T(2700), clientIp: v.ip,
      rule: "Potential DGA(Domain Generation Algorithm) detected via Repetitive Failures - Static threshold based (ASIM DNS Solution)",
      display: `[Static threshold] Potential DGA (Domain Generation Algorithm) originating from client IP: '${v.ip}' has been detected.`,
      detail: "Client has been identified with high NXDomain count which could be indicative of a DGA (cycling through possible C2 domains where most C2s are not live). This client is found to be communicating with multiple Domains which do not exist.",
      startTime: T(gaps[0]), endTime: T(gaps[gaps.length - 1]), queryPeriod: "10.00:00:00",
      custom: { DNSQueries: tried, DNSQueryThreshold: "8", DNSQueryCount: String(tried.length) },
      description: `Sentinel analytic: ${tried.length} distinct names with no answer for ${v.ip} in the lookup window, above the tuned threshold of 8`,
    }),
  ];
  // Sysmon 3 carries the acting process's ProcessGuid too (the emitter has no option for it).
  for (const e of rows) if (e.source === "sysmon" && e.raw?.["winlog.event_id"] === "3") {
    e.raw = { ...e.raw, "winlog.event_data.ProcessGuid": e.raw["winlog.event_data.Image"] === edgePath ? edgeGuid : appGuid };
  }
  return withIncident(rows, "inc:net-c2-dga-solo");
}

export const NET_C2_DGA_STORIES: AiStoryDef[] = [
  {
    id: "net-c2-dga-dns-burst", title: "DGA Call-Home: A Burst of Dead Names, Then One Answers", complexity: "core",
    companies: ["nexacorp", "medcore"], family: "net-c2-dga", mode: "team", events: teamDnsBurst(),
  },
  {
    id: "net-c2-dga-wordlist-sysmon", title: "Wordlist DGA: Dictionary-Word Domains from a Tray App", complexity: "core",
    companies: ["nexacorp", "globallogis"], family: "net-c2-dga", mode: "solo", events: soloWordlistSysmon(),
  },
];
