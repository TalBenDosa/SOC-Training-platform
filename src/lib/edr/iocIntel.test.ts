import { describe, it, expect } from "vitest";
import {
  buildIocTruth, assessIoc, hashIntel, ipIntel, domainIntel, extractIocs, iocDigest, normalizeIoc,
  hashVerdictLabel, isSha256Field,
} from "./iocIntel";
import { MALWARE_HASHES } from "@/lib/sim/hashDatabase";
import type { IOC, TelemetryEvent } from "@/lib/sim/types";
import { buildMultiHostIntrusionScenario } from "@/lib/sim/scenario-packs/multiHostIntrusion";
import { buildBackupFalsePositiveScenario } from "@/lib/sim/scenario-packs/backupFalsePositive";
import { isConclusionRawKey } from "@/lib/scenarios/withheld";
import { realOwnerOf } from "./ipOwners";
import { urlReputation } from "./iocReputation";

// What the scenario page actually ships to the browser (F-02 projection): no analyst
// description, no MITRE mapping, no expected verdict. The drawer must still be right.
const clientProjection = (events: TelemetryEvent[]): TelemetryEvent[] => events.map(e => {
  const raw: Record<string, unknown> = { ...(e.raw ?? {}) };
  for (const k of Object.keys(raw)) if (isConclusionRawKey(k)) delete raw[k];
  return { ...e, description: undefined, mitre_technique: undefined, mitre_tactic: undefined, expected_verdict: undefined, fp_explanation: undefined, raw };
});

const mhi = buildMultiHostIntrusionScenario();
const truth = buildIocTruth(mhi);
const client = clientProjection(mhi.events);
const maliciousIocs = mhi.iocs.filter(i => i.reputation === "malicious" && ["ip", "domain", "sha256"].includes(i.type));
const typeOf = (t: string) => (t === "sha256" ? "hash" : t === "ip" ? "ip" : "domain") as "hash" | "ip" | "domain";
/** Every client event carrying this IOC value — the surfaces a student can open it from. */
const eventsWith = (type: "hash" | "ip" | "domain", value: string) =>
  client.filter(e => extractIocs(e).some(i => i.type === type && i.value === normalizeIoc(type, value)));

describe("IOC truth — attacker IOCs enrich from the scenario's truth (#2)", () => {
  it("the scenario declares malicious IOCs that actually appear in its logs", () => {
    expect(maliciousIocs.length).toBeGreaterThanOrEqual(4);
    for (const i of maliciousIocs) expect(eventsWith(typeOf(i.type), i.value).length, i.value).toBeGreaterThan(0);
  });

  it("every malicious IOC resolves malicious on every event it appears in — even with descriptions/MITRE stripped", () => {
    for (const i of maliciousIocs) {
      const type = typeOf(i.type);
      for (const ev of eventsWith(type, i.value)) {
        const v = type === "hash" ? hashIntel(i.value, { event: ev, truth }).verdict
          : type === "ip" ? ipIntel(i.value, { event: ev, truth }).verdict
          : domainIntel(i.value, { event: ev, truth }).verdict;
        expect(v, `${i.value} via ${ev.id}`).toBe("malicious");
      }
    }
  });

  it("attacker IPs read as hosting/VPS infrastructure with abuse reports — never 'Comcast residential'", () => {
    for (const i of maliciousIocs.filter(x => x.type === "ip")) {
      const ip = ipIntel(i.value, { event: eventsWith("ip", i.value)[0], truth });
      expect(ip.abusive).toBe(true);
      expect(ip.usageType).toMatch(/Data Center|Hosting/);
      expect(ip.isp).not.toMatch(/Comcast|Telekom|Orange|British Tele/);
      expect(ip.asn).toMatch(/^AS\d+/);
      expect(ip.totalReports).toBeGreaterThan(0);
      expect(ip.confidence).toBeGreaterThanOrEqual(75);
    }
  });

  it("attacker domains are recently registered with vendor detections, anchored before the case date", () => {
    for (const i of maliciousIocs.filter(x => x.type === "domain")) {
      const d = domainIntel(i.value, { event: eventsWith("domain", i.value)[0], truth });
      expect(d.detectionCount).toBeGreaterThan(0);
      // Young (newly registered), or an aged domain bought for the operation (CODE-202): never in between.
      if (d.ageDays <= 45) expect(d.categories).toContain("Newly Registered Domain");
      else expect(d.ageDays).toBeGreaterThanOrEqual(200);
      // registered BEFORE the scenario used it
      expect(d.creationDate! < mhi.events[mhi.events.length - 1].ts.slice(0, 10)).toBe(true);
    }
  });

  it("a malicious hash is flagged by the host's own EDR engine — no 'Falcon: no detection'", () => {
    for (const i of maliciousIocs.filter(x => x.type === "sha256")) {
      const h = hashIntel(i.value, { event: eventsWith("hash", i.value)[0], truth });
      expect(h.engines.find(e => e.name === "CrowdStrike Falcon")?.detected).toBe(true);
      expect(h.detected).toBeGreaterThanOrEqual(6);
    }
  });

  it("the delivery (lookalike) domain seen only in low-severity telemetry of the attack incident is not clean", () => {
    // the invoice fetch from the lookalike portal (a .docm URL in the attack incident)
    const dl = client.find(e => /\.docm/i.test(e.network?.url ?? "") && !!e.incident_id);
    expect(dl).toBeDefined();
    const dom = extractIocs(dl!).find(i => i.type === "domain")!.value;
    expect(["malicious", "suspicious"]).toContain(domainIntel(dom, { event: dl!, truth }).verdict);
  });

  it("internal addresses are 'internal', not clean public space", () => {
    const internal = client.find(e => e.src_ip?.startsWith("10."))!;
    const ip = ipIntel(internal.src_ip!, { event: internal, truth });
    expect(ip.verdict).toBe("internal");
    expect(ip.abusive).toBe(false);
  });

  it("truth keys are digests — the page source is not a readable list of malicious IOCs", () => {
    const json = JSON.stringify(truth);
    for (const i of maliciousIocs) expect(json.includes(i.value)).toBe(false);
    expect(Object.keys(truth.entries).every(k => /^[0-9a-f]{16}$/.test(k))).toBe(true);
  });
});

describe("IOC enrichment is deterministic — same IOC, same answer everywhere (#2 / #25)", () => {
  it("every surface an IOC appears on returns identical intel", () => {
    for (const i of maliciousIocs) {
      const type = typeOf(i.type);
      const evs = eventsWith(type, i.value);
      const run = (ev: TelemetryEvent) => type === "hash" ? { ...hashIntel(i.value, { event: ev, truth }), fileName: undefined, originalFileName: undefined, malwareName: undefined, fileType: undefined }
        : type === "ip" ? ipIntel(i.value, { event: ev, truth }) : domainIntel(i.value, { event: ev, truth });
      const first = run(evs[0]);
      for (const ev of evs.slice(1)) expect(run(ev), `${i.value} via ${ev.id}`).toEqual(first);
    }
  });

  it("a URL lookup and a domain lookup give the same verdict and the same WHOIS date", () => {
    const url = "https://cdn-sync-eu.net/api/v2/heartbeat";
    const a = domainIntel(url, { truth });
    const b = domainIntel("cdn-sync-eu.net", { truth });
    const c = domainIntel("cdn-sync-eu.net/api/v2/heartbeat", { truth });   // PAN url.full has no scheme
    expect(a.domain).toBe("cdn-sync-eu.net");
    expect(a.lookedUp).toBe(url);
    for (const x of [a, c]) {
      expect(x.verdict).toBe(b.verdict);
      expect(x.creationDate).toBe(b.creationDate);
      expect(x.registrar).toBe(b.registrar);
      expect(x.detectionCount).toBe(b.detectionCount);
    }
  });

  it("the same value always digests the same, case/URL-insensitively", () => {
    expect(iocDigest("domain", "HTTPS://Cdn-Sync-EU.net/x")).toBe(iocDigest("domain", "cdn-sync-eu.net"));
    expect(iocDigest("hash", "AB".repeat(32))).toBe(iocDigest("hash", "ab".repeat(32)));
  });

  it("repeated lookups are stable", () => {
    expect(ipIntel("45.137.101.22", { truth })).toEqual(ipIntel("45.137.101.22", { truth }));
    expect(hashIntel("c".repeat(64))).toEqual(hashIntel("c".repeat(64)));
  });
});

describe("benign-control scenarios stay clean", () => {
  it("a false-positive scenario condemns nothing by association", () => {
    const fp = buildBackupFalsePositiveScenario();
    const t = buildIocTruth(fp);
    expect(Object.values(t.entries).some(e => e.v === "malicious" || e.v === "suspicious")).toBe(false);
    // the signed vendor agent whose behaviour tripped the alert: clean reputation
    const agent = fp.iocs.find(i => i.type === "sha256" && i.reputation === "clean");
    if (agent) expect(hashIntel(agent.value, { truth: t }).verdict).toBe("clean");
  });
});

describe("IOC truth agrees with every scenario's authored reputation table", () => {
  it("malicious/suspicious IOCs never resolve clean; clean ones never resolve malicious", async () => {
    const { SCENARIOS } = await import("@/lib/sim/scenarios");
    const problems: string[] = [];
    for (const s of SCENARIOS as ReadonlyArray<{ slug: string; build: () => { events: TelemetryEvent[]; iocs: IOC[] } }>) {
      const b = s.build();
      const t = buildIocTruth(b);
      for (const i of b.iocs ?? []) {
        if (!["ip", "domain", "url", "sha256"].includes(i.type) || !i.reputation || i.reputation === "unknown") continue;
        const type = i.type === "sha256" ? "hash" : i.type === "ip" ? "ip" : "domain";
        const v = assessIoc(type, i.value, { truth: t }).verdict;
        const dbClean = type === "hash" && assessIoc("hash", i.value).source === "hashdb";
        if ((i.reputation === "malicious" || i.reputation === "suspicious") && (v === "clean") && !dbClean) problems.push(`${s.slug}: ${i.value} authored ${i.reputation} → ${v}`);
        if (i.reputation === "clean" && v === "malicious" && !dbClean) problems.push(`${s.slug}: ${i.value} authored clean → ${v}`);
      }
    }
    expect(problems, problems.join("\n")).toEqual([]);
  });
});

describe("fallbacks without a truth table", () => {
  it("a real MalwareBazaar sample from hashDatabase is malicious wherever it is looked up", () => {
    const h = MALWARE_HASHES[0];
    expect(assessIoc("hash", h.sha256).verdict).toBe("malicious");
    expect(hashIntel(h.sha256).malwareFamily).toBe(h.family);
  });

  it("a live-feed true-positive event's IOCs are malicious (the feed carries expected_verdict)", () => {
    const ev = { id: "x", ts: "2026-09-01T10:00:00Z", source: "firewall", event_type: "net_connection",
      src_ip: "10.1.1.5", dst_ip: "203.0.113.77", expected_verdict: "tp", mitre_tactic: "Command and Control", raw: {} } as TelemetryEvent;
    expect(assessIoc("ip", "203.0.113.77", { event: ev }).verdict).toBe("malicious");
    // What the lookup shows: no label from the event's ATT&CK tactic (TOOL-005), and an address bad
    // only by association reads as few reports or none at all.
    const ip = ipIntel("203.0.113.77", { event: ev });
    expect(["malicious", "unknown"]).toContain(ip.verdict);
    expect(ip.categories).not.toContain("Malware C2");
    if (ip.verdict === "malicious") expect(ip.confidenceLabel).toBe("medium");
  });

  it("an unsigned binary the incident flagged, with no TI record, reads suspicious (not malicious) in the EDR console AND the drawer", () => {
    const sha = "d".repeat(64);
    const ev = { id: "y", ts: "2026-09-01T10:00:00Z", source: "edr", event_type: "process_create", severity: "high",
      process: { pid: 7720, name: "svc.exe", hash: { sha256: sha } }, raw: { "process.code_signature.exists": false, "process.code_signature.trusted": false } } as TelemetryEvent;
    expect(hashIntel(sha, { event: ev }).verdict).toBe("suspicious");
    const flagged = hashIntel(sha, { process: { signed: false, flagged: true } });
    expect(flagged.verdict).toBe("suspicious");
    expect(flagged.malwareFamily).toBeUndefined();
    expect(flagged.tags).toEqual([]);
    expect(hashVerdictLabel(flagged)).toMatch(/^Suspicious: \d+ \/ 72 engines \(no known family\)$/);
    // The TI data convicts: a named family on the event, or the case's ground truth.
    expect(hashIntel(sha, { event: { ...ev, raw: { ...ev.raw, "malware.family": "CobaltStrike" } } as TelemetryEvent }).verdict).toBe("malicious");
    expect(hashIntel(sha, { event: { ...ev, expected_verdict: "tp" } as TelemetryEvent }).verdict).toBe("malicious");
  });

  it("Check-Hash button recognizes the vendor hash fields (incl. Falcon SHA256String)", () => {
    const h = "e".repeat(64);
    for (const k of ["file.hash.sha256", "crowdstrike.SHA256HashData", "crowdstrike.SHA256String", "SHA256", "Hashes"]) expect(isSha256Field(k, h)).toBe(true);
  });
});

describe("the multi-engine scan agrees with the rest of the lookup (2026-12-01)", () => {
  it("authored attacker addresses and domains are flagged by many engines, and their abuse record agrees", () => {
    for (const i of maliciousIocs.filter(x => x.type === "ip")) {
      const ip = ipIntel(i.value, { event: eventsWith("ip", i.value)[0], truth });
      expect(ip.reputation!.malicious).toBeGreaterThanOrEqual(8);
      expect(ip.reputation!.malicious).toBeLessThanOrEqual(25);
      expect(ip.reputation!.communityScore).toBeLessThan(0);
      expect(ip.network).toMatch(/\/\d+$/);
    }
    for (const i of maliciousIocs.filter(x => x.type === "domain")) {
      const d = domainIntel(i.value, { event: eventsWith("domain", i.value)[0], truth });
      expect(d.reputation!.malicious).toBeGreaterThanOrEqual(8);
      expect(d.whois!.registrant).toMatch(/PRIVACY|Privacy/);
      expect(d.tls!.validFrom >= d.creationDate!).toBe(true);
    }
  });

  it("a file's scan contains the twelve named engines, and the EDR's own engine flags a malicious file", () => {
    for (const i of maliciousIocs.filter(x => x.type === "sha256")) {
      const h = hashIntel(i.value, { event: eventsWith("hash", i.value)[0], truth });
      const rep = h.reputation;
      expect(rep.total).toBe(72);
      expect(h.detected).toBe(rep.malicious + rep.suspicious);
      expect(rep.malicious + rep.suspicious + rep.harmless + rep.undetected).toBeLessThanOrEqual(rep.total);
      for (const e of h.engines.filter(x => x.detected)) expect(rep.vendors.find(v => v.engine === e.name)?.result).toBe(e.result);
      expect(rep.vendors.find(v => v.engine === "CrowdStrike Falcon")?.category).toBe("malicious");
    }
    const clean = hashIntel("a".repeat(64));
    expect(clean.reputation.malicious + clean.reputation.suspicious).toBe(0);
    expect(hashVerdictLabel(clean)).toBe("Clean: 0 / 72 engines");
  });
});

describe("what a value IS decides its reputation (PRO-101, PRO-102, PRO-103)", () => {
  it("an address that served api.github.com on an attack row is GitHub's, clean; 140.82.112.5 is GitHub AS36459", () => {
    const ev = { id: "g1", ts: "2026-11-09T10:00:00Z", source: "firewall", event_type: "http_request", severity: "high", expected_verdict: "tp",
      incident_id: "inc:x:1", src_ip: "10.1.2.3", dst_ip: "192.0.2.171", mitre_technique: "T1567", network: { url: "https://api.github.com/repos/x/y/contents/z.md", domain: "api.github.com" }, raw: {} } as unknown as TelemetryEvent;
    const t = buildIocTruth({ events: [ev] });
    expect(t.entries[iocDigest("ip", "192.0.2.171")]?.v).toBe("clean");
    for (const [ip, opts] of [["192.0.2.171", { event: ev, truth: t }], ["140.82.112.5", {}]] as const) {
      const i = ipIntel(ip, opts);
      expect(i.asn).toBe("AS36459");
      expect(i.isp).toBe("GitHub, Inc.");
      expect(i.reputation!.malicious + i.reputation!.suspicious).toBe(0);
      expect(i.totalReports).toBe(0);
    }
    expect(ipIntel("140.82.112.5").network).toBe("140.82.112.0/20");
  });

  it("a blocked inbound RDP probe is an internet scanner: reports, Brute-Force, several engines", () => {
    const ev = { id: "s1", ts: "2026-11-09T10:00:00Z", source: "firewall", event_type: "net_connection", src_ip: "198.51.100.112",
      dst_ip: "198.51.100.220", dst_port: 3389, raw: { action: "deny" } } as unknown as TelemetryEvent;
    const i = ipIntel("198.51.100.112", { event: ev });
    expect(i.confidence).toBeGreaterThanOrEqual(70);
    expect(i.totalReports).toBeGreaterThan(100);
    expect(i.categories).toContain("Brute-Force");
    expect(i.reputation!.malicious).toBeGreaterThanOrEqual(3);
    expect(i.usageType).toMatch(/Data Center|Hosting/);
  });

  it("github.com carries its real registration; PsExec is signed and labeled RemoteAdmin by some engines; msiexec is a Windows file", () => {
    const g = domainIntel("github.com");
    expect(g.registrar).toBe("MarkMonitor Inc.");
    expect(g.creationDate).toBe("2007-10-09");
    expect(domainIntel("https://github.com/nexacorp-oss/sdk-js/pull/219").creationDate).toBe("2007-10-09");
    const ps = { id: "p1", ts: "2026-11-09T10:00:00Z", source: "edr", event_type: "process_create", expected_verdict: "fp",
      process: { pid: 1, name: "psexec.exe", path: "C:\\Tools\\SysinternalsSuite\\psexec.exe", hash: { sha256: "7".repeat(64) } }, raw: {} } as unknown as TelemetryEvent;
    const h = hashIntel("7".repeat(64), { event: ps });
    expect(h.verdict).toBe("clean");
    expect(h.signer).toEqual({ name: "Microsoft Corporation", status: "Valid" });
    expect(h.detected).toBeGreaterThanOrEqual(2);
    expect(h.reputation.vendors.some(v => /RemoteAdmin/.test(v.result ?? ""))).toBe(true);
    expect(hashVerdictLabel(h)).toMatch(/^Dual-use tool: \d+ \/ 72 engines/);
    const msi = { id: "m1", ts: "2026-11-09T10:00:00Z", source: "edr", event_type: "process_create",
      process: { pid: 2, name: "msiexec.exe", path: "C:\\Windows\\System32\\msiexec.exe", hash: { sha256: "6".repeat(64) } }, raw: {} } as unknown as TelemetryEvent;
    const m = hashIntel("6".repeat(64), { event: msi });
    expect(m.signer?.name).toBe("Microsoft Windows");
    expect(m.prevalence.label).toBe("very high");
    expect(m.detected).toBe(0);
  });

  it("a clean wscript.exe signed Microsoft Corporation is a Windows file: seen for years, very common, rated by most engines (Tal 2026-12-06)", () => {
    const w = { id: "w1", ts: "2026-11-09T10:00:00Z", source: "edr", event_type: "process_create",
      process: { pid: 3, name: "wscript.exe", path: "C:\Windows\System32\wscript.exe", hash: { sha256: "5".repeat(64) } },
      raw: { "process.code_signature.subject_name": "Microsoft Corporation", "process.code_signature.trusted": true } } as unknown as TelemetryEvent;
    const h = hashIntel("5".repeat(64), { event: w });
    expect(h.detected).toBe(0);
    expect(h.prevalence.label).toBe("very high");
    expect(Date.parse("2026-11-09") - Date.parse(h.firstSeen)).toBeGreaterThan(600 * 86_400_000);
    expect(h.reputation.undetected).toBeGreaterThanOrEqual(40);
  });
});

describe("owners: published ranges and what the row states (lead's live check, 2026-12-01)", () => {
  it("real provider addresses map to their real owner", () => {
    const cases: [string, RegExp, string][] = [
      ["34.72.140.19", /Google LLC \(Google Cloud\)/, "AS396982"], ["35.190.1.1", /Google/, "AS396982"], ["140.82.112.5", /GitHub/, "AS36459"],
      ["20.60.40.4", /Microsoft/, "AS8075"], ["52.96.10.10", /Microsoft/, "AS8075"], ["40.100.1.1", /Microsoft/, "AS8075"],
      ["3.5.140.2", /Amazon/, "AS16509"], ["13.33.4.5", /CloudFront/, "AS16509"], ["104.16.5.5", /Cloudflare/, "AS13335"],
      ["172.67.1.1", /Cloudflare/, "AS13335"], ["151.101.1.69", /Fastly/, "AS54113"],
    ];
    for (const [ip, isp, asn] of cases) {
      const i = ipIntel(ip);
      expect(i.isp, ip).toMatch(isp);
      expect(i.asn, ip).toBe(asn);
      expect(i.country, ip).toBe("United States");
      expect(i.usageType, ip).not.toMatch(/ISP/);
    }
  });

  it("no real routable address gets a residential ISP by a seeded pick", () => {
    for (let k = 0; k < 400; k++) {
      const ip = `${11 + (k * 37) % 180}.${(k * 53) % 256}.${(k * 97) % 256}.${(k * 13) % 254 + 1}`;
      if (/^(10|127|169\.254|172\.(1[6-9]|2\d|3[01])|192\.168|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\./.test(ip)) continue;
      const i = ipIntel(ip);
      const real = realOwnerOf(ip);
      if (real) expect(i.isp, ip).toBe(real.isp);
      else expect(i.isp, ip).toMatch(/^Unknown/);
    }
  });

  it("the row's own network facts win: an Okta client in Kyivstar reads Kyivstar, Ukraine", () => {
    const ev = { id: "o1", ts: "2026-11-09T10:00:00Z", source: "okta", event_type: "auth_success", src_ip: "198.51.100.145", raw: {
      "okta.client.ipAddress": "198.51.100.145", "okta.client.geographicalContext.country": "Ukraine", "okta.securityContext.asNumber": "15895",
      "okta.securityContext.asOrg": "kyivstar pjsc", "okta.securityContext.isp": "kyivstar", "okta.securityContext.domain": "kyivstar.net" } } as unknown as TelemetryEvent;
    const i = ipIntel("198.51.100.145", { event: ev });
    expect(i.country).toBe("Ukraine");
    expect(i.asn).toBe("AS15895");
    expect(i.isp).toBe("Kyivstar");
    expect(i.usageType).toBe("Mobile ISP");
    expect(i.hostname).toMatch(/\.kyivstar\.net$/);
  });

  it("a FortiGate row's srccountry decides the country of a documentation address", () => {
    const ev = { id: "f1", ts: "2026-11-09T10:00:00Z", source: "firewall", event_type: "net_connection", src_ip: "198.51.100.77", dst_ip: "10.1.1.1",
      raw: { srcip: "198.51.100.77", srccountry: "Brazil" } } as unknown as TelemetryEvent;
    expect(ipIntel("198.51.100.77", { event: ev }).country).toBe("Brazil");
  });

  it("last analysis is never before first seen, on any tier (CODE-105)", () => {
    for (const tier of ["major", "benign", "quiet", "fresh-mal", "fresh-sus", "sus", "bad", "scanner", "tor"] as const) {
      for (let k = 0; k < 300; k++) {
        const r = urlReputation(k % 2 ? "ip" : "domain", `v${k}.example`, tier, { refDate: "2026-11-30", ageDays: k % 3 ? 4 : undefined });
        expect(r.lastAnalysis >= r.firstSeen, `${tier} ${k}`).toBe(true);
        expect(r.lastAnalysis <= "2026-11-30").toBe(true);
      }
    }
  });

  it("the story's role drives the labels: a beaconing C2 reads Malware C2 with report comments", () => {
    const ev = { id: "c1", ts: "2026-11-09T10:00:00Z", source: "firewall", event_type: "net_connection", severity: "high", expected_verdict: "tp",
      incident_id: "inc:1", src_ip: "10.1.1.5", dst_ip: "203.0.113.66", description: "WS-12 beacons to its C2 every 60 seconds", raw: {} } as unknown as TelemetryEvent;
    const t = buildIocTruth({ events: [ev] });
    expect(t.entries[iocDigest("ip", "203.0.113.66")]?.r).toBe("c2");
    const i = ipIntel("203.0.113.66", { truth: t, refDay: "2026-11-30" });
    if (i.totalReports > 0) {
      expect(i.categories).toContain("Malware C2");
      expect(i.comments!.length).toBeGreaterThan(0);
    }
    expect(i.reputation!.firstSeen <= "2026-11-30").toBe(true);
    const known = { ...ev, id: "c2", dst_ip: "203.0.113.67", description: "beacon to a known C2 on public blocklists" } as unknown as TelemetryEvent;
    expect(ipIntel("203.0.113.67", { truth: buildIocTruth({ events: [known] }) }).reputation!.malicious).toBeGreaterThanOrEqual(8);
  });
});

describe("lookalikes and the row's own vendor verdict (lead's live check 2, 2026-12-01)", () => {
  it("a lookalike never gets the brand's WHOIS: young, private, cheap registrar, DV certificate, phishing categories", () => {
    for (const d of ["microsoftsupport-verify.com", "paypa1-secure.net", "okta-sso-login.com", "office365-mailbox-update.net", "micros0ft-login.com"]) {
      const x = domainIntel(d);
      expect(x.registrar, d).not.toMatch(/MarkMonitor|CSC Corporate/);
      expect(x.whois!.registrant, d).toMatch(/PRIVACY|Privacy/);
      expect(x.ageDays, d).toBeLessThanOrEqual(120);
      expect(x.tls!.issuer, d).toMatch(/Let's Encrypt|ZeroSSL|Google Trust Services WE1/);
      expect(x.categories.concat(x.tags).join(" "), d).toMatch(/Lookalike|lookalike/);
    }
    // The brand's own domain, and the bare brand on another TLD, are not lookalikes.
    expect(domainIntel("login.microsoftonline.com").whois!.registrant).toBe("Microsoft Corporation");
    expect(domainIntel("google.de").categories).toEqual([]);
    expect(domainIntel("google.de").whois!.registrant).not.toBe("Google LLC");
  });

  it("a blocked phishing email: its sender domain and sending address read as known phishing infrastructure", () => {
    const ev = { id: "m1", ts: "2026-11-09T10:00:00Z", source: "o365", event_type: "email_received", src_ip: "198.51.100.123", raw: {
      "data.office365.P1Sender": "noreply@microsoftsupport-verify.com", "data.office365.SenderIp": "198.51.100.123",
      "data.office365.Verdict": "Phish", "data.office365.ThreatsAndDetectionTech": "Phish: Anti-spoof intraorg|Phish: Malicious URL reputation|Phish: Domain impersonation",
      "data.office365.DeliveryAction": "Blocked", "email.spf": "fail", "email.dmarc": "fail", "source.ip": "198.51.100.123",
      "GeoLocation.country_name": "Netherlands" } } as unknown as TelemetryEvent;
    const ip = ipIntel("198.51.100.123", { event: ev });
    expect(ip.reputation!.malicious).toBeGreaterThanOrEqual(8);
    expect(ip.categories).toEqual(expect.arrayContaining(["Phishing", "Email Spam"]));
    expect(ip.confidence).toBeGreaterThanOrEqual(75);
    expect(ip.comments!.length).toBeGreaterThan(0);
    const d = domainIntel("microsoftsupport-verify.com", { event: ev });
    expect(d.reputation!.malicious).toBeGreaterThanOrEqual(8);
    expect(d.categories).toEqual(expect.arrayContaining(["Phishing", "Email Spam", "Brand Impersonation"]));
    expect(d.reputation!.vendors.some(v => v.category === "phishing")).toBe(true);
    expect(d.whois!.registrant).not.toMatch(/Microsoft/);
    expect(d.ageDays).toBeLessThanOrEqual(45);
  });
});

describe("code review 3 (CODE-201, 204, 206, 208)", () => {
  it("the published NAT of a company server, attacked from the internet, is the company's (CODE-201)", () => {
    const ev = { id: "n1", ts: "2026-11-09T10:00:00Z", source: "firewall", event_type: "net_connection", severity: "high", expected_verdict: "tp",
      incident_id: "inc:1", src_ip: "203.0.113.79", dst_ip: "192.0.2.205", dst_port: 3389, mitre_technique: "T1133",
      raw: { "pan.from_zone": "untrust", "pan.to_zone": "dmz", "pan.natdst": "10.30.9.20" } } as unknown as TelemetryEvent;
    const t = buildIocTruth({ events: [ev] });
    const own = ipIntel("192.0.2.205", { truth: t });
    expect(own.owned).toBe(true);
    expect(own.reputation).toBeUndefined();
    expect(ipIntel("203.0.113.79", { truth: t }).verdict).not.toBe("clean");
  });

  it("roles come from what the row does: RDP failures are brute force, a big upload is exfil, a download is delivery (CODE-204)", () => {
    const base = { ts: "2026-11-09T10:00:00Z", severity: "high", expected_verdict: "tp", incident_id: "inc:1", raw: {} };
    const rdp = { ...base, id: "r1", source: "windows", event_type: "auth_failure", src_ip: "203.0.113.79", dst_ip: "10.30.9.20", authentication: { result: "failure" } } as unknown as TelemetryEvent;
    const up = { ...base, id: "r2", source: "firewall", event_type: "net_connection", src_ip: "10.1.1.5", dst_ip: "203.0.113.70", network: { bytes_out: 900_000_000, bytes_in: 2_000_000 },
      description: "svc-media-upload session" } as unknown as TelemetryEvent;
    const dl = { ...base, id: "r3", source: "proxy", event_type: "http_request", src_ip: "10.1.1.5", dst_ip: "203.0.113.120", network: { url: "http://203.0.113.120/pv.ps1" },
      description: "TLS session to the host" } as unknown as TelemetryEvent;
    const t = buildIocTruth({ events: [rdp, up, dl] });
    expect(t.entries[iocDigest("ip", "203.0.113.79")]?.r).toBe("blocked");
    expect(t.entries[iocDigest("ip", "203.0.113.70")]?.r).toBe("exfil");
    expect(t.entries[iocDigest("ip", "203.0.113.120")]?.r).toBe("delivery");
  });

  it("a stated ASN names its network; a short carrier is an acronym; Check Point dst_country counts (CODE-206)", () => {
    const entra = { id: "e1", ts: "2026-11-09T10:00:00Z", source: "entra", event_type: "auth_success", src_ip: "203.0.113.126",
      raw: { ipAddress: "203.0.113.126", autonomousSystemNumber: "60068" } } as unknown as TelemetryEvent;
    const i = ipIntel("203.0.113.126", { event: entra });
    expect(i.isp).toBe("Datacamp Limited");
    expect(i.usageType).toBe("Data Center / Web Hosting / Transit");
    const bt = { id: "e2", ts: "2026-11-09T10:00:00Z", source: "okta", event_type: "auth_success", src_ip: "198.51.100.77",
      raw: { "okta.client.ipAddress": "198.51.100.77", "okta.securityContext.isp": "bt", "okta.client.geographicalContext.country": "United Kingdom" } } as unknown as TelemetryEvent;
    expect(ipIntel("198.51.100.77", { event: bt }).isp).toBe("BT");
    const cp = { id: "e3", ts: "2026-11-09T10:00:00Z", source: "firewall", event_type: "net_connection", src_ip: "10.1.1.5", dst_ip: "198.51.100.88",
      raw: { dst: "198.51.100.88", dst_country: "France" } } as unknown as TelemetryEvent;
    expect(ipIntel("198.51.100.88", { event: cp }).country).toBe("France");
  });

  it("brand domains carry their brand registrar, never a coin flip (CODE-208)", () => {
    for (const d of ["www.office.com", "windowsupdate.com", "update.googleapis.com", "outlook.office365.com"]) expect(domainIntel(d).registrar, d).toBe("MarkMonitor Inc.");
    expect(domainIntel("icloud.com").registrar).toBe("CSC Corporate Domains, Inc.");
  });

  it("legitimate storage services used for exfil stay clean with their owner (CODE-205)", () => {
    const ev = { id: "x1", ts: "2026-11-09T10:00:00Z", source: "proxy", event_type: "http_request", severity: "high", expected_verdict: "tp", incident_id: "inc:1",
      src_ip: "10.1.1.5", dst_ip: "31.216.148.31", network: { domain: "gfs302n108.userstorage.mega.co.nz", bytes_out: 900_000_000 }, raw: {} } as unknown as TelemetryEvent;
    const t = buildIocTruth({ events: [ev] });
    const i = ipIntel("31.216.148.31", { truth: t });
    expect(i.isp).toBe("Mega Limited");
    expect(i.reputation!.malicious + i.reputation!.suspicious).toBe(0);
    expect(domainIntel("gfs302n108.userstorage.mega.co.nz", { truth: t }).reputation!.malicious).toBe(0);
  });
});
