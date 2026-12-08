/**
 * Round 9, family net-c2-beacon (Tal, 2026-12-08: "network-level C2 detection is missing"). An implant on one
 * workstation checks in with its operator on a timer with jitter: most check-ins carry nothing, one brings tasking,
 * and the operator's follow-on shows on the endpoint. Story brief, sources and evidence ledger:
 * docs/team-stories/round9/net-c2-beacon/.
 *
 *  - net-c2-beacon-proxy-api-poll (team, core, QuantumBank): every check-in is a TLS-inspected web transaction in the
 *    Zscaler ZIA log (same URL, browser user agent, steady sizes, about a minute apart), Falcon ties it to rundll32.exe,
 *    tasking is followed by discovery commands and an upload. Look-alike: a market-data agent polling every 300 s.
 *  - net-c2-beacon-direct-tls-sni (solo, core, NexaCorp and GlobalLogis): no proxy, TLS not inspected: the firewall
 *    knows the SNI host, the address, bytes and duration; Sysmon ties the socket to a scheduled-task executable;
 *    tasking is followed by files copied from the file server and sent out over the channel. Look-alike: a backup
 *    agent checking in every 240 s.
 *
 * Defender's view only: the records the company's own products wrote. Domains are invented (.example), outside
 * addresses are documentation addresses (re-drawn per render by the variation layer).
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import type { AiStoryDef } from "../ai-stories/wave2";
import { benign, withIncident } from "../ai-stories/wave4-shared";
import { clock } from "../core-stories/_kit";
import { makeSha256 } from "@/lib/sim/iocs";
import { ipFor } from "@/lib/sim/fabric";
import { zscalerWeb } from "@/lib/sim/emitters/zscaler";
import { csAlert, csDns, csNetwork, csProcess } from "@/lib/sim/emitters/crowdstrike";
import { sysmonDns, sysmonNetwork, sysmonProcess } from "@/lib/sim/emitters/sysmon";
import { panConnection } from "@/lib/sim/emitters/paloalto";

const MS = "Microsoft Corporation";
const CMD = "C:\\Windows\\System32\\cmd.exe";
const CMD_SHA = makeSha256("windows_cmd_exe_signed_microsoft");

// ══════════════════════════════════════════════════════════════════════════════
// Team: the proxy sees every check-in (QuantumBank, Zscaler ZIA with TLS inspection)
// ══════════════════════════════════════════════════════════════════════════════
function proxyApiPollTeam(): TelemetryEvent[] {
  const cx = "quantumbank";
  const T = clock("2026-11-17T08:40:00Z");
  const user = "e.steiner", email = `${user}@quantumbank.ch`;
  const host = "WKS-QB-033", ip = ipFor(cx, host);
  const c = { companyId: cx, host, user: email, srcIp: ip };
  const C2 = "edge.kitecdn-assets.example", C2_IP = "198.51.100.59";
  const URL = `https://${C2}/cdn/api/v2/session`;
  // A browser user agent two years older than the desks' browsers, sent by a process that is not a browser.
  const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/96.0.4664.110 Safari/537.36";
  const RUNDLL = "C:\\Windows\\System32\\rundll32.exe", RUNDLL_SHA = makeSha256("windows_rundll32_exe_signed_microsoft");
  const DLL = `C:\\Users\\${user}\\AppData\\Local\\FontCache\\fntcache.dll`;
  const BEACON_CMD = `"${RUNDLL}" "${DLL}",DllRegisterServer`;
  const PID = 6148, EXPLORER_PID = 4412;
  const beaconProc = { processName: "rundll32.exe", processPath: RUNDLL, pid: PID, parentName: "explorer.exe", parentPid: EXPLORER_PID, sha256: RUNDLL_SHA };

  // The market-data agent the look-alike rows come from.
  const LL = "api.ledgerline-data.example", LL_IP = "203.0.113.140";
  const LL_URL = `https://${LL}/v2/entitlements/heartbeat`;
  const LL_UA = "LedgerLine-Agent/7.4.2 (Windows NT 10.0; Win64; x64)";
  const LL_EXE = "C:\\Program Files\\LedgerLine\\llagent.exe";

  const poll = (id: string, sec: number, o: { method?: "GET" | "POST"; req: number; resp: number; description: string; mitre?: string; tactic?: string; severity?: TelemetryEvent["severity"] }): TelemetryEvent => ({
    ...zscalerWeb({
      ...c, id, ts: T(sec), url: URL, domain: C2, method: o.method ?? "GET", category: "Miscellaneous or Unknown", status: 200,
      bytesSent: o.req, bytesReceived: o.resp, userAgent: UA, appName: "General Browsing",
      mitre: o.mitre ?? "T1071.001", tactic: o.tactic ?? "Command and Control", severity: o.severity ?? "low", description: o.description,
    }),
    dst_ip: C2_IP,
  });
  const llPoll = (id: string, sec: number, h: string, u: string, req: number, resp: number, description: string): TelemetryEvent => ({
    ...zscalerWeb({
      companyId: cx, id, ts: T(sec), host: h, user: `${u}@quantumbank.ch`, srcIp: ipFor(cx, h), url: LL_URL, domain: LL, method: "GET",
      category: "Professional Services", status: 200, bytesSent: req, bytesReceived: resp, userAgent: LL_UA, appName: "General Browsing", severity: "low", description,
    }),
    dst_ip: LL_IP,
  });
  const recon = (id: string, sec: number, pid: number, cmdline: string, mitre: string, tactic: string, description: string): TelemetryEvent => csProcess({
    ...c, id, ts: T(sec), processName: "cmd.exe", processPath: CMD, pid, cmdline, parentName: "rundll32.exe", parentPid: PID, sha256: CMD_SHA,
    signed: true, signatureSubject: MS, integrity: "medium", severity: "medium", mitre, tactic, description,
  });

  const LL_WHY = "LedgerLine Agent is the licensed market-data entitlement client on the trading and risk desks. It polls its vendor every 300 seconds exactly, from many desks, with its own product user agent, from the signed agent under Program Files; IT confirms it is installed and expected.";
  return withIncident([
    benign(csDns({
      companyId: cx, id: "ncb-b01", ts: T(18), host: "WKS-QB-055", user: "m.huber@quantumbank.ch", srcIp: ipFor(cx, "WKS-QB-055"), domain: LL, resolvedIp: LL_IP,
      processName: "llagent.exe", processPath: LL_EXE, pid: 3920, parentName: "services.exe", parentPid: 712, severity: "low",
      description: "Falcon DnsRequest on WKS-QB-055: llagent.exe from C:\\Program Files\\LedgerLine resolved api.ledgerline-data.example to 203.0.113.140.",
    }), LL_WHY),
    benign(llPoll("ncb-b02", 19, "WKS-QB-055", "m.huber", 588, 1174,
      "Zscaler: WKS-QB-055 (m.huber) GET api.ledgerline-data.example/v2/entitlements/heartbeat, 588 bytes up, 1174 down, agent LedgerLine-Agent/7.4.2."), LL_WHY),
    csProcess({
      ...c, id: "ncb-00", ts: T(58), processName: "rundll32.exe", processPath: RUNDLL, pid: PID, cmdline: BEACON_CMD, parentName: "explorer.exe", parentPid: EXPLORER_PID,
      sha256: RUNDLL_SHA, signed: true, signatureSubject: MS, integrity: "medium", severity: "low", mitre: "T1218.011", tactic: "Stealth",
      description: "Falcon ProcessRollup2 on WKS-QB-033: rundll32.exe started by explorer.exe at e.steiner's logon, loading fntcache.dll from AppData\\Local\\FontCache.",
    }),
    csDns({
      ...c, id: "ncb-01", ts: T(63), domain: C2, resolvedIp: C2_IP, ...beaconProc, cmdline: BEACON_CMD, severity: "low", mitre: "T1071.001", tactic: "Command and Control",
      description: "Falcon DnsRequest on WKS-QB-033: rundll32.exe resolved edge.kitecdn-assets.example to 198.51.100.59.",
    }),
    csNetwork({
      ...c, id: "ncb-02", ts: T(64), remoteIp: C2_IP, remotePort: 443, application: "tls", domain: C2, ...beaconProc, cmdline: BEACON_CMD, severity: "low",
      mitre: "T1071.001", tactic: "Command and Control",
      description: "Falcon NetworkConnectIP4 on WKS-QB-033: rundll32.exe connected to 198.51.100.59 on port 443.",
    }),
    poll("ncb-03", 64, { req: 418, resp: 331, description: "Zscaler: WKS-QB-033 (e.steiner) GET edge.kitecdn-assets.example/cdn/api/v2/session, 418 bytes up, 331 down, category Miscellaneous or Unknown." }),
    poll("ncb-04", 121, { req: 421, resp: 331, description: "Zscaler: WKS-QB-033 GET edge.kitecdn-assets.example/cdn/api/v2/session again, 421 bytes up, 331 down, same user agent." }),
    benign(llPoll("ncb-b03", 169, "WKS-QB-012", "p.meier", 591, 1174,
      "Zscaler: WKS-QB-012 (p.meier) GET api.ledgerline-data.example/v2/entitlements/heartbeat, 591 bytes up, 1174 down, agent LedgerLine-Agent/7.4.2."), LL_WHY),
    poll("ncb-05", 188, { req: 418, resp: 333, description: "Zscaler: WKS-QB-033 GET edge.kitecdn-assets.example/cdn/api/v2/session, 418 bytes up, 333 down." }),
    poll("ncb-06", 240, { req: 423, resp: 331, description: "Zscaler: WKS-QB-033 GET edge.kitecdn-assets.example/cdn/api/v2/session, 423 bytes up, 331 down." }),
    poll("ncb-07", 306, { req: 419, resp: 332, description: "Zscaler: WKS-QB-033 GET edge.kitecdn-assets.example/cdn/api/v2/session, 419 bytes up, 332 down." }),
    benign(llPoll("ncb-b04", 319, "WKS-QB-055", "m.huber", 588, 1174,
      "Zscaler: WKS-QB-055 (m.huber) GET api.ledgerline-data.example/v2/entitlements/heartbeat, 588 bytes up, 1174 down, the same request as its earlier polls."), LL_WHY),
    poll("ncb-08", 362, { req: 418, resp: 331, description: "Zscaler: WKS-QB-033 GET edge.kitecdn-assets.example/cdn/api/v2/session, 418 bytes up, 331 down, the same request again." }),
    poll("ncb-09", 427, { req: 422, resp: 334, description: "Zscaler: WKS-QB-033 GET edge.kitecdn-assets.example/cdn/api/v2/session, 422 bytes up, 334 down." }),
    poll("ncb-10", 481, { req: 418, resp: 331, description: "Zscaler: WKS-QB-033 GET edge.kitecdn-assets.example/cdn/api/v2/session, 418 bytes up, 331 down." }),
    poll("ncb-11", 542, { req: 420, resp: 245_906, mitre: "T1105", tactic: "Command and Control", severity: "medium",
      description: "Zscaler: WKS-QB-033 GET edge.kitecdn-assets.example/cdn/api/v2/session, 420 bytes up and 245906 bytes down, where every earlier response was about 330 bytes." }),
    recon("ncb-12", 549, 7024, "C:\\Windows\\system32\\cmd.exe /C whoami /all", "T1033", "Discovery",
      "Falcon ProcessRollup2 on WKS-QB-033: cmd.exe /C whoami /all, parent rundll32.exe."),
    recon("ncb-13", 553, 7088, "C:\\Windows\\system32\\cmd.exe /C ipconfig /all", "T1016", "Discovery",
      "Falcon ProcessRollup2 on WKS-QB-033: cmd.exe /C ipconfig /all, parent rundll32.exe."),
    recon("ncb-14", 558, 7132, "C:\\Windows\\system32\\cmd.exe /C systeminfo", "T1082", "Discovery",
      "Falcon ProcessRollup2 on WKS-QB-033: cmd.exe /C systeminfo, parent rundll32.exe."),
    recon("ncb-15", 566, 7196, "C:\\Windows\\system32\\cmd.exe /C nltest /dclist:quantumbank.ch", "T1018", "Discovery",
      "Falcon ProcessRollup2 on WKS-QB-033: cmd.exe /C nltest /dclist:quantumbank.ch, parent rundll32.exe."),
    recon("ncb-16", 571, 7240, "C:\\Windows\\system32\\cmd.exe /C net group \"domain admins\" /domain", "T1069.002", "Discovery",
      "Falcon ProcessRollup2 on WKS-QB-033: cmd.exe /C net group \"domain admins\" /domain, parent rundll32.exe."),
    poll("ncb-17", 577, { method: "POST", req: 19_214, resp: 318,
      description: "Zscaler: WKS-QB-033 POST edge.kitecdn-assets.example/cdn/api/v2/session, 19214 bytes up, the first upload from this desk to the host." }),
    poll("ncb-18", 582, { req: 417, resp: 331, description: "Zscaler: WKS-QB-033 GET edge.kitecdn-assets.example/cdn/api/v2/session, right after the upload." }),
    poll("ncb-19", 587, { req: 419, resp: 331, description: "Zscaler: WKS-QB-033 GET edge.kitecdn-assets.example/cdn/api/v2/session, sooner than the earlier requests." }),
    poll("ncb-20", 593, { req: 418, resp: 332, description: "Zscaler: WKS-QB-033 GET edge.kitecdn-assets.example/cdn/api/v2/session, again sooner than the earlier requests." }),
    { ...csAlert({
      ...c, id: "ncb-21", ts: T(600), threatName: "Discovery commands launched by rundll32", detail: "rundll32.exe running a DLL from a user AppData folder started several cmd.exe reconnaissance commands in a row.",
      mitre: "T1033", tactic: "Discovery", technique: "System Owner/User Discovery", severity: "high", action: "detected",
      processName: "rundll32.exe", processPath: RUNDLL, cmdline: BEACON_CMD, sha256: RUNDLL_SHA, pid: PID, parentPath: "C:\\Windows\\explorer.exe",
      description: "Falcon detection on WKS-QB-033: rundll32.exe running fntcache.dll from AppData\\Local\\FontCache started reconnaissance commands.",
    }), edr_scope: "edr" as const },
    poll("ncb-22", 606, { method: "POST", req: 41_877, resp: 318,
      description: "Zscaler: WKS-QB-033 POST edge.kitecdn-assets.example/cdn/api/v2/session, 41877 bytes up." }),
    poll("ncb-23", 664, { req: 421, resp: 331, description: "Zscaler: WKS-QB-033 GET edge.kitecdn-assets.example/cdn/api/v2/session, the request again after the uploads." }),
    poll("ncb-24", 727, { req: 418, resp: 333, description: "Zscaler: WKS-QB-033 GET edge.kitecdn-assets.example/cdn/api/v2/session, 418 bytes up, 333 down, the same small exchange as before the uploads." }),
  ], "inc:net-c2-beacon-proxy:1");
}

// ══════════════════════════════════════════════════════════════════════════════
// Solo: straight out through the firewall, TLS not inspected (NexaCorp, GlobalLogis)
// ══════════════════════════════════════════════════════════════════════════════
function directTlsSniSolo(): TelemetryEvent[] {
  const cx = "nexacorp";
  const T = clock("2026-11-18T13:05:00Z");
  const user = "j.chen", email = `${user}@nexacorp.com`;
  const host = "WS-FIN-2847", ip = ipFor(cx, host);
  const c = { companyId: cx, host, user: email, srcIp: ip };
  const C2 = "cdn.brightmeadow-static.example", C2_IP = "198.51.100.169";
  const DIR = "C:\\ProgramData\\MsUpdSvc", EXE = `${DIR}\\msupdsvc.exe`, EXE_SHA = makeSha256("net-c2-beacon-msupdsvc");
  const PID = 5236;
  const FS = "SRV-NXC-FS01", FS_IP = ipFor(cx, FS);
  const KB = "checkin.kestrelbackup.example", KB_IP = "198.51.100.143";
  const KB_EXE = "C:\\Program Files\\Kestrel\\kbagent.exe";
  const KB_HOST = "WS-FIN-1193", KB_USER = "r.avraham@nexacorp.com";

  /** A firewall session-end record of the implant's TLS session (address, bytes and duration; never a hostname or a path). */
  const session = (id: string, sec: number, out: number, inn: number, elapsed: number, description: string, mitre = "T1071.001", tactic = "Command and Control", severity: TelemetryEvent["severity"] = "low"): TelemetryEvent =>
    panConnection({
      ...c, id, ts: T(sec), domain: C2, dstIp: C2_IP, remotePort: 443, app: "ssl", action: "allow", end: true, category: "computer-and-internet-info",
      bytesOut: out, bytesIn: inn, elapsedSec: elapsed, mitre, tactic, severity, description,
    });
  const kbSession = (id: string, sec: number, out: number, inn: number, description: string): TelemetryEvent =>
    panConnection({
      companyId: cx, id, ts: T(sec), host: KB_HOST, user: KB_USER, srcIp: ipFor(cx, KB_HOST), domain: KB, dstIp: KB_IP, remotePort: 443, app: "ssl", action: "allow", end: true,
      category: "computer-and-internet-info", bytesOut: out, bytesIn: inn, elapsedSec: 1, severity: "low", description,
    });
  const dnsServer = (id: string, sec: number, description: string): TelemetryEvent => ({
    id, ts: T(sec), source: "dns", vendor: "Windows DNS", event_type: "dns_query", severity: "low", hostname: host, src_ip: ip, user_email: email,
    mitre_technique: "T1071.001", mitre_tactic: "Command and Control",
    dns: { query: C2, query_type: "A", response: C2_IP, rcode: "NOERROR" }, description,
    raw: { "dns.question.name": C2, "dns.question.type": "A", "dns.answers.data": C2_IP, "dns.response_code": "NOERROR", "source.ip": ip },
  });
  const KB_WHY = "Kestrel Backup Agent is the endpoint backup client on the finance and accounting desks. It checks in with its vendor every 240 seconds exactly, from many desks, from the signed agent under Program Files, with the same small session each time.";

  return withIncident([
    benign(sysmonNetwork({
      companyId: cx, id: "ncd-b01", ts: T(0), host: KB_HOST, user: KB_USER, srcIp: ipFor(cx, KB_HOST), processName: "kbagent.exe", processPath: KB_EXE, pid: 3384,
      remoteIp: KB_IP, remotePort: 443, remoteHost: KB, severity: "low",
      description: "Sysmon 3 on WS-FIN-1193: kbagent.exe from C:\\Program Files\\Kestrel connected to checkin.kestrelbackup.example (198.51.100.143) on port 443.",
    }), KB_WHY),
    benign(kbSession("ncd-b02", 1, 2_214, 5_872,
      "Firewall: WS-FIN-1193 TLS session to 198.51.100.143 (checkin.kestrelbackup.example) closed, 2214 bytes sent, 5872 received."), KB_WHY),
    sysmonProcess({
      ...c, id: "ncd-01", ts: T(30), processName: "msupdsvc.exe", processPath: EXE, pid: PID, cmdline: `"${EXE}"`,
      parentName: "svchost.exe", parentPath: "C:\\Windows\\System32\\svchost.exe", parentCmdline: "C:\\Windows\\system32\\svchost.exe -k netsvcs -p -s Schedule", parentPid: 1460,
      sha256: EXE_SHA, signed: false, integrity: "Medium", severity: "medium", mitre: "T1053.005", tactic: "Persistence",
      description: "Sysmon 1 on WS-FIN-2847: msupdsvc.exe started from C:\\ProgramData\\MsUpdSvc for j.chen by the Task Scheduler service, not signed.",
    }),
    sysmonDns({
      ...c, id: "ncd-02", ts: T(33), processName: "msupdsvc.exe", processPath: EXE, pid: PID, domain: C2, resolvedIp: C2_IP, severity: "low",
      mitre: "T1071.001", tactic: "Command and Control",
      description: "Sysmon 22 on WS-FIN-2847: msupdsvc.exe looked up cdn.brightmeadow-static.example, answer 198.51.100.169.",
    }),
    dnsServer("ncd-03", 33, "DNS server: WS-FIN-2847 asked for cdn.brightmeadow-static.example, answered NOERROR with 198.51.100.169."),
    sysmonNetwork({
      ...c, id: "ncd-04", ts: T(34), processName: "msupdsvc.exe", processPath: EXE, pid: PID, remoteIp: C2_IP, remotePort: 443, remoteHost: C2, severity: "low",
      mitre: "T1071.001", tactic: "Command and Control",
      description: "Sysmon 3 on WS-FIN-2847: msupdsvc.exe connected to 198.51.100.169 (cdn.brightmeadow-static.example) on port 443.",
    }),
    session("ncd-05", 35, 1_438, 3_871, 1, "Firewall: WS-FIN-2847 TLS session to 198.51.100.169 closed after 1 second, 1438 bytes sent, 3871 received."),
    session("ncd-06", 79, 1_441, 3_871, 1, "Firewall: WS-FIN-2847 TLS session to 198.51.100.169 closed, 1441 bytes sent, 3871 received."),
    session("ncd-07", 128, 1_438, 3_874, 1, "Firewall: WS-FIN-2847 TLS session to 198.51.100.169 closed, 1438 bytes sent, 3874 received."),
    session("ncd-08", 170, 1_436, 3_871, 1, "Firewall: WS-FIN-2847 TLS session to 198.51.100.169 closed, 1436 bytes sent, 3871 received."),
    session("ncd-09", 219, 1_440, 3_872, 1, "Firewall: WS-FIN-2847 TLS session to 198.51.100.169 closed, 1440 bytes sent, 3872 received."),
    benign(kbSession("ncd-b03", 241, 2_214, 5_872,
      "Firewall: WS-FIN-1193 TLS session to 198.51.100.143 (checkin.kestrelbackup.example) closed, 2214 bytes sent, 5872 received, the same session as its previous check-in."), KB_WHY),
    session("ncd-10", 262, 1_438, 3_871, 1, "Firewall: WS-FIN-2847 TLS session to 198.51.100.169 closed, 1438 bytes sent, 3871 received."),
    session("ncd-11", 310, 1_439, 3_873, 1, "Firewall: WS-FIN-2847 TLS session to 198.51.100.169 closed, 1439 bytes sent, 3873 received."),
    dnsServer("ncd-12", 334, "DNS server: WS-FIN-2847 asked for cdn.brightmeadow-static.example again, answered 198.51.100.169."),
    session("ncd-13", 357, 1_602, 1_348_220, 3, "Firewall: WS-FIN-2847 TLS session to 198.51.100.169 closed after 3 seconds, 1602 bytes sent and 1348220 received, where every earlier session received about 3900.",
      "T1105", "Command and Control", "medium"),
    sysmonProcess({
      ...c, id: "ncd-14", ts: T(371), processName: "robocopy.exe", processPath: "C:\\Windows\\System32\\Robocopy.exe", pid: 6720,
      cmdline: `robocopy \\\\${FS}\\Finance\\Close-2026Q4 ${DIR}\\c *.xlsx /S /R:0 /W:0`,
      parentName: "msupdsvc.exe", parentPath: EXE, parentPid: PID, signed: true, integrity: "Medium", severity: "medium", mitre: "T1039", tactic: "Collection",
      description: "Sysmon 1 on WS-FIN-2847: robocopy copying *.xlsx from \\\\SRV-NXC-FS01\\Finance\\Close-2026Q4 into C:\\ProgramData\\MsUpdSvc, parent msupdsvc.exe.",
    }),
    sysmonNetwork({
      ...c, id: "ncd-15", ts: T(372), processName: "Robocopy.exe", processPath: "C:\\Windows\\System32\\Robocopy.exe", pid: 6720, remoteIp: FS_IP, remotePort: 445, remoteHost: FS, severity: "low",
      mitre: "T1039", tactic: "Collection",
      description: "Sysmon 3 on WS-FIN-2847: Robocopy.exe connected to the file server SRV-NXC-FS01 on port 445.",
    }),
    sysmonProcess({
      ...c, id: "ncd-16", ts: T(404), processName: "tar.exe", processPath: "C:\\Windows\\System32\\tar.exe", pid: 6904,
      cmdline: `tar.exe -a -c -f ${DIR}\\c.zip -C ${DIR} c`,
      parentName: "msupdsvc.exe", parentPath: EXE, parentPid: PID, signed: true, integrity: "Medium", severity: "medium", mitre: "T1560.001", tactic: "Collection",
      description: "Sysmon 1 on WS-FIN-2847: tar.exe packing the copied folder into C:\\ProgramData\\MsUpdSvc\\c.zip, parent msupdsvc.exe.",
    }),
    { ...csAlert({
      ...c, id: "ncd-16a", ts: T(410), threatName: "File-share data staged and archived by an unsigned process",
      detail: "An unsigned executable under ProgramData, started by the Task Scheduler, ran robocopy against a network share and then tar on the copied folder.",
      mitre: "T1560.001", tactic: "Collection", technique: "Archive via Utility", severity: "high", action: "detected",
      processName: "msupdsvc.exe", processPath: EXE, cmdline: `"${EXE}"`, sha256: EXE_SHA, pid: PID,
      parentPath: "C:\\Windows\\System32\\svchost.exe", parentCmdline: "C:\\Windows\\system32\\svchost.exe -k netsvcs -p -s Schedule",
      description: "EDR alert on WS-FIN-2847: msupdsvc.exe from C:\\ProgramData\\MsUpdSvc ran robocopy on \\\\SRV-NXC-FS01\\Finance and then tar on the copied folder.",
    }), edr_scope: "edr" as const },
    benign(kbSession("ncd-b04", 481, 2_214, 5_872,
      "Firewall: WS-FIN-1193 TLS session to 198.51.100.143 (checkin.kestrelbackup.example) closed, 2214 bytes sent, 5872 received, the agent's next check-in."), KB_WHY),
    session("ncd-17", 632, 38_912_004, 61_448, 214,
      "Firewall: WS-FIN-2847 TLS session to 198.51.100.169 closed after 214 seconds, 38912004 bytes sent, 61448 received.",
      "T1041", "Exfiltration", "medium"),
    session("ncd-18", 679, 1_437, 3_871, 1, "Firewall: WS-FIN-2847 TLS session to 198.51.100.169 closed, 1437 bytes sent, 3871 received, the small check-in again."),
  ], "inc:net-c2-beacon-direct:1");
}

export const NET_C2_BEACON_STORIES: AiStoryDef[] = [
  { id: "net-c2-beacon-proxy-api-poll", title: "Workstation Polls an Uncategorised CDN Host Every Minute Through the Proxy, Then Runs Discovery Commands",
    complexity: "core", family: "net-c2-beacon", mode: "team", companies: ["quantumbank"], events: proxyApiPollTeam() },
  { id: "net-c2-beacon-direct-tls-sni", title: "Scheduled-Task Executable Opens Small TLS Sessions on a Timer, Then Sends Out File-Server Spreadsheets",
    complexity: "core", family: "net-c2-beacon", mode: "solo", companies: ["nexacorp", "globallogis"], events: directTlsSniSolo() },
];
