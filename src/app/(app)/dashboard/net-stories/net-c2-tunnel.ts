/**
 * Round 9, family net-c2-tunnel: protocol tunneling for remote access (T1572), told only through the
 * records a SOC receives. Defender-side telemetry only (owner decision, 2026-12-08): no tool syntax, no
 * arguments, no tokens anywhere. A process row shows the image name, folder, hash, parent and account; its
 * command line is the bare image path. Detection rests on what the network and the host log: firewall
 * sessions to the tunnel provider, DNS lookups of its domain, the EDR connection of the renamed image, the new
 * service, and Remote Desktop logons whose source is the loopback address.
 *
 *  - Team (advanced): net-c2-tunnel-connector-rdp-loopback. A Windows finance application server gets a renamed copy of a
 *    tunnel connector as a new service; it holds sessions to the provider's edge on TCP 7844, and later Remote
 *    Desktop logons arrive from 127.0.0.1 with an unknown client name. Look-alike: IT's approved connector on
 *    the web server, same rows, with its change. Modeled on the Akira intrusions (Recon InfoSec, 2023) and the
 *    Rapid7 case where the connector carried RDP; loopback RDP as Mandiant described it for tunneled logons.
 *  - Solo (core): net-c2-tunnel-ssh-over-443. A Linux build server's deploy account logs in from outside,
 *    then the server holds an outbound SSH session on port 443 for a day, and logins for the same key arrive
 *    from 127.0.0.1 at night. Look-alike: the storage vendor's approved support tunnel, same rows, with its
 *    change. Modeled on the ESXi SSH tunnels Sygnia described (2025).
 *
 * The team variant is authored on NexaCorp (the template a named organization runs on) and re-homed by
 * instantiateStory; the solo variant is authored for RocketStack (authoredFor), the Linux shop whose EDR
 * records Linux network connections.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import { makeSha256 } from "@/lib/sim/iocs";
import { csDns, csFile, csNetwork, csProcess } from "@/lib/sim/emitters/crowdstrike";
import { winLogon, winServiceInstall } from "@/lib/sim/emitters/windowsSecurity";
import { panConnection } from "@/lib/sim/emitters/paloalto";
import type { AiStoryDef } from "../ai-stories/wave2";
import { CX, PUBLISHED_IP, authoredFor, benign, dnsRow, inbound, sentinel, ticket, withIncident } from "../ai-stories/wave4-shared";

const clock = (startIso: string) => { const b = Date.parse(startIso); return (sec: number) => new Date(b + sec * 1000).toISOString(); };
const SYSTEM = "NT AUTHORITY\\SYSTEM";
const SERVICES = "C:\\Windows\\System32\\services.exe";

// Cloudflare Tunnel edge (developers.cloudflare.com, "Tunnel with firewall"): region1 / region2.v2.argotunnel.com
// on port 7844. Real provider addresses, used only for that provider (R5 service range 198.41.128.0/17).
const EDGE_R1 = { name: "region1.v2.argotunnel.com", ip: "198.41.192.27" };
const EDGE_R2 = { name: "region2.v2.argotunnel.com", ip: "198.41.200.13" };
const TUNNEL_PORT = 7844;

// ══════════════════════════════════════════════════════════════════════════════
// Team: a renamed tunnel connector on an application server, Remote Desktop from loopback
// ══════════════════════════════════════════════════════════════════════════════
function connectorTeam(): TelemetryEvent[] {
  const T = clock("2026-11-17T09:10:00Z");
  const fs = { host: "SRV-NXC-APP03", ip: "10.10.20.62" };
  const web = { host: "SRV-NXC-WEB01", ip: "10.10.20.71" };
  const it = { bare: "l.ferreira", email: "l.ferreira@nexacorp.com" };
  const devops = "t.harris@nexacorp.com";
  const desk = { ip: "10.10.20.14" };
  // The approved install (IT's release) and the renamed copy (another release of the same product): two hashes,
  // one behaviour. What ties the copy to the product is where it connects, not its file.
  const connectorHash = makeSha256("r9-tunnel-connector-release-2026-11");
  const copyHash = makeSha256("r9-tunnel-connector-copy-release");
  const approvedPath = "C:\\Program Files (x86)\\cloudflared\\cloudflared.exe";
  const renamedDir = "C:\\ProgramData\\SysHealth";
  const renamedPath = `${renamedDir}\\SysHealth.exe`;
  const webPid = 3184, fsPid = 6412;
  const unknownClient = "DESKTOP-7JQ2R4M";
  const archive = "C:\\Users\\Public\\Documents\\q4-ledger.7z";
  const svc = { companyId: CX, user: null as string | null, runAsUser: SYSTEM };

  return withIncident([
    // ── the approved connector (look-alike) ──
    benign(ticket({
      id: "nct01", ts: T(0), table: "change_request", number: "CHG0071344", state: "Implement", caller: devops,
      shortDescription: "Install Cloudflare Tunnel connector on SRV-NXC-WEB01 for the visitor booking portal", severity: "low",
      plan: { group: "Infrastructure", type: "normal", window: [0, 240], openedMinAgo: 4320, approval: "Approved",
        body: "Publish the visitor booking portal through a Cloudflare Tunnel. Connector installed from the vendor package as the Cloudflared service on SRV-NXC-WEB01 only. Outbound TCP 7844 to the Cloudflare tunnel edge allowed for this server by firewall rule FW-2291." },
      description: "Change CHG0071344 (approved, Implement): Cloudflare Tunnel connector on SRV-NXC-WEB01 for the visitor booking portal, outbound TCP 7844 allowed for that server.",
    }), "The approved change for the connector on SRV-NXC-WEB01: the service, folder and destination match the plan."),
    benign(winServiceInstall({
      companyId: CX, id: "nct02", ts: T(1500), host: web.host, srcIp: web.ip, targetUser: "SYSTEM", userEmail: null, serviceName: "Cloudflared",
      imagePath: `"${approvedPath}"`, startType: "auto start", logSource: "windows_security", severity: "medium",
      description: "System log 7045 on SRV-NXC-WEB01: service Cloudflared installed, auto start, image in C:\\Program Files (x86)\\cloudflared, account LocalSystem.",
    }), "Installed inside the CHG0071344 window under the vendor's own name and folder."),
    benign(csProcess({
      ...svc, id: "nct03", ts: T(1502), host: web.host, srcIp: web.ip, processName: "cloudflared.exe", pid: webPid, processPath: approvedPath, cmdline: `"${approvedPath}"`,
      parentName: "services.exe", parentPid: 712, sha256: connectorHash, integrity: "system", severity: "medium",
      description: "cloudflared.exe started from services.exe on SRV-NXC-WEB01 as SYSTEM, from C:\\Program Files (x86)\\cloudflared.",
    }), "The approved connector process, started by its service."),
    benign(csDns({
      companyId: CX, id: "nct04", ts: T(1504), host: web.host, srcIp: web.ip, user: null, domain: EDGE_R1.name, resolvedIp: EDGE_R1.ip,
      processName: "cloudflared.exe", processPath: approvedPath, pid: webPid, parentName: "services.exe", parentPid: 712, sha256: connectorHash, severity: "low",
      description: `cloudflared.exe on SRV-NXC-WEB01 resolved ${EDGE_R1.name} to ${EDGE_R1.ip}.`,
    }), "The approved connector reaching its provider."),
    benign(dnsRow({
      id: "nct05", ts: T(1504), on: web, query: EDGE_R1.name, answer: EDGE_R1.ip, severity: "low",
      description: `DNS server: SRV-NXC-WEB01 (${web.ip}) looked up ${EDGE_R1.name}, answer ${EDGE_R1.ip}.`,
    }), "The approved connector's lookup, from the server the change names."),
    benign(csNetwork({
      companyId: CX, id: "nct06", ts: T(1505), host: web.host, srcIp: web.ip, user: null, remoteIp: EDGE_R1.ip, remotePort: TUNNEL_PORT, transport: "tcp",
      processName: "cloudflared.exe", processPath: approvedPath, pid: webPid, parentName: "services.exe", parentPid: 712, sha256: connectorHash, severity: "low",
      description: `cloudflared.exe on SRV-NXC-WEB01 connected to ${EDGE_R1.ip}:${TUNNEL_PORT} over TCP.`,
    }), "The approved connector's session to the Cloudflare edge, allowed by FW-2291."),
    benign(panConnection({
      companyId: CX, id: "nct07", ts: T(30600), host: web.host, srcIp: web.ip, user: null, domain: EDGE_R1.name, dstIp: EDGE_R1.ip, remotePort: TUNNEL_PORT,
      app: "ssl", action: "allow", end: true, bytesOut: 48_211_904, bytesIn: 212_604_118, elapsedSec: 29_090, severity: "low",
      description: `Firewall session end: SRV-NXC-WEB01 to ${EDGE_R1.ip}:${TUNNEL_PORT}, app ssl, open for about eight hours, 48 MB sent and 212 MB received.`,
    }), "The approved connector's long session: the visitor portal's traffic, mostly inbound to the server."),

    // ── the application server ──
    winLogon({
      companyId: CX, id: "nct10", ts: T(36000), host: fs.host, targetUser: it.bare, userEmail: it.email, logonType: 10, srcIp: desk.ip, authPackage: "Negotiate",
      logonProcess: "User32 ", processName: "C:\\Windows\\System32\\winlogon.exe", subjectSid: "S-1-5-18", subjectUser: `${fs.host}$`,
      logSource: "windows_security", severity: "medium", mitre: "T1078.002", tactic: "Initial Access",
      description: `Security log 4624 on SRV-NXC-APP03: Remote Desktop logon (type 10) for l.ferreira from ${desk.ip}.`,
    }),
    csFile({
      companyId: CX, id: "nct11", ts: T(36310), host: fs.host, srcIp: fs.ip, user: it.email, path: renamedPath, sha256: copyHash, size: 39_843_328,
      actorProcess: "explorer.exe", actorPid: 5208, actorPath: "C:\\Windows\\explorer.exe", severity: "medium", mitre: "T1105", tactic: "Command and Control",
      description: "explorer.exe in l.ferreira's session on SRV-NXC-APP03 wrote SysHealth.exe to C:\\ProgramData\\SysHealth.",
    }),
    winServiceInstall({
      companyId: CX, id: "nct12", ts: T(36420), host: fs.host, srcIp: fs.ip, targetUser: "SYSTEM", userEmail: null, serviceName: "SysHealth",
      imagePath: renamedPath, startType: "auto start", logSource: "windows_security", severity: "medium", mitre: "T1543.003", tactic: "Persistence",
      description: "System log 7045 on SRV-NXC-APP03: service SysHealth installed, auto start, image C:\\ProgramData\\SysHealth\\SysHealth.exe, account LocalSystem.",
    }),
    csProcess({
      ...svc, id: "nct13", ts: T(36422), host: fs.host, srcIp: fs.ip, processName: "SysHealth.exe", pid: fsPid, processPath: renamedPath, cmdline: renamedPath,
      parentName: "services.exe", parentPid: 708, sha256: copyHash, integrity: "system", severity: "medium", mitre: "T1036.003", tactic: "Stealth",
      description: "SysHealth.exe started from services.exe on SRV-NXC-APP03 as SYSTEM, from C:\\ProgramData\\SysHealth.",
    }),
    csDns({
      companyId: CX, id: "nct14", ts: T(36424), host: fs.host, srcIp: fs.ip, user: null, domain: EDGE_R2.name, resolvedIp: EDGE_R2.ip,
      processName: "SysHealth.exe", processPath: renamedPath, pid: fsPid, parentName: "services.exe", parentPid: 708, sha256: copyHash, severity: "low", mitre: "T1572", tactic: "Command and Control",
      description: `SysHealth.exe on SRV-NXC-APP03 resolved ${EDGE_R2.name} to ${EDGE_R2.ip}.`,
    }),
    dnsRow({
      id: "nct15", ts: T(36424), on: fs, query: EDGE_R2.name, answer: EDGE_R2.ip, severity: "low", mitre: "T1572", tactic: "Command and Control",
      description: `DNS server: SRV-NXC-APP03 (${fs.ip}) looked up ${EDGE_R2.name}, answer ${EDGE_R2.ip}.`,
    }),
    csNetwork({
      companyId: CX, id: "nct16", ts: T(36425), host: fs.host, srcIp: fs.ip, user: null, remoteIp: EDGE_R2.ip, remotePort: TUNNEL_PORT, transport: "tcp",
      processName: "SysHealth.exe", processPath: renamedPath, pid: fsPid, parentName: "services.exe", parentPid: 708, sha256: copyHash, severity: "low", mitre: "T1572", tactic: "Command and Control",
      description: `SysHealth.exe on SRV-NXC-APP03 connected to ${EDGE_R2.ip}:${TUNNEL_PORT} over TCP.`,
    }),
    // ── the night: logons that come through the tunnel ──
    winLogon({
      companyId: CX, id: "nct20", ts: T(61800), host: fs.host, targetUser: it.bare, userEmail: it.email, logonType: 3, srcIp: "127.0.0.1", authPackage: "NTLM",
      workstation: unknownClient, logSource: "windows_security", severity: "medium", mitre: "T1021.001", tactic: "Lateral Movement",
      description: `Security log 4624 on SRV-NXC-APP03: network logon (type 3, NTLM) for l.ferreira from 127.0.0.1, workstation ${unknownClient}.`,
    }),
    winLogon({
      companyId: CX, id: "nct21", ts: T(61803), host: fs.host, targetUser: it.bare, userEmail: it.email, logonType: 10, srcIp: "127.0.0.1", authPackage: "Negotiate",
      logonProcess: "User32 ", processName: "C:\\Windows\\System32\\winlogon.exe", workstation: unknownClient, subjectSid: "S-1-5-18", subjectUser: `${fs.host}$`, logSource: "windows_security", severity: "medium", mitre: "T1021.001", tactic: "Lateral Movement",
      description: `Security log 4624 on SRV-NXC-APP03: Remote Desktop logon (type 10) for l.ferreira from 127.0.0.1, workstation ${unknownClient}.`,
    }),
    sentinel({
      id: "nct22", ts: T(62100), user: it.email, host: fs.host, srcIp: fs.ip, alertName: "Remote Desktop logon from a loopback address", severity: "medium",
      mitre: "T1572", tactic: "Command and Control", eventType: "auth_success",
      detail: "A Remote Desktop logon (4624 type 10) on a server recorded 127.0.0.1 as its source address. A logon that arrives through a local port forward or tunnel reaches the RDP service from the loopback address.",
      extendedProperties: { Computer: fs.host, TargetUserName: it.bare, LogonType: "10", IpAddress: "127.0.0.1", WorkstationName: unknownClient },
      description: `Sentinel analytic: Remote Desktop logon on SRV-NXC-APP03 for l.ferreira with source 127.0.0.1 and workstation ${unknownClient}.`,
    }),
    csFile({
      companyId: CX, id: "nct23", ts: T(63900), host: fs.host, srcIp: fs.ip, user: it.email, path: archive, sha256: null, size: 2_287_419_392,
      actorProcess: "7zG.exe", actorPid: 7720, actorPath: "C:\\Program Files\\7-Zip\\7zG.exe", severity: "medium", mitre: "T1560.001", tactic: "Collection",
      description: "7zG.exe in l.ferreira's session on SRV-NXC-APP03 wrote q4-ledger.7z (2.1 GB) to C:\\Users\\Public\\Documents.",
    }),
    panConnection({
      companyId: CX, id: "nct24", ts: T(67200), host: fs.host, srcIp: fs.ip, user: null, domain: EDGE_R2.name, dstIp: EDGE_R2.ip, remotePort: TUNNEL_PORT,
      app: "ssl", action: "allow", end: true, bytesOut: 2_431_884_310, bytesIn: 96_402_771, elapsedSec: 30_775, severity: "low", mitre: "T1041", tactic: "Exfiltration",
      description: `Firewall session end: SRV-NXC-APP03 to ${EDGE_R2.ip}:${TUNNEL_PORT}, app ssl, open for about eight and a half hours, 2.4 GB sent and 96 MB received.`,
    }),
  ], "inc:net-c2-tunnel:team");
}

// ══════════════════════════════════════════════════════════════════════════════
// Solo: outbound SSH on port 443 from a Linux build server, logins from localhost
// ══════════════════════════════════════════════════════════════════════════════
function sshOver443Solo(): TelemetryEvent[] {
  const T = clock("2026-11-24T13:20:00Z");
  const build = { host: "SRV-NXC-LNX07", ip: "10.10.20.87" };
  const store = { host: "SRV-NXC-LNX03", ip: "10.10.20.83" };
  const outsideLogin = "198.51.100.65", relay = "203.0.113.140", vendorGw = "198.51.100.61";
  const deployKey = "SHA256:q3Zb8wR1tLk0vYp6cN4mXe2uJh9sGd7aFo5iKz3TQwE";
  const vendorKey = "SHA256:Hn2dL8sQe5yVb1rWm7uZc4oPk9tXa6jF0gNi3EvYsDw";
  const sshPath = "/usr/bin/ssh", sshHash = makeSha256("r9-openssh-client-ubuntu-2404");
  const deployPid = 48211, vendorPid = 30117;
  const sshd = (o: { id: string; ts: string; on: { host: string; ip: string }; user: string; from: string; fp: string; severity: TelemetryEvent["severity"]; mitre?: string; tactic?: string; description: string }): TelemetryEvent => ({
    id: o.id, ts: o.ts, source: "linux_audit", vendor: "Linux auditd", event_type: "ssh_login", severity: o.severity,
    hostname: o.on.host, src_ip: o.from, dst_ip: o.on.ip, dst_port: 22, protocol: "tcp",
    ...(o.mitre ? { mitre_technique: o.mitre } : {}), ...(o.tactic ? { mitre_tactic: o.tactic } : {}),
    authentication: { method: "publickey", result: "success" },
    description: o.description,
    raw: { "sshd.event": "Accepted", "sshd.user": o.user, "sshd.client_ip": o.from, "sshd.auth_method": "publickey", "sshd.key_fingerprint": o.fp, "host.name": o.on.host, "user.name": o.user },
  });
  return withIncident([
    // ── the storage vendor's approved support tunnel (look-alike) ──
    benign(ticket({
      id: "nst01", ts: T(0), table: "change_request", number: "CHG0058812", state: "Implement", caller: "t.harris@nexacorp.com",
      shortDescription: "Storage vendor remote support session on SRV-NXC-LNX03", severity: "low",
      plan: { group: "Infrastructure", type: "normal", window: [0, 180], openedMinAgo: 1440, approval: "Approved",
        body: "Vendor case 44-81920: firmware log review on the storage controller host. IT opens the vendor's outbound support session from SRV-NXC-LNX03 to the vendor gateway 198.51.100.61 on port 22; the vendor engineer logs in as vendorsupport over that session. Session closed by IT at the end of the window." },
      description: "Change CHG0058812 (approved, Implement): storage vendor support session from SRV-NXC-LNX03 to the vendor gateway 198.51.100.61, vendor login vendorsupport.",
    }), "The approved vendor session: server, gateway, account and window are all in the change."),
    benign(csNetwork({
      companyId: CX, id: "nst02", ts: T(300), host: store.host, srcIp: store.ip, user: "svc-storage", remoteIp: vendorGw, remotePort: 22, transport: "tcp", application: "ssh",
      processName: "ssh", processPath: sshPath, cmdline: sshPath, pid: vendorPid, parentName: "bash", parentPid: 30102, sha256: sshHash, severity: "low",
      description: `ssh on SRV-NXC-LNX03 connected to ${vendorGw}:22 over TCP.`,
    }), "IT opening the vendor's support session, as CHG0058812 plans."),
    benign(sshd({
      id: "nst03", ts: T(540), on: store, user: "vendorsupport", from: "127.0.0.1", fp: vendorKey, severity: "low",
      description: "sshd on SRV-NXC-LNX03: Accepted publickey for vendorsupport from 127.0.0.1.",
    }), "The vendor engineer's login through the approved session, inside the window."),
    benign(sentinel({
      id: "nst03a", ts: T(600), host: store.host, srcIp: store.ip, severity: "medium", eventType: "auth_success", mitre: "T1572", tactic: "Command and Control",
      alertName: "SSH login from the loopback address on a server",
      detail: "sshd accepted a login whose source is 127.0.0.1 on a server. A login that arrives through a port forward or tunnel ends on the server's own loopback address.",
      startTime: T(480), endTime: T(550),
      extendedProperties: { Host: store.host, Account: "vendorsupport", SourceAddress: "127.0.0.1", AuthMethod: "publickey" },
      description: "SIEM analytic: sshd on SRV-NXC-LNX03 accepted a publickey login for vendorsupport from 127.0.0.1.",
    }), "The same rule on the approved vendor session: CHG0058812 names the server, the vendor account and the window."),
    benign(panConnection({
      companyId: CX, id: "nst04", ts: T(9900), host: store.host, srcIp: store.ip, user: null, dstIp: vendorGw, remotePort: 22,
      app: "ssh", action: "allow", end: true, bytesOut: 3_811_204, bytesIn: 1_204_633, elapsedSec: 9_600, severity: "low",
      description: `Firewall session end: SRV-NXC-LNX03 to ${vendorGw}:22, app ssh, open for about two hours and forty minutes, 3.8 MB sent.`,
    }), "The vendor session closed at the end of the CHG0058812 window."),

    // ── the build server ──
    inbound({
      id: "nst10", ts: T(28800), fromIp: outsideLogin, server: build.host, serverIp: build.ip, port: 22, app: "ssh", bytesIn: 41_220, bytesOut: 118_406, elapsedSec: 640,
      severity: "low", mitre: "T1133", tactic: "Initial Access", publishedAs: PUBLISHED_IP,
      description: `Firewall: inbound SSH session from ${outsideLogin} to SRV-NXC-LNX07 on port 22, allowed by the published build-server rule.`,
    }),
    sshd({
      id: "nst11", ts: T(28802), on: build, user: "deploy", from: outsideLogin, fp: deployKey, severity: "low", mitre: "T1078.003", tactic: "Initial Access",
      description: `sshd on SRV-NXC-LNX07: Accepted publickey for deploy from ${outsideLogin}.`,
    }),
    csNetwork({
      companyId: CX, id: "nst12", ts: T(29190), host: build.host, srcIp: build.ip, user: "deploy", remoteIp: relay, remotePort: 443, transport: "tcp", application: "ssh",
      processName: "ssh", processPath: sshPath, cmdline: sshPath, pid: deployPid, parentName: "bash", parentPid: 48170, sha256: sshHash, severity: "low", mitre: "T1572", tactic: "Command and Control",
      description: `ssh on SRV-NXC-LNX07 connected to ${relay}:443 over TCP.`,
    }),
    sshd({
      id: "nst13", ts: T(50400), on: build, user: "deploy", from: "127.0.0.1", fp: deployKey, severity: "low", mitre: "T1021.004", tactic: "Lateral Movement",
      description: "sshd on SRV-NXC-LNX07: Accepted publickey for deploy from 127.0.0.1.",
    }),
    sentinel({
      id: "nst13a", ts: T(50460), host: build.host, srcIp: build.ip, severity: "medium", eventType: "auth_success", mitre: "T1572", tactic: "Command and Control",
      alertName: "SSH login from the loopback address on a server",
      detail: "sshd accepted a login whose source is 127.0.0.1 on a server. A login that arrives through a port forward or tunnel ends on the server's own loopback address.",
      startTime: T(50340), endTime: T(50410),
      extendedProperties: { Host: build.host, Account: "deploy", SourceAddress: "127.0.0.1", AuthMethod: "publickey" },
      description: "SIEM analytic: sshd on SRV-NXC-LNX07 accepted a publickey login for deploy from 127.0.0.1.",
    }),
    {
      id: "nst14", ts: T(50700), source: "linux_audit", vendor: "Linux auditd", event_type: "linux_cron", severity: "medium",
      hostname: build.host, user_email: "deploy", mitre_technique: "T1053.003", mitre_tactic: "Persistence",
      process: { pid: 51230, name: "crontab", path: "/usr/bin/crontab", user: "deploy" },
      file: { name: "deploy", path: "/var/spool/cron/crontabs/deploy" },
      description: "auditd on SRV-NXC-LNX07: crontab wrote /var/spool/cron/crontabs/deploy for the deploy account.",
      raw: { "data.audit.type": "PATH", "data.audit.exe": "/usr/bin/crontab", "data.audit.key": "cron", "data.audit.file.name": "/var/spool/cron/crontabs/deploy", "data.audit.file.nametype": "CREATE", "data.audit.file.mode": "0100600", "host.name": build.host, "user.name": "deploy" },
    },
    sshd({
      id: "nst15", ts: T(137100), on: build, user: "deploy", from: "127.0.0.1", fp: deployKey, severity: "low", mitre: "T1021.004", tactic: "Lateral Movement",
      description: "sshd on SRV-NXC-LNX07: Accepted publickey for deploy from 127.0.0.1, the following night.",
    }),
    panConnection({
      companyId: CX, id: "nst16", ts: T(140400), host: build.host, srcIp: build.ip, user: null, dstIp: relay, remotePort: 443,
      app: "ssh", action: "allow", end: true, bytesOut: 742_118_402, bytesIn: 19_330_871, elapsedSec: 111_210, severity: "low", mitre: "T1572", tactic: "Command and Control",
      description: `Firewall session end: SRV-NXC-LNX07 to ${relay}:443, app ssh on the HTTPS port, open for about thirty-one hours, 742 MB sent.`,
    }),
  ], "inc:net-c2-tunnel:solo");
}

const LINUX_SHOPS = ["rocketstack"];

export const NET_C2_TUNNEL_STORIES: AiStoryDef[] = [
  { id: "net-c2-tunnel-connector-rdp-loopback", title: "Renamed Tunnel Connector on an Application Server, Remote Desktop from Loopback",
    complexity: "advanced", family: "net-c2-tunnel", mode: "team", companies: ["nexacorp", "medcore"], seat: "it", ownServers: true, events: connectorTeam() },
  { id: "net-c2-tunnel-ssh-over-443", title: "Outbound SSH on Port 443 from a Linux Build Server, Logins from Localhost",
    complexity: "core", family: "net-c2-tunnel", mode: "solo", companies: LINUX_SHOPS, ownServers: true, events: authoredFor("rocketstack", sshOver443Solo()) },
];
