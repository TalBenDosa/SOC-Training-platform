/**
 * Solo round 8, lateral movement: two single-player attacks that spread and succeed, told from the defender's side
 * (the records the company's own products wrote). Each is authored on NexaCorp and re-homed per company by
 * instantiateStory; EDR rows are authored as Falcon and relabelled to the company's product.
 *
 *  1. lat-local-admin-reuse (advanced, on-premises AD shops)
 *     One workstation's local SAM hive is saved, and the built-in local Administrator's password, the same on every
 *     desktop (no per-device local password management), opens three more desktops over NTLM. On each, ADMIN$ is
 *     written and a service is installed from Windows\Temp (the remote-service pattern), so the EDR raises the same
 *     file on several hosts. On the finance desktop the EDR kills a read of LSASS memory; the spread goes on, and on
 *     the accounts desktop a new local account is created and added to Administrators. Look-alikes: the
 *     Configuration Manager client push (ADMIN$ and a ccmsetup service, with a domain account over Kerberos), and an
 *     IT technician's remote desktop session to a finance desktop under a ticket.
 *
 *  2. lat-winrm-hop-chain (advanced, on-premises AD shops)
 *     An IT support account's remote desktop session from the VPN pool late at night opens WinRM sessions in a chain:
 *     workstation to the jump server, jump server to the SQL server, SQL server to the backup server. Each hop is a
 *     Kerberos network logon followed by wsmprovhost.exe children (discovery, a database backup to Temp, the backup
 *     read over C$ from the jump server, then shadow copy deletion on the backup server, which the EDR kills). The
 *     database copy leaves the network from the jump server. Look-alike: the same account's monthly patch check from
 *     the jump server to the SQL server in business hours under a change.
 *
 * Effects only: command lines are what the products record, with no credential, hash value or working tool.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import { makeSha256 } from "@/lib/sim/iocs";
import { csAlert, csFile, csNetwork, csProcess, csProcessAccess } from "@/lib/sim/emitters/crowdstrike";
import { sentinelAlert } from "@/lib/sim/emitters/sentinel";
import { domainSidFor, logonIdFor, winAccountCreate, winDetailedShareAccess, winGroupMemberAdd, winLogon, winServiceInstall } from "@/lib/sim/emitters/windowsSecurity";
import { ticket } from "../ai-stories/wave4-shared";
import type { AiStoryDef } from "../ai-stories/wave2";
import { AD_COMPANIES, clock, incident, lookalike } from "../core-stories/_kit";

const cx = "nexacorp";
const D = "nexacorp.com";
const CMD = "C:\\Windows\\System32\\cmd.exe";
const PS = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
const SERVICES = "C:\\Windows\\System32\\services.exe";
const WSMP = "C:\\Windows\\System32\\wsmprovhost.exe";
const MS = "Microsoft Corporation";
const SYSTEM = "NT AUTHORITY\\SYSTEM";
export const R8_HASH = {
  cmd: makeSha256("windows_cmd_exe_signed_microsoft"),
  ps: makeSha256("windows_powershell_v1_signed_microsoft"),
  reg: makeSha256("windows_reg_exe_signed_microsoft"),
  net: makeSha256("windows_net_exe_signed_microsoft"),
  wsmp: makeSha256("windows_wsmprovhost_exe_signed_microsoft"),
};
const H = R8_HASH;
const em = (u: string) => `${u}@${D}`;
/** Extra native fields on an emitted record (fields the emitter has no option for). */
export const withData = (e: TelemetryEvent, data: Record<string, string>): TelemetryEvent =>
  ({ ...e, raw: { ...e.raw, ...Object.fromEntries(Object.entries(data).map(([k, v]) => [`winlog.event_data.${k}`, v])) } });
/** RDP / console logons are made by winlogon.exe (4624 ProcessName). */
export const WINLOGON = "C:\\Windows\\System32\\winlogon.exe";
/** A workstation's own SID (machine-local accounts), per host: S-1-5-21-a-b-c with the account's RID. */
export function localSid(host: string, rid: number): string {
  const h = makeSha256(`machine-sid:${host}`);
  const part = (i: number) => String(parseInt(h.slice(i * 8, i * 8 + 8), 16) % 4_000_000_000);
  return `S-1-5-21-${part(0)}-${part(1)}-${part(2)}-${rid}`;
}

// ══════════════════════════════════════════════════════════════════════════════
// 1. lat-local-admin-reuse
// ══════════════════════════════════════════════════════════════════════════════
function localAdminReuse(): TelemetryEvent[] {
  const T = clock("2026-11-26T21:20:00Z");
  const user = "a.kaplan";
  const foot = { host: "WS-MKT-3301", ip: "10.10.20.33" };
  const hr = { host: "WS-HR-1182", ip: "10.10.20.82" };
  const fin = { host: "WS-FIN-2847", ip: "10.10.20.14" };
  const acc = { host: "WS-ACC-4477", ip: "10.10.20.77" };
  const tech = "l.ferreira", techWs = { ip: "10.10.20.44" };
  const svcName = "WinUpdSvc", svcFile = "winupdsvc.exe";
  const svcPath = `C:\\Windows\\Temp\\${svcFile}`;
  const svcHash = makeSha256("r8-lat-local-admin-svc-binary");
  const sam = "C:\\Users\\Public\\Documents\\m.dat", sysHive = "C:\\Users\\Public\\Documents\\s.dat";
  const ccm = "C:\\Windows\\ccmsetup\\ccmsetup.exe";
  const NEWADMIN_CMD = "cmd.exe /c net user helpdesk.local /add & net localgroup Administrators helpdesk.local /add";

  /** One hop: the reused local Administrator's NTLM network logon, ADMIN$ write, the service, its process, the EDR alert. */
  const hop = (p: string, at: number, to: { host: string; ip: string }, pid: number): TelemetryEvent[] => [
    // The built-in Administrator (RID 500) is exempt from UAC remote restrictions: its network logon gets a full token.
    withData(winLogon({
      companyId: cx, id: `${p}a`, ts: T(at), host: to.host, targetUser: "Administrator", targetSid: localSid(to.host, 500), domain: to.host, userEmail: null,
      logonType: 3, srcIp: foot.ip, workstation: foot.host, authPackage: "NTLM", lmPackage: "NTLM V2", keyLength: "128", logonProcess: "NtLmSsp ", logonId: logonIdFor(`${p}a`),
      logSource: "windows_security", severity: "medium", mitre: "T1078.003", tactic: "Lateral Movement",
      description: `Security log 4624 on ${to.host}: network logon for the local account ${to.host}\\Administrator from ${foot.host} (${foot.ip}) using NTLM.`,
    }), { ElevatedToken: "%%1842" }),
    winDetailedShareAccess({
      companyId: cx, id: `${p}b`, ts: T(at + 3), host: to.host, targetUser: "Administrator", targetSid: localSid(to.host, 500), domain: to.host, userEmail: null, srcIp: foot.ip,
      subjectLogonId: logonIdFor(`${p}a`),
      shareName: "\\\\*\\ADMIN$", shareLocalPath: "\\??\\C:\\Windows", relativeTargetName: `Temp\\${svcFile}`, accessMask: "0x2", accessList: "%%4417",
      logSource: "windows_security", severity: "high", mitre: "T1021.002", tactic: "Lateral Movement",
      description: `Security log 5145 on ${to.host}: the local Administrator wrote Temp\\${svcFile} on ADMIN$ from ${foot.ip}.`,
    }),
    winServiceInstall({
      companyId: cx, id: `${p}c`, ts: T(at + 6), host: to.host, targetUser: "Administrator", domain: to.host, userEmail: null,
      serviceName: svcName, imagePath: `%SystemRoot%\\Temp\\${svcFile}`, startType: "demand start", installerSid: localSid(to.host, 500),
      logSource: "windows_security", severity: "high", mitre: "T1569.002", tactic: "Execution",
      description: `System log 7045 on ${to.host}: service ${svcName} installed with image %SystemRoot%\\Temp\\${svcFile}, start type demand start, account LocalSystem.`,
    }),
    csProcess({
      companyId: cx, id: `${p}d`, ts: T(at + 7), host: to.host, user: SYSTEM, srcIp: to.ip, processName: svcFile, pid, processPath: svcPath, cmdline: svcPath,
      parentName: "services.exe", parentPid: 712, sha256: svcHash, signed: false, runAsUser: SYSTEM, integrity: "system",
      severity: "high", mitre: "T1569.002", tactic: "Execution",
      description: `${svcFile}, an unsigned file in C:\\Windows\\Temp, started by services.exe as SYSTEM on ${to.host}.`,
    }),
    csAlert({
      companyId: cx, id: `${p}e`, ts: T(at + 9), host: to.host, user: SYSTEM, srcIp: to.ip, threatName: "RemoteServiceFromAdminShare",
      detail: "A remote network logon with a local administrator account was followed by a file written to ADMIN$ and a service started from it.",
      severity: "high", action: "detected", mitre: "T1021.002", tactic: "Lateral Movement", technique: "SMB/Windows Admin Shares",
      processName: svcFile, processPath: svcPath, cmdline: svcPath, sha256: svcHash, pid, parentPath: SERVICES, runAsUser: SYSTEM,
      description: `EDR detection on ${to.host}: remote service execution after a local Administrator network logon from ${foot.host}; ${svcFile} running as SYSTEM. Not blocked.`,
    }),
  ];
  const child = (id: string, at: number, on: { host: string; ip: string }, pid: number, parentPid: number, cmdline: string, mitre: string, tactic: string, description: string): TelemetryEvent =>
    csProcess({ companyId: cx, id, ts: T(at), host: on.host, user: SYSTEM, srcIp: on.ip, processName: "cmd.exe", pid, processPath: CMD, cmdline,
      parentName: svcFile, parentPid, sha256: H.cmd, signed: true, signatureSubject: MS, runAsUser: SYSTEM, integrity: "system",
      severity: "medium", mitre, tactic, description });

  return incident("inc:r8:lat-local-admin-reuse", [
    // ── Look-alike A: Configuration Manager client push to the HR desktop (domain account, Kerberos, ccmsetup) ──
    lookalike(winLogon({
      companyId: cx, id: "lla00", ts: T(-30_000), host: hr.host, targetUser: "svc-deploy", logonType: 3, srcIp: "10.10.20.60", authPackage: "Kerberos", logonProcess: "Kerberos",
      logSource: "windows_security", severity: "low",
      description: `Security log 4624 on ${hr.host}: network logon for NEXACORP\\svc-deploy from the Configuration Manager site server (10.10.20.60) using Kerberos.`,
    }), "Configuration Manager client push: the site's domain push account, over Kerberos, from the site server, in working hours."),
    lookalike(winDetailedShareAccess({
      companyId: cx, id: "lla01", ts: T(-29_996), host: hr.host, targetUser: "svc-deploy", srcIp: "10.10.20.60",
      shareName: "\\\\*\\ADMIN$", shareLocalPath: "\\??\\C:\\Windows", relativeTargetName: "ccmsetup\\ccmsetup.exe", accessMask: "0x2", accessList: "%%4417",
      logSource: "windows_security", severity: "low",
      description: `Security log 5145 on ${hr.host}: svc-deploy wrote ccmsetup\\ccmsetup.exe on ADMIN$ from 10.10.20.60.`,
    }), "Client push copies ccmsetup.exe to ADMIN$\\ccmsetup by design; the file is Microsoft-signed and the folder is the product's own."),
    lookalike(winServiceInstall({
      // 7045 names the service and its image only (the installer is a SID in the System element), and client push
      // starts ccmsetup as a service with the settings file it copied next to it.
      companyId: cx, id: "lla02", ts: T(-29_990), host: hr.host, targetUser: "svc-deploy", userEmail: null, serviceName: "ccmsetup", imagePath: `"${ccm}" /runservice /config:MobileClient.tcf`, startType: "auto start",
      installerSid: domainSidFor(cx, "svc-deploy"), logSource: "windows_security", severity: "low",
      description: `System log 7045 on ${hr.host}: service ccmsetup installed with image ${ccm}, account LocalSystem.`,
    }), "The ccmsetup service that client push creates to install the Configuration Manager agent, from its documented path."),
    // ── Look-alike B: an IT technician's remote desktop session to a finance desktop under a ticket ──
    lookalike(ticket({ id: "lla03", ts: T(-26_400), table: "incident", number: "INC0091274", state: "In Progress", caller: em("j.chen"), severity: "informational",
      shortDescription: "Excel add-in crashes on start",
      plan: { group: "IT Support", type: "normal", window: [-5, 60], openedMinAgo: 95, body: "Finance add-in crashes when Excel starts on WS-FIN-2847. Assigned to l.ferreira, remote session agreed with the user." },
      description: "ServiceNow incident INC0091274 (In Progress): Excel add-in crash on WS-FIN-2847, assigned to l.ferreira, remote session agreed with the user." }),
      "The ticket that explains the technician's session: opened by the user, assigned to IT Support."),
    lookalike(winLogon({
      companyId: cx, id: "lla04", ts: T(-26_100), host: fin.host, targetUser: tech, logonType: 10, srcIp: techWs.ip, authPackage: "Negotiate", logonProcess: "User32 ", processName: WINLOGON,
      logSource: "windows_security", severity: "low",
      description: `Security log 4624 on ${fin.host}: remote desktop logon for NEXACORP\\${tech} from ${techWs.ip}, the technician's own desktop.`,
    }), "An IT Support technician's own domain account, from her own desktop, in working hours, against an open ticket for that desktop."),

    // ── Attack: the local SAM hive is saved on the marketing desktop ──
    csProcess({
      companyId: cx, id: "lla10", ts: T(0), host: foot.host, user: em(user), srcIp: foot.ip, processName: "reg.exe", pid: 7712, processPath: "C:\\Windows\\System32\\reg.exe",
      cmdline: `reg.exe save HKLM\\SAM ${sam} /y`, parentName: "powershell.exe", parentPid: 7604, sha256: H.reg, signed: true, signatureSubject: MS, integrity: "high",
      severity: "high", mitre: "T1003.002", tactic: "Credential Access",
      description: `reg.exe on ${foot.host} saved the local SAM hive to ${sam}, from an elevated PowerShell in a.kaplan's session at 21:20 UTC.`,
    }),
    csAlert({
      companyId: cx, id: "lla11", ts: T(2), host: foot.host, user: em(user), srcIp: foot.ip, threatName: "CredentialDumpingSamHive",
      detail: "A process saved the SAM registry hive to a file, which exposes local account password hashes.",
      severity: "high", action: "detected", mitre: "T1003.002", tactic: "Credential Access", technique: "Security Account Manager",
      processName: "reg.exe", processPath: "C:\\Windows\\System32\\reg.exe", cmdline: `reg.exe save HKLM\\SAM ${sam} /y`, sha256: H.reg, pid: 7712, parentPath: PS,
      description: `EDR detection on ${foot.host}: the SAM hive was saved to a file by reg.exe in a.kaplan's session. Not blocked.`,
    }),

    csProcess({
      companyId: cx, id: "lla12", ts: T(9), host: foot.host, user: em(user), srcIp: foot.ip, processName: "reg.exe", pid: 7730, processPath: "C:\\Windows\\System32\\reg.exe",
      cmdline: `reg.exe save HKLM\\SYSTEM ${sysHive} /y`, parentName: "powershell.exe", parentPid: 7604, sha256: H.reg, signed: true, signatureSubject: MS, integrity: "high",
      severity: "high", mitre: "T1003.002", tactic: "Credential Access",
      description: `reg.exe on ${foot.host} saved the SYSTEM hive (which holds the key the SAM hashes are encrypted with) to ${sysHive}, seconds after the SAM hive.`,
    }),

    // ── Hop 1: HR desktop ──
    ...hop("lla2", 340, hr, 5120),
    child("lla26", 372, hr, 5188, 5120, "cmd.exe /c whoami /groups & query user", "T1033", "Discovery",
      `cmd.exe started by ${svcFile} on ${hr.host} as SYSTEM listed the token groups and the signed-in users.`),

    // ── Hop 2: finance desktop; the EDR kills the read of LSASS memory, the spread goes on ──
    ...hop("lla3", 610, fin, 6344),
    csProcessAccess({
      companyId: cx, id: "lla36", ts: T(650), host: fin.host, user: SYSTEM, srcIp: fin.ip, processName: svcFile, processPath: svcPath, pid: 6344, sha256: svcHash, signed: false,
      parentName: "services.exe", parentPid: 712, targetProcess: "lsass.exe", targetPid: 744, grantedAccess: "0x1010", api: "OpenProcess",
      severity: "high", mitre: "T1003.001", tactic: "Credential Access",
      description: `${svcFile} (SYSTEM) on ${fin.host} opened lsass.exe with access 0x1010 (query and read memory).`,
    }),
    csAlert({
      companyId: cx, id: "lla37", ts: T(651), host: fin.host, user: SYSTEM, srcIp: fin.ip, threatName: "Suspicious access to LSASS service",
      detail: "An unsigned process running as SYSTEM read the memory of lsass.exe; the process was terminated.",
      severity: "critical", action: "killed", mitre: "T1003.001", tactic: "Credential Access", technique: "LSASS Memory",
      processName: svcFile, processPath: svcPath, cmdline: svcPath, sha256: svcHash, pid: 6344, parentPath: SERVICES, runAsUser: SYSTEM,
      description: `EDR prevention on ${fin.host}: ${svcFile} was killed while reading lsass.exe memory.`,
    }),
    sentinelAlert({
      companyId: cx, id: "lla38", ts: T(700), user: "Administrator", host: fin.host, srcIp: foot.ip, alertName: "Same local administrator account signed in to several workstations over NTLM",
      severity: "high", subject: "identity", mitre: "T1078.003", tactic: "Lateral Movement",
      detail: "Network logons with the built-in local Administrator account from one source workstation reached more than one other workstation within fifteen minutes.",
      extendedProperties: { Account: "Administrator", SourceWorkstation: foot.host, TargetHosts: [hr.host, fin.host], AuthenticationPackage: "NTLM" },
      description: `Microsoft Sentinel: the local Administrator account logged on over NTLM from ${foot.host} to ${hr.host} and ${fin.host}.`,
    }),

    // ── Hop 3: accounts desktop; a new local administrator is created there ──
    ...hop("lla4", 1020, acc, 4416),
    child("lla46", 1045, acc, 4480, 4416, NEWADMIN_CMD, "T1136.001", "Persistence",
      `cmd.exe started by ${svcFile} on ${acc.host} as SYSTEM created the local account helpdesk.local and added it to the local Administrators group.`),
    withData(winAccountCreate({
      companyId: cx, id: "lla47", ts: T(1046), host: acc.host, targetUser: "helpdesk.local", targetSid: localSid(acc.host, 1003), domain: acc.host, userEmail: null,
      subjectUser: `${acc.host}$`, subjectSid: "S-1-5-18", samAccountName: "helpdesk.local", upn: "-", displayName: "%%1793", severity: "high", mitre: "T1136.001", tactic: "Persistence",
      description: `Security log 4720 on ${acc.host}: the local account helpdesk.local was created by SYSTEM.`,
    }), { SubjectDomainName: "NEXACORP", SubjectLogonId: "0x3e7" }),
    withData(winGroupMemberAdd({
      companyId: cx, id: "lla49", ts: T(1047), host: acc.host, eventId: "4732", targetUser: "helpdesk.local", userEmail: null, domain: acc.host,
      subjectUser: `${acc.host}$`, subjectSid: "S-1-5-18", memberName: "-", memberSid: localSid(acc.host, 1003),
      groupName: "Administrators", groupDomain: "Builtin", groupSid: "S-1-5-32-544", severity: "high", mitre: "T1098", tactic: "Persistence",
      description: `Security log 4732 on ${acc.host}: helpdesk.local was added to the local Administrators group by SYSTEM.`,
    }), { SubjectDomainName: "NEXACORP", SubjectLogonId: "0x3e7" }),
    csAlert({
      companyId: cx, id: "lla4f", ts: T(1049), host: acc.host, user: SYSTEM, srcIp: acc.ip, threatName: "LocalAdminAccountCreatedByService",
      detail: "A process started by a newly installed service created a local account and added it to the local Administrators group.",
      severity: "high", action: "detected", mitre: "T1136.001", tactic: "Persistence", technique: "Local Account",
      processName: "cmd.exe", processPath: CMD, cmdline: NEWADMIN_CMD, sha256: H.cmd, pid: 4480, parentPath: svcPath, runAsUser: SYSTEM,
      description: `EDR detection on ${acc.host}: a new local account helpdesk.local was added to Administrators by a child of ${svcFile}. Not blocked.`,
    }),
  ]);
}

// ══════════════════════════════════════════════════════════════════════════════
// 2. lat-winrm-hop-chain
// ══════════════════════════════════════════════════════════════════════════════
function winrmHopChain(): TelemetryEvent[] {
  const T = clock("2026-11-27T23:05:00Z");
  const user = "l.ferreira";
  const ws = { host: "WS-OPS-2214", ip: "10.10.20.44" };
  const jmp = { host: "SRV-NXC-JMP01", ip: "10.10.20.70" };
  const sql = { host: "SRV-NXC-SQL01", ip: "10.10.20.71" };
  const bkp = { host: "SRV-NXC-BKP01", ip: "10.10.20.72" };
  const vpn = "10.10.200.57";
  const out = "203.0.113.84";
  const bak = "C:\\Windows\\Temp\\pr_2611.bak";
  const SQLCMD = "C:\\Program Files\\Microsoft SQL Server\\Client SDK\\ODBC\\170\\Tools\\Binn\\SQLCMD.EXE";
  const sqlHash = makeSha256("mssql_sqlcmd_exe_signed_microsoft");
  const VSS = "C:\\Windows\\System32\\vssadmin.exe", vssHash = makeSha256("windows_vssadmin_exe_signed_microsoft");
  const backupCmd = `SQLCMD.EXE -S localhost -E -Q "BACKUP DATABASE [Payroll] TO DISK = N'${bak}' WITH COPY_ONLY, COMPRESSION"`;

  /** One WinRM hop: the Kerberos network logon on the target and the WinRM plugin host started for it. */
  const land = (p: string, at: number, from: { host: string; ip: string }, to: { host: string; ip: string }, pid: number): TelemetryEvent[] => [
    winLogon({
      companyId: cx, id: `${p}a`, ts: T(at), host: to.host, targetUser: user, logonType: 3, srcIp: from.ip, authPackage: "Kerberos", logonProcess: "Kerberos",
      logSource: "windows_security", severity: "medium", mitre: "T1021.006", tactic: "Lateral Movement",
      description: `Security log 4624 on ${to.host}: network logon for NEXACORP\\${user} from ${from.host} (${from.ip}) using Kerberos.`,
    }),
    csProcess({
      companyId: cx, id: `${p}b`, ts: T(at + 1), host: to.host, user: em(user), srcIp: to.ip, processName: "wsmprovhost.exe", pid, processPath: WSMP, cmdline: `${WSMP} -Embedding`,
      parentName: "svchost.exe", parentPid: 904, sha256: H.wsmp, signed: true, signatureSubject: MS, integrity: "high", severity: "medium", mitre: "T1021.006", tactic: "Lateral Movement",
      description: `wsmprovhost.exe (the WinRM PowerShell host) started on ${to.host} for ${user}'s remote session from ${from.host}.`,
    }),
  ];
  const sub = (id: string, at: number, on: { host: string; ip: string }, pid: number, parentPid: number, name: string, path: string, hash: string, cmdline: string,
    severity: TelemetryEvent["severity"], mitre: string, tactic: string, description: string): TelemetryEvent =>
    csProcess({ companyId: cx, id, ts: T(at), host: on.host, user: em(user), srcIp: on.ip, processName: name, pid, processPath: path, cmdline, parentName: "wsmprovhost.exe", parentPid,
      sha256: hash, signed: true, signatureSubject: MS, integrity: "high", severity, mitre, tactic, description });

  return incident("inc:r8:lat-winrm-hop-chain", [
    // ── Look-alike: the monthly patch check from the jump server to the SQL server under a change ──
    lookalike(ticket({ id: "lwh00", ts: T(-48_600), table: "change_request", number: "CHG0067311", state: "Implement", caller: em(user), severity: "informational",
      shortDescription: "Monthly patch compliance check, database tier", eventType: "policy_modification",
      plan: { group: "Infrastructure", type: "standard", window: [-10, 90], openedMinAgo: 4320, body: "Standard change: list installed updates on the database tier from the jump server with PowerShell remoting and record the results in the patch tracker." },
      description: "ServiceNow change CHG0067311 (Implement): monthly patch compliance check of the database tier from the jump server." }),
      "The standard change that covers the patch check, raised days before."),
    lookalike(winLogon({
      companyId: cx, id: "lwh01", ts: T(-48_300), host: sql.host, targetUser: user, logonType: 3, srcIp: jmp.ip, authPackage: "Kerberos", logonProcess: "Kerberos",
      logSource: "windows_security", severity: "low",
      description: `Security log 4624 on ${sql.host}: network logon for NEXACORP\\${user} from ${jmp.host} (${jmp.ip}) using Kerberos, at 09:40 UTC.`,
    }), "The patch check under CHG0067311: from the jump server, in working hours."),
    lookalike(csProcess({
      companyId: cx, id: "lwh02", ts: T(-48_298), host: sql.host, user: em(user), srcIp: sql.ip, processName: "wsmprovhost.exe", pid: 3108, processPath: WSMP, cmdline: `${WSMP} -Embedding`,
      parentName: "svchost.exe", parentPid: 904, sha256: H.wsmp, signed: true, signatureSubject: MS, integrity: "high", severity: "low",
      description: `wsmprovhost.exe started on ${sql.host} for ${user}'s remote session from ${jmp.host}, during the patch check.`,
    }), "The same WinRM host process, from the jump server, during the change window, with no discovery or backup under it."),

    // ── Attack: a late remote desktop session on the IT desktop from the VPN pool ──
    winLogon({
      companyId: cx, id: "lwh10", ts: T(0), host: ws.host, targetUser: user, logonType: 10, srcIp: vpn, authPackage: "Negotiate", logonProcess: "User32 ", processName: WINLOGON,
      logSource: "windows_security", severity: "medium", mitre: "T1021.001", tactic: "Lateral Movement",
      description: `Security log 4624 on ${ws.host}: remote desktop logon for ${user} from ${vpn}, an address in the VPN pool, at 23:05 UTC.`,
    }),
    csProcess({ companyId: cx, id: "lwh11", ts: T(140), host: ws.host, user: em(user), srcIp: ws.ip, processName: "powershell.exe", pid: 8840, processPath: PS,
      cmdline: `powershell.exe -NoProfile -Command "Invoke-Command -ComputerName ${jmp.host} -ScriptBlock { hostname; whoami /groups; Get-LocalGroupMember Administrators }"`,
      parentName: "explorer.exe", parentPid: 5520, sha256: H.ps, signed: true, signatureSubject: MS, integrity: "medium", severity: "medium", mitre: "T1021.006", tactic: "Lateral Movement",
      description: `PowerShell on ${ws.host} ran a remote command on ${jmp.host} listing its name, the caller's groups and the local Administrators.` }),

    // ── Hop 1: the jump server ──
    ...land("lwh2", 142, ws, jmp, 4120),
    sub("lwh23", 150, jmp, 4188, 4120, "nltest.exe", "C:\\Windows\\System32\\nltest.exe", makeSha256("windows_nltest_exe_signed_microsoft"), "nltest.exe /dclist:nexacorp.com",
      "medium", "T1018", "Discovery", `nltest.exe under wsmprovhost.exe on ${jmp.host} listed the domain controllers.`),
    sub("lwh24", 158, jmp, 4210, 4120, "net.exe", "C:\\Windows\\System32\\net.exe", H.net, "net.exe group \"SQL Admins\" /domain",
      "medium", "T1069.002", "Discovery", `net.exe under wsmprovhost.exe on ${jmp.host} listed the domain group SQL Admins.`),
    csAlert({
      companyId: cx, id: "lwh25", ts: T(160), host: jmp.host, user: em(user), srcIp: jmp.ip, threatName: "RemotePowerShellDiscoveryChain",
      detail: "A WinRM remote session ran several discovery commands in under a minute, outside the account's usual hours.",
      severity: "high", action: "detected", mitre: "T1021.006", tactic: "Lateral Movement", technique: "Windows Remote Management",
      processName: "net.exe", processPath: "C:\\Windows\\System32\\net.exe", cmdline: "net.exe group \"SQL Admins\" /domain", sha256: H.net, pid: 4210, parentPath: WSMP,
      description: `EDR detection on ${jmp.host}: discovery commands in ${user}'s WinRM session from ${ws.host}. Not blocked.`,
    }),

    // ── Hop 2: the SQL server; a full database backup to Temp ──
    ...land("lwh3", 420, jmp, sql, 3360),
    sub("lwh33", 432, sql, 3402, 3360, "SQLCMD.EXE", SQLCMD, sqlHash, backupCmd,
      "high", "T1005", "Collection", `SQLCMD.EXE under wsmprovhost.exe on ${sql.host} backed up the Payroll database to ${bak} (copy only).`),
    csAlert({
      companyId: cx, id: "lwh34", ts: T(434), host: sql.host, user: em(user), srcIp: sql.ip, threatName: "DatabaseBackupToTempFromRemoteSession",
      detail: "A full database backup to a temporary folder was started from a remote PowerShell session.",
      severity: "high", action: "detected", mitre: "T1005", tactic: "Collection", technique: "Data from Local System",
      processName: "SQLCMD.EXE", processPath: SQLCMD, cmdline: backupCmd, sha256: sqlHash, pid: 3402, parentPath: WSMP,
      description: `EDR detection on ${sql.host}: the Payroll database was backed up to Temp from ${user}'s WinRM session. Not blocked.`,
    }),
    csFile({
      companyId: cx, id: "lwh35", ts: T(470), host: sql.host, user: "NT SERVICE\\MSSQLSERVER", srcIp: sql.ip, path: bak, sha256: null, size: 1_843_200_000, action: "file_create",
      actorProcess: "sqlservr.exe", actorPid: 2210, actorPath: "C:\\Program Files\\Microsoft SQL Server\\MSSQL16.MSSQLSERVER\\MSSQL\\Binn\\sqlservr.exe", runAsUser: "NT SERVICE\\MSSQLSERVER",
      severity: "medium", mitre: "T1074.001", tactic: "Collection", description: `A 1.8 GB file ${bak} was written on ${sql.host} by sqlservr.exe.`,
    }),
    winDetailedShareAccess({
      companyId: cx, id: "lwh36", ts: T(560), host: sql.host, targetUser: user, srcIp: jmp.ip,
      shareName: "\\\\*\\C$", shareLocalPath: "\\??\\C:\\", relativeTargetName: "Windows\\Temp\\pr_2611.bak", accessMask: "0x1", accessList: "%%4416",
      logSource: "windows_security", severity: "high", mitre: "T1039", tactic: "Collection",
      description: `Security log 5145 on ${sql.host}: ${user} read Windows\\Temp\\pr_2611.bak over C$ from ${jmp.host} (${jmp.ip}).`,
    }),

    // ── Hop 3: the backup server; shadow copy deletion is killed ──
    ...land("lwh4", 780, sql, bkp, 2944),
    sub("lwh43", 790, bkp, 3010, 2944, "vssadmin.exe", VSS, vssHash, "vssadmin.exe delete shadows /all /quiet",
      "critical", "T1490", "Impact", `vssadmin.exe under wsmprovhost.exe on ${bkp.host} tried to delete all shadow copies.`),
    csAlert({
      companyId: cx, id: "lwh44", ts: T(791), host: bkp.host, user: em(user), srcIp: bkp.ip, threatName: "ShadowCopyDeletion",
      detail: "A process tried to delete all volume shadow copies, a step that precedes ransomware; the process was terminated.",
      severity: "critical", action: "killed", mitre: "T1490", tactic: "Impact", technique: "Inhibit System Recovery",
      processName: "vssadmin.exe", processPath: VSS, cmdline: "vssadmin.exe delete shadows /all /quiet", sha256: vssHash, pid: 3010, parentPath: WSMP,
      description: `EDR prevention on ${bkp.host}: vssadmin.exe was killed while deleting shadow copies in ${user}'s WinRM session.`,
    }),
    sentinelAlert({
      companyId: cx, id: "lwh45", ts: T(840), user: em(user), host: bkp.host, srcIp: sql.ip, alertName: "Chained remote PowerShell sessions across servers",
      severity: "high", subject: "identity", mitre: "T1021.006", tactic: "Lateral Movement",
      detail: "One account opened WinRM sessions from a workstation to a server and onward from that server to two more within fifteen minutes, outside working hours.",
      extendedProperties: { Account: user, Path: [ws.host, jmp.host, sql.host, bkp.host], FirstHop: ws.host },
      description: `Microsoft Sentinel: ${user}'s WinRM sessions went ${ws.host} to ${jmp.host} to ${sql.host} to ${bkp.host} in fifteen minutes.`,
    }),

    // ── The database copy leaves from the jump server ──
    csNetwork({
      companyId: cx, id: "lwh50", ts: T(1080), host: jmp.host, user: em(user), srcIp: jmp.ip, remoteIp: out, remotePort: 443, direction: "outbound", application: "tls",
      processName: "powershell.exe", processPath: PS, pid: 4302, parentName: "wsmprovhost.exe", parentPid: 4120, sha256: H.ps, bytesOut: 1_843_900_000, bytesIn: 48_200,
      severity: "high", mitre: "T1048.002", tactic: "Exfiltration",
      description: `PowerShell under wsmprovhost.exe on ${jmp.host} sent 1.8 GB to ${out}:443, matching the size of the Payroll backup.`,
    }),
  ]);
}

export const SOLO_R8_LATERAL: AiStoryDef[] = [
  {
    id: "lat-local-admin-reuse",
    title: "One Local Administrator Password on Every Desktop: Three Workstations in Twenty Minutes",
    complexity: "advanced", mode: "solo", companies: AD_COMPANIES,
    events: localAdminReuse(),
  },
  {
    id: "lat-winrm-hop-chain",
    title: "Late-Night Remote PowerShell Chain: Jump Server, SQL Server, Backup Server",
    complexity: "advanced", mode: "solo", companies: AD_COMPANIES, seat: "it", ownServers: true,
    events: winrmHopChain(),
  },
];
