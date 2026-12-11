/**
 * Solo round 8, privilege escalation: two single-player attacks that gain rights and use them, told from the
 * defender's side (the records the company's own products wrote). Authored on NexaCorp and re-homed per company by
 * instantiateStory; EDR rows are authored as Falcon and relabelled to the company's product.
 *
 *  1. pe-weak-service-system (core, on-premises AD shops, a finance desktop)
 *     A third-party sync agent runs as LocalSystem from a Program Files folder that standard users can modify, and its
 *     service lets any signed-in user stop and start it. A standard user's PowerShell checks the folder rights,
 *     renames the vendor binary and writes an unsigned one in its place, then restarts the service. services.exe now
 *     runs the unsigned file as SYSTEM; it creates a local account and adds it to Administrators. The EDR alerts on
 *     the replaced service binary and on the new administrator, and kills a SAM hive save; the new local
 *     administrator then signs in. Look-alike: the vendor's own signed updater replacing the same binary as SYSTEM
 *     four days earlier.
 *
 *  2. pe-ad-delegated-group-add (advanced, on-premises AD shops)
 *     The IT support account holds delegated Write Members on the OU that holds the server administration group (a
 *     help-desk delegation set too wide). In a late remote desktop session from the VPN pool, the account reads the
 *     group's permissions, adds itself to the group, refreshes its Kerberos tickets, and signs in to the file server
 *     with administrative rights, where it copies the finance share to a staging folder. It then removes itself from
 *     the group. The EDR alerts on the domain group change from a workstation and on the mass copy. Look-alike: the
 *     identity management service account adding an engineer to the same group under an approved access request.
 *
 * Effects only: command lines are what the products record, with no credential or working tool.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import { makeSha256 } from "@/lib/sim/iocs";
import { csAlert, csFile, csProcess } from "@/lib/sim/emitters/crowdstrike";
import { sentinelAlert } from "@/lib/sim/emitters/sentinel";
import { domainSidFor, logonIdFor, winAccountCreate, winGroupMemberAdd, winLogon, winSpecialPrivileges } from "@/lib/sim/emitters/windowsSecurity";
import { ticket } from "../ai-stories/wave4-shared";
import type { AiStoryDef } from "../ai-stories/wave2";
import { AD_COMPANIES, clock, incident, lookalike } from "../core-stories/_kit";
import { winRecord } from "../core-stories/ad";
import { R8_HASH as H, localSid, WINLOGON, withData } from "./lateral";

const cx = "nexacorp";
const D = "nexacorp.com";
const NB = "NEXACORP";
const CMD = "C:\\Windows\\System32\\cmd.exe";
const PS = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
const SC = "C:\\Windows\\System32\\sc.exe";
const MS = "Microsoft Corporation";
const SYSTEM = "NT AUTHORITY\\SYSTEM";
const DC = "SRV-NXC-DC01";
const FS = "SRV-NXC-FS01";
const em = (u: string) => `${u}@${D}`;
const scHash = makeSha256("windows_sc_exe_signed_microsoft");

// ══════════════════════════════════════════════════════════════════════════════
// 1. pe-weak-service-system
// ══════════════════════════════════════════════════════════════════════════════
function weakServiceSystem(): TelemetryEvent[] {
  const T = clock("2026-11-25T16:40:00Z");
  const user = "j.chen";
  const ws = { host: "WS-FIN-2847", ip: "10.10.20.14" };
  const dir = "C:\\Program Files\\FinTrak\\Sync";
  const bin = `${dir}\\ftsync.exe`;
  const svc = "FinTrakSync";
  const vendorHash = makeSha256("fintrak-ftsync-4.8.2-signed");
  const oldHash = makeSha256("fintrak-ftsync-4.8.1-signed");
  const swapHash = makeSha256("r8-pe-weak-service-unsigned-ftsync");
  const updater = `${dir}\\ftupdate.exe`, updHash = makeSha256("fintrak-ftupdate-signed");
  const newAdmin = "fintrak.svc";
  const newAdminCmd = `cmd.exe /c net user ${newAdmin} /add & net localgroup Administrators ${newAdmin} /add`;
  const adminLogon = logonIdFor("pws30");
  const userPs = (id: string, at: number, pid: number, cmdline: string, severity: TelemetryEvent["severity"], mitre: string, tactic: string, description: string): TelemetryEvent =>
    csProcess({ companyId: cx, id, ts: T(at), host: ws.host, user: em(user), srcIp: ws.ip, processName: "powershell.exe", pid, processPath: PS, cmdline,
      parentName: "explorer.exe", parentPid: 4012, sha256: H.ps, signed: true, signatureSubject: MS, integrity: "medium", severity, mitre, tactic, description });
  const sysChild = (id: string, at: number, pid: number, cmdline: string, mitre: string, tactic: string, description: string): TelemetryEvent =>
    csProcess({ companyId: cx, id, ts: T(at), host: ws.host, user: SYSTEM, srcIp: ws.ip, processName: "cmd.exe", pid, processPath: CMD, cmdline,
      parentName: "ftsync.exe", parentPid: 6120, sha256: H.cmd, signed: true, signatureSubject: MS, runAsUser: SYSTEM, integrity: "system", severity: "medium", mitre, tactic, description });

  return incident("inc:r8:pe-weak-service-system", [
    // ── Look-alike: the vendor's signed updater replaces the same binary as SYSTEM, four days earlier ──
    lookalike(csFile({
      companyId: cx, id: "pws00", ts: T(-345_600), host: ws.host, user: SYSTEM, srcIp: ws.ip, path: bin, sha256: vendorHash, size: 4_718_592, action: "file_modify", signed: true,
      actorProcess: "ftupdate.exe", actorPid: 3304, actorPath: updater, actorParentName: "services.exe", actorParentPid: 712, actorSha256: updHash, actorSigned: "valid", actorIntegrity: "system", runAsUser: SYSTEM,
      severity: "low", description: `ftsync.exe in ${dir} on ${ws.host} replaced by ftupdate.exe running as SYSTEM, new file signed by FinTrak Software Ltd (version 4.8.2).`,
    }), "The vendor's own signed updater, running as SYSTEM from the product folder, replacing the binary with a newer signed release."),
    lookalike(csProcess({
      companyId: cx, id: "pws01", ts: T(-345_580), host: ws.host, user: SYSTEM, srcIp: ws.ip, processName: "ftsync.exe", pid: 2896, processPath: bin, cmdline: `"${bin}" -service`,
      parentName: "services.exe", parentPid: 712, sha256: vendorHash, signed: true, signatureSubject: "FinTrak Software Ltd", runAsUser: SYSTEM, integrity: "system", severity: "low",
      description: `ftsync.exe (signed FinTrak Software Ltd) started by services.exe as SYSTEM on ${ws.host} after the update.`,
    }), "The updated sync agent restarting as its service, signed by its vendor, same hash the updater wrote."),

    // ── Attack: a standard user reads the folder rights and the service configuration ──
    userPs("pws10", 0, 7340, `powershell.exe -NoProfile -Command "icacls '${dir}'; sc.exe qc ${svc}; sc.exe sdshow ${svc}"`, "medium", "T1007", "Discovery",
      `PowerShell in j.chen's session on ${ws.host} listed the permissions of ${dir} and the configuration and security descriptor of the ${svc} service.`),
    // the vendor binary is renamed and an unsigned file written in its place, by the standard user
    csFile({
      companyId: cx, id: "pws11", ts: T(95), host: ws.host, user: em(user), srcIp: ws.ip, path: `${bin}.old`, sha256: oldHash, size: 4_702_208, action: "file_create", signed: true,
      actorProcess: "powershell.exe", actorPid: 7340, actorPath: PS, actorParentName: "explorer.exe", actorParentPid: 4012, actorSha256: H.ps, actorSigned: "valid", actorIntegrity: "medium",
      severity: "medium", mitre: "T1574.010", tactic: "Privilege Escalation",
      description: `ftsync.exe renamed to ftsync.exe.old in ${dir} by PowerShell in j.chen's standard (medium integrity) session.`,
    }),
    csFile({
      companyId: cx, id: "pws12", ts: T(97), host: ws.host, user: em(user), srcIp: ws.ip, path: bin, sha256: swapHash, size: 188_416, action: "file_create", signed: false,
      actorProcess: "powershell.exe", actorPid: 7340, actorPath: PS, actorParentName: "explorer.exe", actorParentPid: 4012, actorSha256: H.ps, actorSigned: "valid", actorIntegrity: "medium",
      severity: "high", mitre: "T1574.010", tactic: "Privilege Escalation",
      description: `An unsigned 184 KB ftsync.exe was written to ${dir} by PowerShell in j.chen's standard session, replacing the service binary.`,
    }),
    csProcess({ companyId: cx, id: "pws13", ts: T(120), host: ws.host, user: em(user), srcIp: ws.ip, processName: "sc.exe", pid: 7402, processPath: SC, cmdline: `sc.exe stop ${svc}`,
      parentName: "powershell.exe", parentPid: 7340, sha256: scHash, signed: true, signatureSubject: MS, integrity: "medium", severity: "medium", mitre: "T1489", tactic: "Impact",
      description: `sc.exe in j.chen's standard session on ${ws.host} stopped the ${svc} service.` }),
    csProcess({ companyId: cx, id: "pws14", ts: T(126), host: ws.host, user: em(user), srcIp: ws.ip, processName: "sc.exe", pid: 7418, processPath: SC, cmdline: `sc.exe start ${svc}`,
      parentName: "powershell.exe", parentPid: 7340, sha256: scHash, signed: true, signatureSubject: MS, integrity: "medium", severity: "medium", mitre: "T1569.002", tactic: "Execution",
      description: `sc.exe in j.chen's standard session on ${ws.host} started the ${svc} service again.` }),
    // services.exe runs the unsigned file as SYSTEM
    csProcess({ companyId: cx, id: "pws15", ts: T(127), host: ws.host, user: SYSTEM, srcIp: ws.ip, processName: "ftsync.exe", pid: 6120, processPath: bin, cmdline: `"${bin}" -service`,
      parentName: "services.exe", parentPid: 712, sha256: swapHash, signed: false, runAsUser: SYSTEM, integrity: "system", severity: "high", mitre: "T1574.010", tactic: "Privilege Escalation",
      description: `ftsync.exe, now unsigned with a new hash, started by services.exe as SYSTEM on ${ws.host}, seconds after j.chen restarted the service.` }),
    csAlert({
      companyId: cx, id: "pws16", ts: T(129), host: ws.host, user: SYSTEM, srcIp: ws.ip, threatName: "ServiceBinaryReplacedByStandardUser",
      detail: "A service binary in Program Files was overwritten by a medium-integrity process and then started as LocalSystem with a new, unsigned hash.",
      severity: "high", action: "detected", mitre: "T1574.010", tactic: "Privilege Escalation", technique: "Services File Permissions Weakness",
      processName: "ftsync.exe", processPath: bin, cmdline: `"${bin}" -service`, sha256: swapHash, pid: 6120, parentPath: "C:\\Windows\\System32\\services.exe", runAsUser: SYSTEM,
      description: `EDR detection on ${ws.host}: the ${svc} service binary was replaced from j.chen's standard session and now runs unsigned as SYSTEM. Not blocked.`,
    }),

    // ── SYSTEM creates a local administrator ──
    sysChild("pws20", 150, 6188, newAdminCmd, "T1136.001", "Persistence", `cmd.exe started by ftsync.exe as SYSTEM on ${ws.host} created the local account ${newAdmin} and added it to the local Administrators group.`),
    withData(winAccountCreate({
      companyId: cx, id: "pws21", ts: T(151), host: ws.host, targetUser: newAdmin, targetSid: localSid(ws.host, 1004), domain: ws.host, userEmail: null,
      subjectUser: `${ws.host}$`, subjectSid: "S-1-5-18", samAccountName: newAdmin, upn: "-", displayName: "%%1793", severity: "high", mitre: "T1136.001", tactic: "Persistence",
      description: `Security log 4720 on ${ws.host}: the local account ${newAdmin} was created by SYSTEM.`,
    }), { SubjectDomainName: NB, SubjectLogonId: "0x3e7" }),
    withData(winGroupMemberAdd({
      companyId: cx, id: "pws23", ts: T(152), host: ws.host, eventId: "4732", targetUser: newAdmin, userEmail: null, domain: ws.host,
      subjectUser: `${ws.host}$`, subjectSid: "S-1-5-18", memberName: "-", memberSid: localSid(ws.host, 1004),
      groupName: "Administrators", groupDomain: "Builtin", groupSid: "S-1-5-32-544", severity: "high", mitre: "T1098", tactic: "Persistence",
      description: `Security log 4732 on ${ws.host}: ${newAdmin} was added to the local Administrators group by SYSTEM.`,
    }), { SubjectDomainName: NB, SubjectLogonId: "0x3e7" }),
    csAlert({
      companyId: cx, id: "pws24", ts: T(154), host: ws.host, user: SYSTEM, srcIp: ws.ip, threatName: "LocalAdminAccountCreatedByService",
      detail: "A process started by a service created a local account and added it to the local Administrators group.",
      severity: "high", action: "detected", mitre: "T1136.001", tactic: "Persistence", technique: "Local Account",
      processName: "cmd.exe", processPath: CMD, cmdline: newAdminCmd, sha256: H.cmd, pid: 6188, parentPath: bin, runAsUser: SYSTEM,
      description: `EDR detection on ${ws.host}: the local account ${newAdmin} was added to Administrators by a child of ftsync.exe. Not blocked.`,
    }),
    // a SAM hive save from the SYSTEM shell is killed
    csProcess({ companyId: cx, id: "pws25", ts: T(190), host: ws.host, user: SYSTEM, srcIp: ws.ip, processName: "reg.exe", pid: 6260, processPath: "C:\\Windows\\System32\\reg.exe",
      cmdline: "reg.exe save HKLM\\SAM C:\\Windows\\Temp\\ft.dat /y", parentName: "ftsync.exe", parentPid: 6120, sha256: H.reg, signed: true, signatureSubject: MS, runAsUser: SYSTEM, integrity: "system",
      severity: "high", mitre: "T1003.002", tactic: "Credential Access", description: `reg.exe started by ftsync.exe as SYSTEM on ${ws.host} began saving the SAM hive to C:\\Windows\\Temp\\ft.dat.` }),
    csAlert({
      companyId: cx, id: "pws26", ts: T(191), host: ws.host, user: SYSTEM, srcIp: ws.ip, threatName: "CredentialDumpingSamHive",
      detail: "A process tried to save the SAM registry hive to a file; the process was terminated.",
      severity: "critical", action: "killed", mitre: "T1003.002", tactic: "Credential Access", technique: "Security Account Manager",
      processName: "reg.exe", processPath: "C:\\Windows\\System32\\reg.exe", cmdline: "reg.exe save HKLM\\SAM C:\\Windows\\Temp\\ft.dat /y", sha256: H.reg, pid: 6260, parentPath: bin, runAsUser: SYSTEM,
      description: `EDR prevention on ${ws.host}: reg.exe was killed while saving the SAM hive, under ftsync.exe running as SYSTEM.`,
    }),
    // the new local administrator signs in on the desktop
    withData(winLogon({
      companyId: cx, id: "pws30", ts: T(420), host: ws.host, targetUser: newAdmin, targetSid: localSid(ws.host, 1004), domain: ws.host, userEmail: null,
      logonType: 2, authPackage: "Negotiate", logonProcess: "seclogo", processName: "C:\\Windows\\System32\\svchost.exe", logonId: adminLogon,
      subjectUser: user, subjectSid: domainSidFor(cx, user),
      logSource: "windows_security", severity: "medium", mitre: "T1078.003", tactic: "Persistence",
      description: `Security log 4624 on ${ws.host}: interactive logon (Secondary Logon, run as another user) for the new local account ${ws.host}\\${newAdmin}, requested from j.chen's session.`,
    }), { SubjectDomainName: NB, ElevatedToken: "%%1842" }),
    winSpecialPrivileges({
      companyId: cx, id: "pws31", ts: T(420), host: ws.host, targetUser: newAdmin, targetSid: localSid(ws.host, 1004), domain: ws.host, userEmail: null, logonId: adminLogon,
      privilegeList: "SeSecurityPrivilege SeTakeOwnershipPrivilege SeLoadDriverPrivilege SeBackupPrivilege SeRestorePrivilege SeDebugPrivilege SeImpersonatePrivilege",
      logSource: "windows_security", severity: "medium", mitre: "T1078.003", tactic: "Privilege Escalation",
      description: `Security log 4672 on ${ws.host}: special privileges assigned to the new logon of ${newAdmin}, including SeDebugPrivilege.`,
    }),
  ]);
}

// ══════════════════════════════════════════════════════════════════════════════
// 2. pe-ad-delegated-group-add
// ══════════════════════════════════════════════════════════════════════════════
function delegatedGroupAdd(): TelemetryEvent[] {
  const T = clock("2026-11-28T22:35:00Z");
  const user = "l.ferreira";
  const ws = { host: "WS-OPS-2214", ip: "10.10.20.44" };
  const fsIp = "10.10.20.60";
  const vpn = "10.10.200.63";
  const group = "SRV-Admins";
  const groupDn = `CN=${group},OU=Server Groups,OU=IT,DC=nexacorp,DC=com`;
  const groupSid = domainSidFor(cx, group);
  const userDn = `CN=${user},OU=IT Support,OU=IT,DC=nexacorp,DC=com`;
  const engineer = "t.harris";
  const stage = "C:\\ProgramData\\fsync";
  const ROBO = "C:\\Windows\\System32\\Robocopy.exe", roboHash = makeSha256("windows_robocopy_exe_signed_microsoft");
  const DSACLS = "C:\\Windows\\System32\\dsacls.exe", dsHash = makeSha256("windows_dsacls_exe_signed_microsoft");
  const NET = "C:\\Windows\\System32\\net.exe";
  const KLIST = "C:\\Windows\\System32\\klist.exe", klHash = makeSha256("windows_klist_exe_signed_microsoft");
  const logonId = "0x5A31C2", fsLogon = logonIdFor("pdg20");
  const tool = (id: string, at: number, pid: number, name: string, path: string, hash: string, cmdline: string, severity: TelemetryEvent["severity"], mitre: string, tactic: string, description: string): TelemetryEvent =>
    csProcess({ companyId: cx, id, ts: T(at), host: ws.host, user: em(user), srcIp: ws.ip, processName: name, pid, processPath: path, cmdline, parentName: "powershell.exe", parentPid: 9120,
      sha256: hash, signed: true, signatureSubject: MS, integrity: "medium", severity, mitre, tactic, description });

  return incident("inc:r8:pe-ad-delegated-group-add", [
    // ── Look-alike: identity management adds an engineer to the group under an approved request ──
    lookalike(ticket({ id: "pdg00", ts: T(-38_000), table: "sc_req_item", number: "RITM0048812", state: "Approved", caller: em(engineer), severity: "informational",
      shortDescription: "Access request: SRV-Admins for the file server migration",
      plan: { group: "Identity and Access", type: "normal", window: [-10, 30], openedMinAgo: 1440, body: "t.harris requests membership of SRV-Admins for the file server migration, approved by the IT manager, fulfilled by the identity management service, expires in 14 days." },
      description: "ServiceNow requested item RITM0048812 (Approved): SRV-Admins membership for t.harris, fulfilled by the identity management service, 14 days." }),
      "The approved access request that the identity management service fulfils."),
    lookalike(winGroupMemberAdd({
      companyId: cx, id: "pdg01", ts: T(-37_400), host: DC, targetUser: engineer, userEmail: em(engineer), subjectUser: "svc-idm", subjectSid: domainSidFor(cx, "svc-idm"),
      memberName: `CN=${engineer},OU=Engineering,DC=nexacorp,DC=com`, memberSid: domainSidFor(cx, engineer), groupName: group, groupSid, srcIp: "10.10.20.65", severity: "low",
      description: `DC log 4728 on ${DC}: svc-idm added t.harris to ${group}.`,
    }), "Identity management's service account fulfilling RITM0048812 during working hours; it is the only account meant to change this group."),

    // ── Attack: a late remote desktop session from the VPN pool ──
    winLogon({
      companyId: cx, id: "pdg10", ts: T(0), host: ws.host, targetUser: user, logonType: 10, srcIp: vpn, authPackage: "Negotiate", logonProcess: "User32 ", logonId, processName: WINLOGON,
      logSource: "windows_security", severity: "medium", mitre: "T1021.001", tactic: "Lateral Movement",
      description: `Security log 4624 on ${ws.host}: remote desktop logon for ${user} from ${vpn}, an address in the VPN pool, at 22:35 UTC.`,
    }),
    tool("pdg11", 180, 9188, "dsacls.exe", DSACLS, dsHash, `dsacls.exe "${groupDn}"`, "medium", "T1069.002", "Discovery",
      `dsacls.exe in ${user}'s session on ${ws.host} listed the permissions on the ${group} group object.`),
    tool("pdg12", 260, 9230, "net.exe", NET, H.net, `net.exe group ${group} ${user} /add /domain`, "high", "T1098.007", "Privilege Escalation",
      `net.exe in ${user}'s session on ${ws.host} added ${user} to the domain group ${group}.`),
    csAlert({
      companyId: cx, id: "pdg13", ts: T(262), host: ws.host, user: em(user), srcIp: ws.ip, threatName: "DomainGroupMembershipChangeFromWorkstation",
      detail: "net.exe in an interactive user session added an account to a domain group (net group /add /domain).",
      severity: "medium", action: "detected", mitre: "T1098.007", tactic: "Privilege Escalation", technique: "Additional Local or Domain Groups",
      processName: "net.exe", processPath: NET, cmdline: `net.exe group ${group} ${user} /add /domain`, sha256: H.net, pid: 9230, parentPath: PS,
      description: `EDR detection on ${ws.host}: ${user} added their own account to ${group} from a workstation session. Not blocked.`,
    }),
    winGroupMemberAdd({
      companyId: cx, id: "pdg14", ts: T(263), host: DC, targetUser: user, userEmail: em(user), subjectUser: user, subjectSid: domainSidFor(cx, user),
      memberName: userDn, memberSid: domainSidFor(cx, user), groupName: group, groupSid, srcIp: ws.ip, severity: "high", mitre: "T1098.007", tactic: "Privilege Escalation",
      description: `DC log 4728 on ${DC}: ${user} added ${user} to ${group}.`,
    }),
    sentinelAlert({
      companyId: cx, id: "pdg15", ts: T(330), user: em(user), host: DC, srcIp: ws.ip, alertName: "Account added itself to a privileged group",
      severity: "high", subject: "identity", mitre: "T1098.007", tactic: "Privilege Escalation",
      detail: "A 4728 event shows the same account as the one making the change and the member added, for a group outside the identity management service's normal changes.",
      extendedProperties: { Group: group, Subject: user, Member: user, Source: ws.host },
      description: `Microsoft Sentinel: ${user} added their own account to ${group} on ${DC} at 22:39 UTC.`,
    }),
    tool("pdg16", 340, 9260, "klist.exe", KLIST, klHash, "klist.exe purge", "medium", "T1078.002", "Privilege Escalation",
      `klist.exe in ${user}'s session on ${ws.host} purged the cached Kerberos tickets, so the next ticket carries the new group.`),

    // ── The file server, now with administrative rights ──
    winLogon({
      companyId: cx, id: "pdg20", ts: T(420), host: FS, targetUser: user, logonType: 10, srcIp: ws.ip, workstation: ws.host, authPackage: "Negotiate", logonProcess: "User32 ",
      processName: WINLOGON, logonId: fsLogon,
      logSource: "windows_security", severity: "medium", mitre: "T1021.001", tactic: "Lateral Movement",
      description: `Security log 4624 on ${FS}: remote desktop logon for ${user} from ${ws.host} (${ws.ip}).`,
    }),
    winSpecialPrivileges({
      companyId: cx, id: "pdg21", ts: T(420), host: FS, targetUser: user, logonId: fsLogon, privilegeList: "SeSecurityPrivilege SeBackupPrivilege SeRestorePrivilege SeTakeOwnershipPrivilege SeDebugPrivilege",
      logSource: "windows_security", severity: "high", mitre: "T1078.002", tactic: "Privilege Escalation",
      description: `Security log 4672 on ${FS}: special privileges, including SeBackupPrivilege, assigned to ${user}'s new logon, the first time this account holds them on the file server.`,
    }),
    csProcess({ companyId: cx, id: "pdg22", ts: T(520), host: FS, user: em(user), srcIp: fsIp, processName: "Robocopy.exe", pid: 5310, processPath: ROBO,
      cmdline: `Robocopy.exe D:\\Shares\\Finance ${stage} /E /B /R:0 /W:0 /NP`, parentName: "cmd.exe", parentPid: 5272, sha256: roboHash, signed: true, signatureSubject: MS, integrity: "high",
      severity: "high", mitre: "T1074.001", tactic: "Collection", description: `Robocopy.exe on ${FS} copied D:\\Shares\\Finance to ${stage} in backup mode (/B), in ${user}'s session.` }),
    csFile({
      companyId: cx, id: "pdg23", ts: T(700), host: FS, user: em(user), srcIp: fsIp, path: `${stage}\\Budget\\FY27-board-pack.xlsx`, sha256: makeSha256("r8-pe-fy27-board-pack"), size: 2_240_512, action: "file_create",
      actorProcess: "Robocopy.exe", actorPid: 5310, actorPath: ROBO, actorSha256: roboHash, actorSigned: "valid", actorIntegrity: "high",
      severity: "medium", mitre: "T1074.001", tactic: "Collection", description: `One of the thousands of files Robocopy.exe wrote under ${stage} on ${FS}: Budget\\FY27-board-pack.xlsx.`,
    }),
    csAlert({
      companyId: cx, id: "pdg24", ts: T(702), host: FS, user: em(user), srcIp: fsIp, threatName: "MassFileStagingByInteractiveAdmin",
      detail: "One process copied more than ten thousand files from a file share into a ProgramData folder in backup mode within three minutes.",
      severity: "high", action: "detected", mitre: "T1074.001", tactic: "Collection", technique: "Local Data Staging",
      processName: "Robocopy.exe", processPath: ROBO, cmdline: `Robocopy.exe D:\\Shares\\Finance ${stage} /E /B /R:0 /W:0 /NP`, sha256: roboHash, pid: 5310, parentPath: CMD,
      description: `EDR detection on ${FS}: mass copy of the finance share to ${stage} in ${user}'s session. Not blocked.`,
    }),

    // ── The account leaves the group again ──
    tool("pdg30", 960, 9402, "net.exe", NET, H.net, `net.exe group ${group} ${user} /delete /domain`, "medium", "T1070", "Stealth",
      `net.exe in ${user}'s session on ${ws.host} removed ${user} from the domain group ${group}.`),
    winRecord({ id: "pdg31", ts: T(961), host: DC, user, srcIp: ws.ip, severity: "medium", mitre: "T1070", tactic: "Stealth", eventType: "group_modify",
      description: `DC log 4729 on ${DC}: ${user} removed ${user} from ${group}, ten minutes after adding it.` }, "4729", {
      SubjectUserName: user, SubjectDomainName: NB, SubjectUserSid: domainSidFor(cx, user), MemberName: userDn, MemberSid: domainSidFor(cx, user),
      TargetUserName: group, TargetDomainName: NB, TargetSid: groupSid,
    }),
  ]);
}

export const SOLO_R8_PRIVESC: AiStoryDef[] = [
  {
    id: "pe-weak-service-system",
    title: "A Sync Agent Anyone Could Overwrite: From a Finance User to SYSTEM",
    complexity: "core", mode: "solo", companies: AD_COMPANIES, seat: "finance",
    events: weakServiceSystem(),
  },
  {
    id: "pe-ad-delegated-group-add",
    title: "Help-Desk Delegation Too Wide: An Account Adds Itself to the Server Admins Group",
    complexity: "advanced", mode: "solo", companies: AD_COMPANIES, seat: "it",
    events: delegatedGroupAdd(),
  },
];
