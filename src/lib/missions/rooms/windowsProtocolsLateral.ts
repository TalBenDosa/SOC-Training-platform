/**
 * Room "windows-protocols-lateral": two practical missions.
 *
 *   winproto-mx1   rebuild the PsExec hop from both ends (source WKS-MKT07, target WKS-OPS31),
 *                  then tell the next two hops' methods apart (WMI, WinRM)       (fields, fields)
 *   winproto-chg1  before the WKS-ENG44 verdict: which request covers the install (fields)
 *
 * Artifacts are Windows event log exports (System/Security/Sysmon EventData fields, as an
 * EVTX parser prints them) and a ServiceNow request export. Answers are server-side.
 */
import type { MissionTask } from "../types";

const MENTOR = "Nomvula Strand, Threat Hunter";

const SOURCE_LOG = [
  "# WKS-MKT07 (10.40.6.90), exported from Security.evtx and Microsoft-Windows-Sysmon%4Operational.evtx",
  "",
  "2026-05-11T23:47:55.204Z  Sysmon 1  Computer=WKS-MKT07.solvix.local",
  "  Image=C:\\Users\\j.tan\\Downloads\\PsExec64.exe  User=SOLVIX\\j.tan  LogonId=0x51c02",
  "  CommandLine=PsExec64.exe -accepteula \\\\WKS-OPS31 -u SOLVIX\\m.reyes -p ******** cmd.exe /c \"C:\\Windows\\Temp\\wupd.exe -install\"",
  "  ParentImage=C:\\Windows\\System32\\cmd.exe",
  "",
  "2026-05-11T23:47:58.610Z  Security 4648  Computer=WKS-MKT07.solvix.local",
  "  SubjectUserName=j.tan  SubjectLogonId=0x51c02  TargetUserName=m.reyes  TargetDomainName=SOLVIX",
  "  TargetServerName=WKS-OPS31  ProcessName=C:\\Users\\j.tan\\Downloads\\PsExec64.exe",
  "",
  "2026-05-11T23:52:31.018Z  Security 4648  Computer=WKS-MKT07.solvix.local",
  "  SubjectUserName=j.tan  SubjectLogonId=0x51c02  TargetUserName=m.reyes  TargetDomainName=SOLVIX",
  "  TargetServerName=WKS-ENG19  ProcessName=C:\\Windows\\System32\\wbem\\WMIC.exe",
  "",
  "2026-05-11T23:56:12.440Z  Security 4648  Computer=WKS-MKT07.solvix.local",
  "  SubjectUserName=j.tan  SubjectLogonId=0x51c02  TargetUserName=m.reyes  TargetDomainName=SOLVIX",
  "  TargetServerName=WKS-HR03  ProcessName=C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
].join("\n");

const TARGET_LOG = [
  "# WKS-OPS31 (10.40.3.31), exported from Security.evtx and System.evtx",
  "",
  "2026-05-11T23:47:58.702Z  Security 4624  LogonType=3  TargetUserName=m.reyes  TargetDomainName=SOLVIX",
  "  TargetLogonId=0x8a3f21  IpAddress=10.40.6.90  WorkstationName=WKS-MKT07  AuthenticationPackageName=NTLM",
  "2026-05-11T23:47:58.711Z  Security 4624  LogonType=3  TargetUserName=svc-backup  TargetDomainName=SOLVIX",
  "  TargetLogonId=0x8a3e90  IpAddress=10.40.1.20  WorkstationName=BKP-01  AuthenticationPackageName=Kerberos",
  "2026-05-11T23:47:58.930Z  Security 5140  SubjectUserName=m.reyes  SubjectLogonId=0x8a3f21  ShareName=\\\\*\\ADMIN$  IpAddress=10.40.6.90",
  "2026-05-11T23:48:00.115Z  Security 5145  SubjectUserName=m.reyes  SubjectLogonId=0x8a3f21  ShareName=\\\\*\\ADMIN$  RelativeTargetName=PSEXESVC.exe  IpAddress=10.40.6.90",
  "2026-05-11T23:48:02.004Z  Security 5145  SubjectUserName=m.reyes  SubjectLogonId=0x8a3f21  ShareName=\\\\*\\IPC$  RelativeTargetName=svcctl  IpAddress=10.40.6.90",
  "2026-05-11T23:48:04.230Z  System 7045  ServiceName=PSEXESVC  ImagePath=%SystemRoot%\\PSEXESVC.exe  ServiceType=user mode service  StartType=demand start  AccountName=LocalSystem",
  "2026-05-11T23:48:04.912Z  Security 4688  NewProcessName=C:\\Windows\\PSEXESVC.exe  ParentProcessName=C:\\Windows\\System32\\services.exe  SubjectUserName=WKS-OPS31$",
  "2026-05-11T23:48:05.377Z  Security 4688  NewProcessName=C:\\Windows\\System32\\cmd.exe  ParentProcessName=C:\\Windows\\PSEXESVC.exe",
  "  TargetUserName=m.reyes  CommandLine=cmd.exe /c \"C:\\Windows\\Temp\\wupd.exe -install\"",
  "2026-05-11T23:48:05.802Z  Security 4688  NewProcessName=C:\\Windows\\Temp\\wupd.exe  ParentProcessName=C:\\Windows\\System32\\cmd.exe",
  "  TargetUserName=m.reyes  CommandLine=C:\\Windows\\Temp\\wupd.exe -install",
].join("\n");

const NEXT_HOPS = [
  "# WKS-ENG19, Security.evtx (process creation, command line auditing on)",
  "2026-05-11T23:52:31.880Z  4624  LogonType=3  TargetUserName=m.reyes  IpAddress=10.40.6.90  TargetLogonId=0x3d9e10",
  "2026-05-11T23:52:32.406Z  4688  NewProcessName=C:\\Windows\\System32\\cmd.exe  ParentProcessName=C:\\Windows\\System32\\wbem\\WmiPrvSE.exe",
  "  TargetUserName=m.reyes  CommandLine=cmd.exe /c C:\\Windows\\Temp\\wupd.exe -install",
  "(no 7045 in System.evtx between 23:50 and 00:10)",
  "",
  "# WKS-HR03, Security.evtx and Microsoft-Windows-WinRM%4Operational.evtx",
  "2026-05-11T23:56:12.701Z  4624  LogonType=3  TargetUserName=m.reyes  IpAddress=10.40.6.90  TargetLogonId=0x2c7a44",
  "2026-05-11T23:56:12.955Z  WinRM 91  Creating WSMan shell on server with ResourceUri: http://schemas.microsoft.com/powershell/Microsoft.PowerShell",
  "2026-05-11T23:56:13.318Z  4688  NewProcessName=C:\\Windows\\System32\\wsmprovhost.exe  ParentProcessName=C:\\Windows\\System32\\svchost.exe",
  "  TargetUserName=m.reyes  CommandLine=C:\\Windows\\system32\\wsmprovhost.exe -Embedding",
  "2026-05-11T23:56:14.090Z  4688  NewProcessName=C:\\Windows\\Temp\\wupd.exe  ParentProcessName=C:\\Windows\\System32\\wsmprovhost.exe",
  "  TargetUserName=m.reyes  CommandLine=C:\\Windows\\Temp\\wupd.exe -install",
].join("\n");

const METHODS = ["PsExec-style service (SMB, svcctl)", "WMI (DCOM/RPC)", "WinRM / PowerShell Remoting", "RDP"];

export const WINPROTO_MX1: MissionTask = {
  type: "mission",
  id: "winproto-mx1",
  heading: "Rebuild the PsExec Hop From Both Ends",
  mentor: MENTOR,
  story: "The svcctl access on WKS-OPS31 is now a case. Nomvula exported the logs from both machines. \"A target log tells you what arrived. The source log tells you who sent it and where else it went. Tie them together by the logon, not by the clock alone, then follow the same hands to the next doors.\"",
  objective: "Name the account, the source, the logon that ties the target's events together and the command run; then name the method used on each later hop.",
  artifacts: [
    { id: "source", title: "Source host WKS-MKT07: Sysmon and Security", format: "mono", body: SOURCE_LOG },
    { id: "target", title: "Target host WKS-OPS31: Security and System", format: "mono", body: TARGET_LOG },
    { id: "next", title: "The next two hosts", format: "mono", body: NEXT_HOPS },
  ],
  steps: [
    {
      kind: "fields", id: "hop", xp: 45,
      prompt: "1. On the target, find the network logon that came from the source and note its logon ID.\n2. Follow that ID through the share access (5140, 5145).\n3. Read what PSEXESVC started.\n4. On the source, find who was signed in when PsExec ran.",
      artifactIds: ["source", "target"],
      fields: [
        {
          id: "account", label: "Account used on the target", format: "account", accept: ["m.reyes", "SOLVIX\\m.reyes"],
          coach: "The target's 4624 and 5145 name the account that arrived over the network.",
          traps: [{ value: "j.tan", say: "j.tan is signed in on the source. PsExec passed other credentials (-u), and those arrived on the target." }],
        },
        {
          id: "operator", label: "Account signed in on the source when PsExec ran", format: "account", accept: ["j.tan", "SOLVIX\\j.tan"],
          coach: "4648 on the source: SubjectUserName is who used the explicit credentials; TargetUserName is whose they were.",
          traps: [{ value: "m.reyes", say: "m.reyes is the credential that was passed. The 4648's subject is the person at the keyboard of WKS-MKT07." }],
        },
        {
          id: "logonid", label: "Logon ID that ties the target's share access to the logon", format: "text", placeholder: "0x...",
          accept: ["0x8a3f21", "8a3f21"],
          coach: "Take the TargetLogonId of the 4624 from 10.40.6.90 and find it again as SubjectLogonId in 5140 and 5145.",
          traps: [
            { value: "0x8a3e90", say: "That logon is svc-backup from BKP-01, one tenth of a second later. Same minute, different session: this is why you tie by logon ID, not by time." },
            { value: "0x51c02", say: "That is j.tan's logon on the source machine. Logon IDs are local to each host." },
          ],
        },
        {
          id: "command", label: "The program PSEXESVC ran", format: "text",
          accept: ["C:\\Windows\\Temp\\wupd.exe -install", "wupd.exe -install", "wupd.exe", "re:wupd\\.exe"],
          coach: "Find the 4688 whose ParentProcessName is PSEXESVC.exe, and read its CommandLine.",
          traps: [{ value: "cmd.exe", say: "cmd.exe is the wrapper. Its command line names the program it started." }],
        },
      ],
      hint: "Logon IDs are per host and per session. Two network logons in the same second can belong to different people.",
      where: "Target: the 4624 with IpAddress 10.40.6.90, then SubjectLogonId in 5140/5145, then the 4688 children of PSEXESVC.exe. Source: the 4648 at 23:47:58.",
      worked: "**m.reyes** arrived from 10.40.6.90 (WKS-MKT07) at 23:47:58 with logon ID **0x8a3f21**; the same ID copies PSEXESVC.exe through ADMIN$ and opens svcctl on IPC$. 7045 installs PSEXESVC, which starts cmd.exe /c **C:\\Windows\\Temp\\wupd.exe -install** as m.reyes. On the source, the 4648 shows **j.tan** passing m.reyes's credentials to WKS-OPS31 from PsExec64.exe in Downloads. The svc-backup logon (0x8a3e90) in the same second is unrelated.",
      debrief: "Source and target records answer different questions: the target proves what was done and with which credential, the source proves who was at the keyboard and where else the credential went. The logon ID is the thread through the target; the 4648 TargetServerName is the thread out of the source.",
    },
    {
      kind: "fields", id: "doors", xp: 35,
      prompt: "The source's 4648 records name two more targets. For each: which remote execution method was used (read the parent process of the program that ran), and which logon session on that host ran it?",
      artifactIds: ["source", "next"],
      fields: [
        {
          id: "eng19", label: "WKS-ENG19: method", format: "choice", options: METHODS, accept: [METHODS[1]],
          coach: "No service was installed. Which process started the command?",
          traps: [{ value: METHODS[0], say: "A service hop writes 7045 and runs under PSEXESVC or another service binary. WKS-ENG19 has no 7045, and the parent is WmiPrvSE.exe." }],
        },
        {
          id: "eng19logon", label: "WKS-ENG19: logon ID of the session that ran it", format: "text", placeholder: "0x...", accept: ["0x3d9e10", "3d9e10"],
          coach: "The 4624 from 10.40.6.90 on WKS-ENG19 carries the TargetLogonId of m.reyes's session there.",
        },
        {
          id: "hr03", label: "WKS-HR03: method", format: "choice", options: METHODS, accept: [METHODS[2]],
          coach: "Read the WinRM Operational record and the host process of the remote session.",
          traps: [{ value: METHODS[1], say: "WMI work runs under WmiPrvSE.exe. Here the command's parent is wsmprovhost.exe, the host of a PowerShell Remoting session, and WinRM logged event 91." }],
        },
        {
          id: "hr03logon", label: "WKS-HR03: logon ID of the session that ran it", format: "text", placeholder: "0x...", accept: ["0x2c7a44", "2c7a44"],
          coach: "The 4624 from 10.40.6.90 on WKS-HR03 carries the TargetLogonId of m.reyes's session there.",
        },
      ],
      hint: "Each door leaves its own parent process: services.exe and a service binary, WmiPrvSE.exe, or wsmprovhost.exe.",
      where: "WKS-ENG19: the 4624 at 23:52:31, the 4688 at 23:52:32 and the missing 7045. WKS-HR03: the 4624 at 23:56:12, WinRM 91, then the 4688 at 23:56:14.",
      worked: "WKS-ENG19: **WMI**, proven by **WmiPrvSE.exe** as the parent of cmd.exe and no 7045 (the source used WMIC.exe), in session **0x3d9e10**. WKS-HR03: **WinRM / PowerShell Remoting**, proven by **wsmprovhost.exe** as the parent of wupd.exe and WinRM event 91 (the source used powershell.exe), in session **0x2c7a44**. Three hops, three doors, one credential and one payload.",
      debrief: "A hunt built on 7045 alone would have found one host of three. Following the credential from the source (4648 TargetServerName) and reading the parent process on each target finds every door. Scope is the credential and the source host, so the containment is resetting m.reyes and isolating WKS-MKT07, not only cleaning WKS-OPS31.",
    },
  ],
};

// ─── winproto-chg1: before the WKS-ENG44 verdict ─────────────────────────────

const REQUESTS = [
  `"number","short_description","cmdb_ci","opened_by","opened_at","assignment_group","state"`,
  `"RITM0048214","Install SolvixDeploy agent","WKS-ENG47","l.moreau","2026-05-13 08:41:10","Helpdesk","Work in Progress"`,
  `"RITM0048217","Reset VPN token","WKS-FIN02","a.ochieng","2026-05-13 08:55:32","Helpdesk","Closed Complete"`,
  `"RITM0048221","Install SolvixDeploy agent","WKS-ENG44","d.kim","2026-05-13 09:02:47","Helpdesk","Work in Progress"`,
  `"RITM0048226","Install SolvixDeploy agent","WKS-ENG44","d.kim","2026-05-12 16:10:03","Helpdesk","Closed Complete"`,
].join("\n");

const ENG44 = [
  "# WKS-ENG44, Security and System",
  "2026-05-13T10:14:21.870Z  Security 4624  LogonType=3  TargetUserName=helpdesk-svc  IpAddress=10.40.1.12  WorkstationName=HD-JUMP01",
  "2026-05-13T10:14:22.004Z  Security 5145  SubjectUserName=helpdesk-svc  ShareName=\\\\*\\IPC$  RelativeTargetName=svcctl  IpAddress=10.40.1.12",
  "2026-05-13T10:14:23.511Z  System 7045  ServiceName=SolvixDeployAgent  ImagePath=C:\\ProgramData\\SolvixIT\\deploy_agent.exe  StartType=demand start  AccountName=LocalSystem",
  "",
  "Assigned user of WKS-ENG44 (directory): d.kim",
].join("\n");

export const WINPROTO_CHG1: MissionTask = {
  type: "mission",
  id: "winproto-chg1",
  heading: "Which Request Covers This Install?",
  mentor: MENTOR,
  story: "The same svcctl-then-7045 rule fired on WKS-ENG44 at 10:14, from the Helpdesk jump host. Nomvula: \"Helpdesk does this twenty times a day, which is exactly why an attacker on that jump host would look the same. Find the request that covers this host and this morning, or tell me there isn't one.\"",
  objective: "Name the open request that covers this host and time.",
  artifacts: [
    { id: "eng44", title: "WKS-ENG44 records", format: "mono", body: ENG44 },
    { id: "requests", title: "ServiceNow request items, Helpdesk queue (export, times UTC)", format: "mono", body: REQUESTS },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 25,
      prompt: "1. Note the host, the time and the service installed.\n2. In the request export, find the item for this host, opened before the install and still open.\n3. Type its number.",
      artifactIds: ["eng44", "requests"],
      fields: [
        {
          id: "record", label: "Covering request", format: "text", placeholder: "RITM", accept: ["RITM0048221"],
          coach: "Check the cmdb_ci, the opened_at time against 10:14, and the state.",
          traps: [
            { value: "RITM0048214", say: "Same agent, same morning, but for WKS-ENG47. A request for the next desk covers nothing on this one." },
            { value: "RITM0048226", say: "Right host, but opened yesterday and already Closed Complete. A closed request does not cover new work today." },
            { value: "RITM0048217", say: "A VPN token reset on another host." },
          ],
        },
      ],
      hint: "Host, time, state: all three must fit.",
      where: "Compare cmdb_ci with WKS-ENG44, opened_at with 10:14:22, and the state column.",
      worked: "**RITM0048221**: Install SolvixDeploy agent on WKS-ENG44, opened 09:02:47 by d.kim (the workstation's assigned user), Work in Progress in the Helpdesk queue. The install at 10:14 came from the Helpdesk jump host with helpdesk-svc. RITM0048214 is the near miss (WKS-ENG47), and RITM0048226 is yesterday's closed request.",
      debrief: "A request covers remote service creation when it names this host, was opened before the activity by someone entitled to ask, and is still open. Write its number in the ticket so the next analyst can verify the closure in seconds.",
    },
  ],
};
