/**
 * Room "defender-xdr": scope a PsExec incident from two Advanced Hunting results, then classify it.
 *
 *   def-xdr-mx1  the source device, the account, the servers reached and where the payload ran,
 *                with an IT admin's PsExec as the near miss                                (fields)
 *                the incident classification comment                                       (report)
 *
 * Rows are Microsoft Defender XDR Advanced Hunting result grids (DeviceProcessEvents,
 * DeviceLogonEvents). A KQL version needs a dataset entry in src/lib/missions/datasets/index.ts
 * (shared file). Answers are server-side.
 */
import type { MissionTask } from "../types";

const Q1 = [
  "Advanced Hunting, query 1 (last 24 hours)",
  "DeviceProcessEvents",
  "| where FileName =~ \"PSEXESVC.exe\" or InitiatingProcessFileName =~ \"PSEXESVC.exe\"",
  "| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName",
  "",
  "Timestamp             DeviceName       AccountName  FileName      ProcessCommandLine                                         InitiatingProcessFileName",
  "2026-12-03 08:31:15   fa-ws-0114       system       PSEXESVC.exe  PSEXESVC.exe                                               services.exe",
  "2026-12-03 08:31:16   fa-ws-0114       it.mbanda    gpupdate.exe  gpupdate /force                                            PSEXESVC.exe",
  "2026-12-03 10:14:02   fa-srv-file01    system       PSEXESVC.exe  PSEXESVC.exe                                               services.exe",
  "2026-12-03 10:14:03   fa-srv-file01    adm.jcole    cmd.exe       cmd /c whoami & net group \"domain admins\" /domain           PSEXESVC.exe",
  "2026-12-03 10:16:40   fa-srv-print02   system       PSEXESVC.exe  PSEXESVC.exe                                               services.exe",
  "2026-12-03 10:16:41   fa-srv-print02   adm.jcole    cmd.exe       cmd /c rundll32.exe C:\\ProgramData\\fa_svc.dll,Start        PSEXESVC.exe",
  "2026-12-03 10:19:12   fa-srv-sql03     system       PSEXESVC.exe  PSEXESVC.exe                                               services.exe",
  "2026-12-03 10:19:13   fa-srv-sql03     adm.jcole    cmd.exe       cmd /c dir \\\\fa-srv-sql03\\d$\\Backups                        PSEXESVC.exe",
].join("\n");

const Q2 = [
  "Advanced Hunting, query 2 (last 24 hours)",
  "DeviceLogonEvents",
  "| where LogonType == \"Network\" and ActionType == \"LogonSuccess\" and AccountName in (\"adm.jcole\", \"it.mbanda\")",
  "| project Timestamp, DeviceName, AccountName, RemoteDeviceName, RemoteIP, Protocol",
  "",
  "Timestamp             DeviceName       AccountName  RemoteDeviceName  RemoteIP      Protocol",
  "2026-12-03 08:31:14   fa-ws-0114       it.mbanda    fa-it-adm01       10.12.0.21    Kerberos",
  "2026-12-03 10:14:01   fa-srv-file01    adm.jcole    fa-ws-0207        10.12.4.107   NTLM",
  "2026-12-03 10:16:39   fa-srv-print02   adm.jcole    fa-ws-0207        10.12.4.107   NTLM",
  "2026-12-03 10:19:11   fa-srv-sql03     adm.jcole    fa-ws-0207        10.12.4.107   NTLM",
  "",
  "fa-it-adm01 is IT's jump host. fa-ws-0207 is a desktop in the Editorial floor.",
].join("\n");

export const DEFXDR_MX1: MissionTask = {
  type: "mission",
  id: "def-xdr-mx1",
  heading: "Scope the PsExec Incident From Advanced Hunting",
  mentor: "Nkechi Holloway, SOC Lead",
  story: "Defender XDR opened an incident at Fenwick & Ash Publishers: 'Suspicious service creation (PsExec)' on fa-srv-file01. Nkechi has run two hunting queries already. \"The incident shows one server. The hunt shows the morning. Tell me where it came from, everywhere it went, and how you classify it.\"",
  objective: "Scope the lateral movement from the two result grids, then write the classification comment.",
  artifacts: [
    { id: "q1", title: "Query 1: DeviceProcessEvents", format: "mono", body: Q1 },
    { id: "q2", title: "Query 2: DeviceLogonEvents", format: "mono", body: Q2 },
  ],
  steps: [
    {
      kind: "fields", id: "scope", xp: 45,
      prompt: "1. Separate IT's routine PsExec from the incident.\n2. Name the device the attacker worked from and the account used.\n3. List every server the account reached with PsExec.\n4. Name the server where a payload ran.",
      artifactIds: ["q1", "q2"],
      fields: [
        {
          id: "source", label: "Device the attacker worked from", format: "host", accept: ["fa-ws-0207"],
          coach: "RemoteDeviceName on the network logons that came just before each PSEXESVC start.",
          traps: [{ value: "fa-it-adm01", say: "That is IT's jump host: it.mbanda ran gpupdate on one desktop at 08:31, Kerberos, a routine fix." }],
        },
        {
          id: "account", label: "Account used", format: "account", accept: ["adm.jcole"],
          traps: [{ value: "it.mbanda", say: "it.mbanda's PsExec ran gpupdate from the IT jump host two hours earlier." }],
        },
        {
          id: "servers", label: "Servers reached with PsExec (comma separated)", format: "set", item: "host",
          accept: ["fa-srv-file01", "fa-srv-print02", "fa-srv-sql03"],
          coach: "Every PSEXESVC.exe start whose next child runs as the attacker's account.",
          traps: [{ value: "fa-ws-0114", item: true, say: "fa-ws-0114 is the desktop IT updated at 08:31." }],
        },
        {
          id: "payload", label: "Server where a payload ran", format: "host", accept: ["fa-srv-print02"],
          coach: "Which command starts code from a file the attacker brought?",
          traps: [
            { value: "fa-srv-file01", say: "On fa-srv-file01 the account ran discovery commands (whoami, net group): built-in tools, no payload." },
            { value: "fa-srv-sql03", say: "On fa-srv-sql03 the account listed the backup folder. That is reconnaissance of what to take, not a payload." },
          ],
        },
      ],
      hint: "Pair each PSEXESVC.exe start with the network logon a second before it: the logon names who came in and from where.",
      where: "Query 2's RemoteDeviceName and AccountName; query 1's child process under each PSEXESVC.exe.",
      worked: "From **fa-ws-0207**, **adm.jcole** reached **fa-srv-file01** (10:14, discovery), **fa-srv-print02** (10:16, rundll32 started C:\\ProgramData\\fa_svc.dll: the payload) and **fa-srv-sql03** (10:19, listed the backups), each over NTLM. it.mbanda's 08:31 PsExec from the IT jump host to fa-ws-0114 ran gpupdate: routine, and out of scope.",
      debrief: "The incident started with one server because one alert fired there. Hunting on the service name and the account turned it into three servers and a source desktop, which is the scope the containment needs. PsExec itself is a legitimate admin tool: the account, the source and what ran under it make the difference.",
    },
    {
      kind: "report", id: "classify", xp: 35,
      prompt: "Write the classification comment you would add when resolving the incident. One slot at a time.",
      slots: [
        {
          id: "classification", label: "Classification and determination", maxWords: 25, placeholder: "Classification, determination",
          checks: [
            { label: "True positive", anyOf: ["true positive"] },
            { label: "A determination that fits (multi-staged attack or compromised account)", anyOf: ["multi-staged", "multistage", "multi-stage", "compromised account", "lateral movement"] },
          ],
          forbidden: [{ pattern: "re:\\b(benign|informational|expected activity|false positive)\\b", say: "A payload ran on a server under an admin account from an Editorial desktop: nothing here is expected activity." }],
        },
        {
          id: "scope", label: "Scope", maxWords: 50, placeholder: "Source, account, servers, payload",
          checks: [
            { label: "Names the source desktop", anyOf: ["fa-ws-0207"] },
            { label: "Names the account", anyOf: ["adm.jcole"] },
            { label: "Names the payload server", anyOf: ["fa-srv-print02"] },
            { label: "Names the backup server too", anyOf: ["fa-srv-sql03"] },
          ],
        },
        {
          id: "actions", label: "Actions", maxWords: 50, placeholder: "Contain and next checks",
          checks: [
            { label: "Isolates the devices", anyOf: ["isolat"] },
            { label: "Disables or resets the account", anyOf: ["disable", "reset"] },
            { label: "Collects or analyzes the payload", anyOf: ["fa_svc.dll", "payload", "collect", "investigation package"] },
          ],
        },
      ],
      solution: {
        slots: {
          classification: "True positive. Determination: multi-staged attack (lateral movement with a compromised admin account).",
          scope: "From fa-ws-0207, adm.jcole used PsExec on fa-srv-file01 (discovery), fa-srv-print02 (rundll32 fa_svc.dll) and fa-srv-sql03 (backup listing) between 10:14 and 10:19.",
          actions: "Isolate fa-ws-0207 and fa-srv-print02, disable adm.jcole and reset its password, collect fa_svc.dll and an investigation package from fa-srv-print02, review fa-srv-sql03 backups access.",
        },
      },
      hint: "Classification, then the scope from your answers, then what you did and what comes next.",
      where: "Your answers in the step before.",
      worked: "True positive, multi-staged attack. From fa-ws-0207, adm.jcole reached fa-srv-file01, fa-srv-print02 (payload fa_svc.dll) and fa-srv-sql03. Isolate the desktop and print server, disable adm.jcole, collect the DLL.",
      debrief: "The classification feeds Defender's tuning and your SOC's metrics; the comment is what the next shift reads. A comment that names the source, the account and every device saves them from re-running your hunt.",
    },
  ],
};
