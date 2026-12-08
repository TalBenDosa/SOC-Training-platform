/**
 * windows-event-log-collection (IR track): the room's practical missions.
 *
 *  - irevtx-mx1 (SIGNATURE) "The Collection Status Board": from each depot's channel state, folder
 *    listing and the collector's forwarded copy the learner fills the per-host status board: how far
 *    back each source reaches, the holes, and the status of each depot against the window.
 *  - irevtx-mx2 "Which Change Set the Archive Mode?": before the verdict on the 1105 the learner checks
 *    the change calendar (one near miss) and the channel's actual LogMode.
 */
import type { MissionTask } from "../types";

const MENTOR = "Wrenna Tollefsen";
const STATUS = [
  "Complete in the live log",
  "Complete only with the archive files",
  "Partial: live log cleared, forwarded copy has a gap",
  "Partial: a channel or audit category was switched off",
];

export const IREVTX_MX1: MissionTask = {
  type: "mission",
  id: "irevtx-mx1",
  heading: "The Collection Status Board",
  mentor: MENTOR,
  story: "22 November, 15:00 UTC. All three depots have answered. Wrenna wants the status board before the evening call with counsel: \"For each depot, how far back what we hold reaches, where the holes are, and one status. The window starts 2026-11-18 00:00Z. Every claim from the outputs in front of you.\"",
  objective: "Fill the status board for the three depot servers from their channel state, folder listings and the forwarded copy.",
  artifacts: [
    {
      id: "d1",
      title: "SB-DEPOT-01: Get-WinEvent -ListLog Security, oldest record, and the SB-Depot-Full copy on SB-WEC01",
      format: "mono",
      body: [
        "LogName    LogMode   MaximumSizeInBytes RecordCount IsEnabled",
        "Security   Circular           268435456       41822 True",
        "Oldest record (Get-WinEvent -LogName Security -Oldest -MaxEvents 1): 2026-11-21T02:41:07.9024417Z  EventID 1102  EventRecordID 2214093",
        "",
        "SB-WEC01, ForwardedEvents, subscription SB-Depot-Full, Computer SB-DEPOT-01 (read existing events set):",
        "first forwarded record: 2026-11-15T21:04:33Z  EventRecordID 1803117",
        "TimeCreated (UTC)    EventID EventRecordID",
        "2026-11-21 02:12:40  4624    2214081",
        "2026-11-21 02:12:40  4672    2214082",
        "2026-11-21 02:13:02  4688    2214083",
        "2026-11-21 02:13:05  4688    2214084",
        "2026-11-21 02:31:57  4634    2214091",
        "2026-11-21 02:32:10  4624    2214092",
        "2026-11-21 02:41:07  1102    2214093",
      ].join("\n"),
    },
    {
      id: "d2",
      title: "SB-DEPOT-02: Get-WinEvent -ListLog for the pull list, oldest Security record, auditpol extract",
      format: "mono",
      body: [
        "LogName                                         LogMode   RecordCount IsEnabled",
        "Security                                        Circular       388104 True",
        "System                                          Circular        21877 True",
        "Microsoft-Windows-TaskScheduler/Operational     Circular         3120 True",
        "Microsoft-Windows-PowerShell/Operational        Circular         1904 False",
        "PowerShellCore/Operational                      Circular          611 True",
        "Microsoft-Windows-Sysmon/Operational            Circular       240518 True",
        "Oldest Security record: 2026-11-17T06:30:12Z",
        "",
        "auditpol /get /category:* /r (extract)",
        "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting",
        "SB-DEPOT-02,System,Process Creation,{0CCE922B-69AE-11D9-BED3-505054503030},No Auditing,",
        "SB-DEPOT-02,System,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Success and Failure,",
      ].join("\n"),
    },
    {
      id: "d3",
      title: "SB-DEPOT-03: Get-WinEvent -ListLog Security, oldest record, and dir C:\\Windows\\System32\\winevt\\Logs\\Archive-Security*",
      format: "mono",
      body: [
        "LogName    LogMode     RecordCount IsEnabled",
        "Security   AutoBackup       298410 True",
        "Oldest record in the live log: 2026-11-19T04:12:55.5011904Z",
        "",
        "11/14/2026  09:47 PM       536,866,816 Archive-Security-2026-11-14-21-47-02-114.evtx",
        "11/19/2026  04:12 AM       536,870,912 Archive-Security-2026-11-19-04-12-55-318.evtx",
        "(directory times shown in UTC)",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "board", xp: 45,
      prompt: "For each depot:\n1. Find the oldest record you hold, live or copied, and compare it with the window start, 2026-11-18 00:00Z.\n2. Find the holes: cleared logs, missing record numbers, disabled channels or audit categories.\n3. Give the depot one status.",
      artifactIds: ["d1", "d2", "d3"],
      fields: [
        {
          id: "d1live", label: "SB-DEPOT-01: oldest record in the live Security log (UTC)", format: "utc", tolerance: 1,
          accept: ["2026-11-21 02:41"],
          coach: "Read the oldest record line for SB-DEPOT-01, not the forwarded copy.",
        },
        {
          id: "d1gap", label: "SB-DEPOT-01: first EventRecordID the collector never received", format: "int",
          accept: ["2214085"],
          coach: "SB-Depot-Full forwards every Security event, so record numbers should rise by one. Find the first jump and the number that should have come next.",
          traps: [{ value: "2214091", say: "2214091 is the first record that did arrive after the jump. The first missing one is the number right after 2214084." }],
        },
        {
          id: "d1status", label: "SB-DEPOT-01 status", format: "choice", options: STATUS,
          accept: ["Partial: live log cleared, forwarded copy has a gap"],
          coach: "The live log starts after the window start. What covers the earlier days, and is it whole?",
        },
        {
          id: "d2off", label: "SB-DEPOT-02: the pull-list channel that records nothing (channel name)", format: "text",
          accept: ["Microsoft-Windows-PowerShell/Operational"],
          coach: "Read IsEnabled for every channel on the pull list.",
          traps: [{ value: "PowerShellCore/Operational", say: "PowerShellCore/Operational is enabled. The disabled one is the Windows PowerShell 5.1 channel." }],
        },
        {
          id: "d2status", label: "SB-DEPOT-02 status", format: "choice", options: STATUS,
          accept: ["Partial: a channel or audit category was switched off"],
          coach: "The Security log reaches back before the window. What can it not contain, and which channel is off?",
          traps: [{ value: "Complete in the live log", say: "The live log reaches the window, but Process Creation is No Auditing and a PowerShell channel is disabled: some records were never written." }],
        },
        {
          id: "d3file", label: "SB-DEPOT-03: the archive file that holds the window start (file name)", format: "text",
          accept: ["Archive-Security-2026-11-19-04-12-55-318.evtx", "Archive-Security-2026-11-19-04-12-55-318"],
          coach: "An archive holds the events written before its time stamp, back to the previous archive. Which one spans 18 November 00:00Z?",
          traps: [{ value: "Archive-Security-2026-11-14-21-47-02-114.evtx", say: "That archive holds events written up to 14 November 21:47, before the window. The 18 November events were archived on 19 November." }],
        },
        {
          id: "d3status", label: "SB-DEPOT-03 status", format: "choice", options: STATUS,
          accept: ["Complete only with the archive files"],
          coach: "The live log starts on 19 November. Where are the older events, and does an export of the live channel include them?",
        },
      ],
      hint: "Three hosts, three different reasons a log can fall short: it was cleared, something was switched off, or the older part sits in another file.",
      where: "SB-DEPOT-01: oldest live record, then the forwarded record numbers. SB-DEPOT-02: IsEnabled per channel and the auditpol line. SB-DEPOT-03: LogMode, oldest live record and the archive names.",
      worked: "SB-DEPOT-01: live log starts 2026-11-21 02:41:07 (cleared, 1102); the forwarded copy reaches back to 15 November but jumps from 2214084 to 2214091, so 2214085 to 2214090 never arrived: partial, cleared, copy has a gap. SB-DEPOT-02: Security reaches 17 November, but Process Creation is No Auditing and Microsoft-Windows-PowerShell/Operational is disabled: partial, switched off. SB-DEPOT-03: AutoBackup, live log from 19 November 04:12:55; Archive-Security-2026-11-19-04-12-55-318.evtx holds 14 to 19 November: complete only with the archive files.",
      debrief: "Each depot falls short for a different reason, and each reason has its own proof in the outputs: a 1102 and a record-number jump, an IsEnabled and an auditpol line, a LogMode and an archive name. A status board that cites them tells counsel exactly what the evidence can and cannot show.",
    },
  ],
};

export const IREVTX_MX2: MissionTask = {
  type: "mission",
  id: "irevtx-mx2",
  heading: "Which Change Set the Archive Mode?",
  mentor: MENTOR,
  story: "Silverbirch's rule \"Event log service activity on a Security channel\" fires on a 1105 from SB-DEPOT-03 at 04:12 UTC on 19 November. Teodric says the depots were set up to archive months ago. Wrenna: \"Show me the change that covers SB-DEPOT-03, and show me the channel really is in that mode.\"",
  objective: "Name the change that covers archiving on SB-DEPOT-03 and confirm the channel's mode.",
  artifacts: [
    {
      id: "cal",
      title: "Change calendar, Windows logging (extract)",
      format: "mono",
      body: [
        "Number     | Short description                                    | Configuration items                       | Implemented | State",
        "CHG0047213 | Security log: archive the log when full, do not overwrite | SB-DEPOT-01, SB-DEPOT-02, SB-DEPOT-03 | 2026-03-11  | Closed complete",
        "CHG0047390 | Security log: archive the log when full, 1 GB          | SB-DC01, SB-DC02                          | 2026-11-24  | Scheduled",
        "CHG0047051 | Sysmon configuration v14 rollout                       | All servers                               | 2026-02-02  | Closed complete",
      ].join("\n"),
    },
    {
      id: "listlog",
      title: "SB-DEPOT-03: Get-WinEvent -ListLog Security",
      format: "mono",
      body: "LogName    LogMode     MaximumSizeInBytes RecordCount IsEnabled\nSecurity   AutoBackup           536870912      298410 True",
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 20,
      prompt: "1. Find the change whose configuration items include SB-DEPOT-03 and whose change is archive-when-full.\n2. Check that it is implemented, not scheduled.\n3. Confirm the channel's actual mode.",
      artifactIds: ["cal", "listlog"],
      fields: [
        {
          id: "chg", label: "The change that covers archiving on SB-DEPOT-03 (number, or none)", format: "text",
          accept: ["CHG0047213"],
          coach: "Host in the configuration items, the right setting, and implemented before 19 November.",
          traps: [{ value: "CHG0047390", say: "Same setting, but for the domain controllers, and it is not implemented yet. It covers nothing on a depot server." }],
        },
        {
          id: "mode", label: "LogMode of SB-DEPOT-03's Security channel today", format: "choice",
          options: ["AutoBackup", "Circular", "Retain"], accept: ["AutoBackup"],
          coach: "Read LogMode in the -ListLog output.",
        },
      ],
      hint: "A change record and the live configuration should tell the same story. Check both.",
      where: "Calendar: Configuration items, Short description, Implemented, State. -ListLog: LogMode.",
      worked: "CHG0047213, implemented on 11 March, set archive-when-full on all three depot servers, including SB-DEPOT-03, and -ListLog shows LogMode AutoBackup. CHG0047390 is the same setting for the DCs, still scheduled.",
      debrief: "The change covers this host and the live configuration matches it, so a 1105 here is the archive doing its job. It also tells you where the older events now live: in the archive file named in BackupPath.",
    },
  ],
};
