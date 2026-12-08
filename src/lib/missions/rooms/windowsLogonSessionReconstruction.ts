/**
 * windows-logon-session-reconstruction (IR track): the room's practical missions.
 *
 *  - irsess-mx1 (SIGNATURE) "One Session, One Row": from a raw Security extract with a reused logon
 *    ID, a scheduled job and a child session in it, the learner fills the session table row for
 *    0x5d0a2c4: start, source, processes, child sessions and state.
 *  - irsess-mx2 "Which Job Logs On at 02:00?": before the verdict on the off-hours logon the learner
 *    matches it to the task list and the change records (one near miss).
 */
import type { MissionTask } from "../types";

const MENTOR = "Greer Elstow";
const r = (t: string, ev: string, rest: string) => `${t}  ${ev.padEnd(12)} ${rest}`;

export const IRSESS_MX1: MissionTask = {
  type: "mission",
  id: "irsess-mx1",
  heading: "One Session, One Row",
  mentor: MENTOR,
  story: "26 November, 13:00 UTC. Greer's search for 0x5d0a2c4 across LCH-RES01's logs returned more than one session's worth of records, plus everything else written in the same minutes. She needs one clean row in the session table for tdresner's Remote Desktop session before the incident call: \"Only this session, only this boot. Its start, where it came from, what it ran, what it spawned, and where it stands now.\"",
  objective: "Separate session 0x5d0a2c4's records from the reused ID, the night job and the child session, and fill its row in the session table.",
  artifacts: [
    {
      id: "sec",
      title: "LCH-RES01, Security and System records, 18 to 26 November (TimeCreated UTC; extract)",
      format: "mono",
      body: [
        r("2026-11-18T14:02:11Z", "Sec 4624", "LogonType=10 TargetUserName=oardley TargetLogonId=0x5d0a2c4 IpAddress=10.30.2.33"),
        r("2026-11-18T14:03:40Z", "Sec 4688", "SubjectUserName=oardley SubjectLogonId=0x5d0a2c4 NewProcessName=C:\\Windows\\System32\\mmc.exe"),
        r("2026-11-22T05:10:00Z", "Sys 6005", "The Event log service was started."),
        r("2026-11-26T02:00:02Z", "Sec 4624", "LogonType=4 TargetUserName=svc-nightaudit TargetLogonId=0x5c9f0d7 ProcessName=C:\\Windows\\System32\\svchost.exe"),
        r("2026-11-26T02:00:03Z", "Sec 4688", "SubjectUserName=svc-nightaudit SubjectLogonId=0x5c9f0d7 NewProcessName=D:\\PMS\\bin\\NightAudit.exe"),
        r("2026-11-26T02:10:01Z", "Sec 4624", "LogonType=3 TargetUserName=tdresner TargetLogonId=0x5d0a113 AuthenticationPackageName=Kerberos IpAddress=10.30.8.42"),
        r("2026-11-26T02:10:03Z", "Sec 4624", "LogonType=10 TargetUserName=tdresner TargetLogonId=0x5d0a2c4 IpAddress=10.30.8.42"),
        r("2026-11-26T02:10:03Z", "Sec 4672", "SubjectUserName=tdresner SubjectLogonId=0x5d0a2c4"),
        r("2026-11-26T02:10:05Z", "Sec 4688", "SubjectUserName=LCH-RES01$ SubjectLogonId=0x3e7 TargetUserName=tdresner TargetLogonId=0x5d0a2c4 NewProcessName=C:\\Windows\\System32\\userinit.exe"),
        r("2026-11-26T02:10:06Z", "Sec 4688", "SubjectUserName=tdresner SubjectLogonId=0x5d0a2c4 NewProcessName=C:\\Windows\\explorer.exe"),
        r("2026-11-26T02:14:30Z", "Sec 4688", "SubjectUserName=tdresner SubjectLogonId=0x5d0a2c4 NewProcessName=C:\\Windows\\System32\\cmd.exe"),
        r("2026-11-26T02:15:02Z", "Sec 4688", "SubjectUserName=tdresner SubjectLogonId=0x5d0a2c4 NewProcessName=C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"),
        r("2026-11-26T02:31:07Z", "Sec 4648", "SubjectUserName=tdresner SubjectLogonId=0x5d0a2c4 TargetUserName=Administrator TargetServerName=localhost ProcessName=C:\\Windows\\System32\\runas.exe"),
        r("2026-11-26T02:31:07Z", "Sec 4624", "LogonType=2 TargetUserName=Administrator TargetDomainName=LCH-RES01 TargetLogonId=0x5d3b7e1"),
        r("2026-11-26T02:31:09Z", "Sec 4688", "SubjectUserName=Administrator SubjectLogonId=0x5d3b7e1 NewProcessName=C:\\Windows\\System32\\cmd.exe"),
        r("2026-11-26T02:38:51Z", "Sec 4720", "SubjectUserName=Administrator SubjectLogonId=0x5d3b7e1 TargetUserName=resbackup"),
        r("2026-11-26T02:38:52Z", "Sec 4732", "SubjectUserName=Administrator SubjectLogonId=0x5d3b7e1 MemberSid=S-1-5-21-1844720531-402288109-3197741853-1009 TargetUserName=Administrators"),
        r("2026-11-26T02:44:17Z", "Sec 4688", "SubjectUserName=tdresner SubjectLogonId=0x5d0a2c4 NewProcessName=C:\\Program Files\\7-Zip\\7z.exe"),
        r("2026-11-26T02:52:19Z", "Sec 4779", "AccountName=tdresner LogonID=0x5d0a2c4 SessionName=RDP-Tcp#7 ClientName=LCH-NA02 ClientAddress=10.30.8.42"),
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "row", xp: 40,
      prompt: "1. Drop every record from before the restart: logon IDs are unique only within one boot.\n2. Keep the records that carry 0x5d0a2c4 in SubjectLogonId, TargetLogonId or LogonID.\n3. Keep the child session separate: it gets its own row later.\n4. Fill tdresner's row.",
      artifactIds: ["sec"],
      fields: [
        {
          id: "start", label: "Session start (UTC)", format: "utc", tolerance: 1,
          accept: ["2026-11-26 02:10", "02:10"],
          coach: "The 4624 whose TargetLogonId is 0x5d0a2c4, on this boot.",
          traps: [{ value: "2026-11-18 14:02", say: "That 4624 is from before the 22 November restart (System 6005). The same number named oardley's session then." }],
        },
        {
          id: "src", label: "Source address", format: "ip",
          accept: ["10.30.8.42"],
          coach: "IpAddress on the opening 4624, confirmed by ClientAddress on the 4779.",
        },
        {
          id: "procs", label: "Processes started in this session, this boot (not its child)", format: "int",
          accept: ["5"],
          coach: "Count 4688 records with 0x5d0a2c4 in SubjectLogonId, and the one SYSTEM created for it, where 0x5d0a2c4 is the TargetLogonId.",
          traps: [
            { value: "4", say: "One 4688 was created by SYSTEM (SubjectLogonId 0x3e7) for this session: its TargetLogonId is 0x5d0a2c4. It belongs in the count." },
            { value: "6", say: "Six counts one record too many: either oardley's mmc.exe from before the restart, or the child session's cmd.exe (0x5d3b7e1)." },
            { value: "7", say: "Seven counts oardley's mmc.exe from before the restart and the child session's cmd.exe (0x5d3b7e1). Neither belongs to this row." },
          ],
        },
        {
          id: "child", label: "Child sessions it opened (logon IDs, comma separated)", format: "set", item: "text",
          accept: ["0x5d3b7e1"],
          coach: "A 4648 from this session supplies other credentials; the 4624 written right after it opens the child.",
          traps: [
            { value: "0x5d0a113", item: true, say: "0x5d0a113 is the network logon of the NLA check that came before the session, not a child of it." },
            { value: "0x5c9f0d7", item: true, say: "0x5c9f0d7 is the night audit job's batch session, started by the Task Scheduler at 02:00." },
          ],
        },
        {
          id: "state", label: "State of the session at the end of this extract", format: "choice",
          options: ["Logged off", "Disconnected, never logged off", "Still connected from 10.30.8.42"],
          accept: ["Disconnected, never logged off"],
          coach: "A 4779 is a disconnect. A logoff would be 4647 or 4634 for the logon ID.",
        },
      ],
      hint: "Boot first, then the three columns that can hold the ID, then keep parent and child apart.",
      where: "System 6005 marks the restart. For each Security record read the logon ID columns (the subject's, the target's, and the one Remote Desktop records use) and the event ID.",
      worked: "The 22 November restart (6005) cuts off oardley's rows. Session 0x5d0a2c4 opened at 02:10:03 from 10.30.8.42 (after the NLA type 3, 0x5d0a113). Processes: userinit.exe (created by SYSTEM, TargetLogonId), explorer.exe, cmd.exe, powershell.exe and 7z.exe: 5. The 4648 at 02:31:07 opened child 0x5d3b7e1 (Administrator), which created resbackup and added it to Administrators. At 02:52:19 the session disconnected (4779) and no 4647 or 4634 follows: disconnected, never logged off.",
      debrief: "The row now holds only what this session did on this boot. The child session gets its own row, because its actions (the new admin account) run under Administrator, and the open state tells the incident lead the session can come back.",
    },
  ],
};

export const IRSESS_MX2: MissionTask = {
  type: "mission",
  id: "irsess-mx2",
  heading: "Which Job Logs On at 02:00?",
  mentor: MENTOR,
  story: "At 02:00:02 UTC the SIEM rule Off-hours logon to LCH-RES01 fires on a 4624 for svc-nightaudit, LogonType 4. It lands ten minutes before the session Greer is rebuilding. Greer: \"Before anyone calls it the night audit, show me the task on this server, as this account, at this time, and the change that put it there.\"",
  objective: "Match the 02:00 logon to a scheduled task on LCH-RES01 and to the change that covers it.",
  artifacts: [
    {
      id: "evt",
      title: "The alerting record (extract)",
      format: "mono",
      body: "EventID=4624 TimeCreated=2026-11-26T02:00:02.6047113Z Computer=LCH-RES01.lochbray.example TargetUserName=svc-nightaudit TargetDomainName=LOCHBRAY TargetLogonId=0x5c9f0d7 LogonType=4 LogonProcessName=Advapi ProcessName=C:\\Windows\\System32\\svchost.exe IpAddress=-",
    },
    {
      id: "tasks",
      title: "schtasks /query /v /fo list, LCH-RES01 and LCH-RES02 (extract, times UTC)",
      format: "mono",
      body: [
        "HostName: LCH-RES01   TaskName: \\Lochbray\\NightAudit    Run As User: LOCHBRAY\\svc-nightaudit  Schedule Type: Daily  Start Time: 02:00:00  Status: Ready",
        "HostName: LCH-RES01   TaskName: \\Lochbray\\RateSync      Run As User: LOCHBRAY\\svc-ratesync    Schedule Type: Daily  Start Time: 04:30:00  Status: Ready",
        "HostName: LCH-RES02   TaskName: \\Lochbray\\GuestExport   Run As User: LOCHBRAY\\svc-pmsreport   Schedule Type: Daily  Start Time: 02:00:00  Status: Ready",
      ].join("\n"),
    },
    {
      id: "chg",
      title: "Change records naming PMS night jobs",
      format: "text",
      body: "CHG0041177, approved March 2025: register \\Lochbray\\NightAudit on LCH-RES01, daily 02:00 UTC, run as LOCHBRAY\\svc-nightaudit (PMS vendor night audit). Closed complete.\n\nCHG0041402, approved October 2026: register \\Lochbray\\GuestExport on LCH-RES02 (the reporting replica), daily 02:00 UTC, run as LOCHBRAY\\svc-pmsreport. Closed complete.",
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 20,
      prompt: "1. Read the record: host, account, logon type, time.\n2. Find the task that runs on that host as that account at that time.\n3. Name the change that registered it. One record names a job at the same minute on another server.",
      artifactIds: ["evt", "tasks", "chg"],
      fields: [
        {
          id: "task", label: "The task that explains the logon (task name)", format: "text",
          accept: ["\\Lochbray\\NightAudit", "NightAudit", "Lochbray\\NightAudit"],
          coach: "Match HostName, Run As User and Start Time with the record.",
          traps: [{ value: "\\Lochbray\\GuestExport", say: "GuestExport also runs at 02:00, but on LCH-RES02 and as svc-pmsreport. The record is svc-nightaudit on LCH-RES01." }],
        },
        {
          id: "chg", label: "The change that covers it (number)", format: "text",
          accept: ["CHG0041177"],
          coach: "The change must name the same task, host and account.",
          traps: [{ value: "CHG0041402", say: "That change registered GuestExport on LCH-RES02. Same minute, different server and account." }],
        },
      ],
      hint: "Same minute is not the same job. Host and account decide.",
      where: "Record: Computer, TargetUserName, LogonType, TimeCreated. Task list: HostName, Run As User, Start Time. Changes: task, host, account.",
      worked: "LogonType 4 for svc-nightaudit on LCH-RES01 at 02:00:02, from svchost.exe (the Task Scheduler). \\Lochbray\\NightAudit runs on LCH-RES01 daily at 02:00 as svc-nightaudit, registered by CHG0041177. GuestExport and CHG0041402 are on LCH-RES02 with another account.",
      debrief: "The batch logon, the task and the change agree on host, account and minute. The session it opened, 0x5c9f0d7, is its own; none of its records belong to tdresner's session.",
    },
  ],
};
