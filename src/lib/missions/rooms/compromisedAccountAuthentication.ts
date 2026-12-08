/**
 * compromised-account-authentication (IR track): the room's practical missions.
 *
 *  - iracct-mx1 (SIGNATURE) "Trace ovaudrey: Every Authentication From the VPN Address": from a merged
 *    export of DC and server records the learner separates the intruder's rows from the owner's and the
 *    scheduled task's, states first and last seen, the systems reached and the second account, then
 *    writes the hand-back to the IR lead.
 *  - iracct-mx2 "Which Task, Which Change?": before the verdict on the 02:00 billing-server logon the
 *    learner reads the Task Scheduler export and the change records (one near miss) and names both.
 */
import type { MissionTask } from "../types";

const MENTOR = "Ossian Wenlock";

const row = (t: string, dc: string, id: number, rest: string) => `${t}  ${dc.padEnd(10)} ${String(id).padEnd(5)} ${rest}`;

export const IRACCT_MX1: MissionTask = {
  type: "mission",
  id: "iracct-mx1",
  heading: "Trace ovaudrey: Every Authentication From the VPN Address",
  mentor: MENTOR,
  story: "26 November, 09:30 UTC. Bryony has merged every authentication record for ovaudrey and adm-ovaudrey from FLT-DC01, FLT-DC03 and the servers into one export. FLT-DC02's export has not arrived yet. Ossian wants the trace by noon: \"Which rows are the intruder, which are Ottilie, which are machines. First and last seen, what they reached, and whether the admin account is gone too.\"",
  objective: "Attribute each row to the intruder, the owner or a scheduled task, then state first and last seen, the systems reached and the second account, and write the hand-back.",
  artifacts: [
    {
      id: "vpn",
      title: "FLT-ASA-VPN01, pool assignments for 10.250.8.37 (UTC)",
      format: "mono",
      body: [
        "Nov 25 18:02:11 FLT-ASA-VPN01 %ASA-6-722051: Group <FLT-Staff> User <jrask> IP <198.51.100.214> IPv4 Address <10.250.8.37> IPv6 address <::> assigned to session",
        "Nov 25 19:44:50 FLT-ASA-VPN01 %ASA-4-113019: Group = FLT-Staff, Username = jrask, IP = 198.51.100.214, Session disconnected. Session Type: SSL, Duration: 1h:42m:39s, Bytes xmt: 2210894, Bytes rcv: 611204, Reason: User Requested",
        "Nov 26 01:49:26 FLT-ASA-VPN01 %ASA-6-722051: Group <FLT-Staff> User <ovaudrey> IP <203.0.113.140> IPv4 Address <10.250.8.37> IPv6 address <::> assigned to session",
        "Nov 26 02:31:52 FLT-ASA-VPN01 %ASA-4-113019: Group = FLT-Staff, Username = ovaudrey, IP = 203.0.113.140, Session disconnected. Session Type: SSL, Duration: 0h:42m:26s, Bytes xmt: 9804411, Bytes rcv: 1205377, Reason: User Requested",
      ].join("\n"),
    },
    {
      id: "auth",
      title: "Merged authentication export, ovaudrey and adm-ovaudrey, 25 to 26 November (TimeCreated UTC; FLT-DC02 not yet received)",
      format: "mono",
      body: [
        "TimeCreated (UTC)         Computer   Event Detail",
        row("2026-11-25T18:31:07Z", "FLT-DC01", 4768, "TargetUserName=jrask Status=0x0 PreAuthType=2 IpAddress=::ffff:10.250.8.37"),
        row("2026-11-26T01:56:14Z", "FLT-DC03", 4771, "TargetUserName=adm-ovaudrey Status=0x18 PreAuthType=2 IpAddress=::ffff:10.250.8.37"),
        row("2026-11-26T01:58:40Z", "FLT-DC01", 4768, "TargetUserName=ovaudrey Status=0x0 PreAuthType=2 TicketEncryptionType=0x17 IpAddress=::ffff:10.250.8.37"),
        row("2026-11-26T02:00:01Z", "FLT-BILL02", 4624, "TargetUserName=ovaudrey LogonType=4 AuthenticationPackageName=Negotiate ProcessName=C:\\Windows\\System32\\svchost.exe IpAddress=-"),
        row("2026-11-26T02:03:48Z", "FLT-DC01", 4769, "TargetUserName=ovaudrey@CORP.FAIRLIGHT.EXAMPLE ServiceName=svc-billsql TicketEncryptionType=0x17 Status=0x0 IpAddress=::ffff:10.250.8.37"),
        row("2026-11-26T02:05:12Z", "FLT-DC01", 4776, "TargetUserName=ovaudrey Workstation=DESKTOP-R8D2JQF Status=0x0"),
        row("2026-11-26T02:05:12Z", "FLT-BILL01", 4624, "TargetUserName=ovaudrey LogonType=3 AuthenticationPackageName=NTLM WorkstationName=DESKTOP-R8D2JQF IpAddress=10.250.8.37"),
        row("2026-11-26T02:11:05Z", "FLT-DC03", 4768, "TargetUserName=adm-ovaudrey Status=0x0 PreAuthType=2 TicketEncryptionType=0x17 IpAddress=::ffff:10.250.8.37"),
        row("2026-11-26T02:12:30Z", "FLT-NMS01", 4624, "TargetUserName=adm-ovaudrey LogonType=3 AuthenticationPackageName=Kerberos IpAddress=10.250.8.37"),
        row("2026-11-26T08:04:22Z", "FLT-DC01", 4768, "TargetUserName=ovaudrey Status=0x0 PreAuthType=2 TicketEncryptionType=0x12 IpAddress=::ffff:10.20.14.21"),
        row("2026-11-26T08:04:23Z", "FLT-DC01", 4769, "TargetUserName=ovaudrey@CORP.FAIRLIGHT.EXAMPLE ServiceName=FLT-NMS02$ TicketEncryptionType=0x12 Status=0x0 IpAddress=::ffff:10.20.14.21"),
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "trace", xp: 40,
      prompt: "1. Use the VPN lines to decide which rows from 10.250.8.37 belong to ovaudrey's session (pool addresses are reused).\n2. Mark each remaining row: intruder, Ottilie's own workstation, or a machine acting on a schedule.\n3. From the intruder's rows only, give first and last seen, the servers it logged on to, and whether the admin account's password was accepted.",
      artifactIds: ["vpn", "auth"],
      fields: [
        {
          id: "first", label: "First successful authentication by the intruder (UTC)", format: "utc", tolerance: 1,
          accept: ["2026-11-26 01:58", "01:58"],
          coach: "A failure is an attempt, not a success. Look for the first Status 0x0 from 10.250.8.37 inside ovaudrey's VPN session.",
          traps: [
            { value: "2026-11-26 01:56", say: "01:56:14 is a 4771 with Status 0x18: a wrong password for adm-ovaudrey. An attempt, not a success." },
            { value: "01:56", say: "01:56:14 is a 4771 with Status 0x18: a wrong password for adm-ovaudrey. An attempt, not a success." },
            { value: "2026-11-25 18:31", say: "At 18:31 on 25 November 10.250.8.37 belonged to jrask's VPN session. Pool addresses are reused; the row is someone else's." },
          ],
        },
        {
          id: "last", label: "Last record from the intruder's source in this export (UTC)", format: "utc", tolerance: 1,
          accept: ["2026-11-26 02:12", "02:12"],
          coach: "The last row from 10.250.8.37 while ovaudrey's VPN session was open. The 08:04 rows come from another address.",
          traps: [{ value: "2026-11-26 08:04", say: "The 08:04 rows come from 10.20.14.21, Ottilie's own workstation FLT-NE-WS21, with AES tickets: the owner starting her day." }],
        },
        {
          id: "reached", label: "Servers the intruder logged on to (comma separated)", format: "set", item: "host",
          accept: ["FLT-BILL01", "FLT-NMS01"],
          coach: "A logon is a 4624 on the server that was reached. Keep only the 4624 rows that come from the VPN address.",
          traps: [
            { value: "FLT-BILL02", item: true, say: "The FLT-BILL02 row is LogonType 4 with no source address, run by svchost.exe at 02:00 sharp: a scheduled batch logon on that server, not a network logon from the VPN." },
            { value: "FLT-DC01", item: true, say: "A domain controller that issues a ticket is not a system the account logged on to. The tickets are the path; the 4624 rows are the destinations." },
            { value: "FLT-DC03", item: true, say: "A domain controller that issues a ticket is not a system the account logged on to. The tickets are the path; the 4624 rows are the destinations." },
          ],
        },
        {
          id: "adm", label: "Was adm-ovaudrey's password accepted from the intruder's source?", format: "choice",
          options: ["Yes: a 4768 with Status 0x0 followed the failure", "No: the only adm-ovaudrey record from that source is a failure"],
          accept: ["Yes: a 4768 with Status 0x0 followed the failure"],
          coach: "Read every adm-ovaudrey row, not just the first. The trace follows the accounts whose password was accepted.",
        },
      ],
      hint: "Attribute by source and session window first, account second. The owner, a scheduled task and the intruder all use the same account name here.",
      where: "VPN: which user held 10.250.8.37 and from when to when. Export: IpAddress, Status, LogonType and TicketEncryptionType of each row.",
      worked: "ovaudrey's VPN session held 10.250.8.37 from 01:49:26 to 02:31:52; the 18:31 row is jrask's earlier session. Intruder rows: 01:56:14 4771 adm-ovaudrey 0x18 (attempt), 01:58:40 4768 ovaudrey 0x0 RC4 (first success), 02:03:48 4769 svc-billsql RC4, 02:05:12 4776 and 4624 NTLM on FLT-BILL01 from DESKTOP-R8D2JQF, 02:11:05 4768 adm-ovaudrey 0x0 (the admin password is now known), 02:12:30 4624 on FLT-NMS01 (last seen). FLT-BILL02 at 02:00:01 is a LogonType 4 batch logon: the scheduled task. 08:04 is Ottilie at FLT-NE-WS21 with AES. Servers reached: FLT-BILL01 and FLT-NMS01.",
      debrief: "One account name, three actors: the intruder on a VPN address, the owner on her workstation and a task on a schedule. Attributing by source and session window keeps the owner's morning and the task out of the intruder's timeline, and it shows the finding the alert never raised: the admin account was guessed on the second try and used on a Tier 1 server.",
    },
    {
      kind: "report", id: "handback", xp: 30,
      prompt: "Write Bryony's hand-back to Ossian. Short sentences, UTC times, each claim from the export.",
      slots: [
        {
          id: "status", label: "As of, sources covered, and what is missing", maxWords: 50, placeholder: "As-of time, which logs, which gap",
          checks: [
            { label: "States what is missing", anyOf: ["FLT-DC02", "DC02"] },
            { label: "Names the sources covered", anyOf: ["DC01", "DC03", "VPN", "ASA"] },
          ],
        },
        {
          id: "findings", label: "Intruder activity: first and last seen, systems, accounts", maxWords: 80, placeholder: "Times, servers, accounts, from 10.250.8.37",
          checks: [
            { label: "First seen", anyOf: ["01:58"] },
            { label: "Last seen", anyOf: ["02:12"] },
            { label: "Names FLT-BILL01", anyOf: ["FLT-BILL01", "BILL01"] },
            { label: "Names FLT-NMS01", anyOf: ["FLT-NMS01", "NMS01"] },
            { label: "Says adm-ovaudrey is compromised", anyOf: ["adm-ovaudrey"] },
          ],
          forbidden: [{ pattern: "re:(logged on|logon|reached)[^.]*FLT-BILL02", say: "FLT-BILL02's 02:00 logon is the scheduled task, not the intruder." }],
        },
        {
          id: "next", label: "Credentials at risk and next steps", maxWords: 60, placeholder: "Which credentials, which actions",
          checks: [
            { label: "Names the service account whose ticket was requested with RC4", anyOf: ["svc-billsql"] },
            { label: "Resets or disables the compromised accounts", anyOf: ["reset", "disable", "rotate"] },
            { label: "Mentions the scheduled task the reset will break", anyOf: ["CDR-Feed-Check", "scheduled task", "task"] },
          ],
        },
      ],
      solution: {
        slots: {
          status: "As of 09:30 UTC 26 November: FLT-DC01, FLT-DC03, the servers and the VPN gateway are covered. FLT-DC02's export is still missing.",
          findings: "From 10.250.8.37 (ovaudrey's VPN session from 203.0.113.140): first success 01:58:40, a Kerberoast-style RC4 request for svc-billsql, NTLM logon on FLT-BILL01 from DESKTOP-R8D2JQF, then adm-ovaudrey's password accepted at 02:11:05 and used on FLT-NMS01 at 02:12:30, last seen.",
          next: "svc-billsql's password is at risk from the RC4 ticket. Reset ovaudrey and adm-ovaudrey and rotate svc-billsql, and move the CDR-Feed-Check scheduled task first, because the reset will break it.",
        },
      },
      hint: "Three short paragraphs: what you looked at, what the intruder did, what must happen to the credentials.",
      where: "Your answers in the previous step, the missing export named in the export's title, and the second reading on RC4 and stored credentials.",
      worked: "Status: as of 09:30 UTC, DC01, DC03, servers and VPN covered; FLT-DC02 missing.\nFindings: from 10.250.8.37, first success 01:58:40, svc-billsql RC4 ticket 02:03:48, NTLM logon on FLT-BILL01 02:05:12, adm-ovaudrey accepted 02:11:05 and used on FLT-NMS01 02:12:30.\nNext: svc-billsql at risk; reset ovaudrey and adm-ovaudrey, rotate svc-billsql, and move the CDR-Feed-Check task before the reset.",
      debrief: "A hand-back that names its gap (FLT-DC02) tells the lead what could still change the picture. The admin account and the roasted service account widen containment beyond the one account in the alert.",
    },
  ],
};

export const IRACCT_MX2: MissionTask = {
  type: "mission",
  id: "iracct-mx2",
  heading: "Which Task, Which Change?",
  mentor: MENTOR,
  story: "The SOC rule \"Engineer accounts authenticating to billing servers between 00:00 and 05:00 UTC\" also fired on FLT-BILL02 at 02:00:01. Bryony has the server's Task Scheduler export and the change records. Ossian: \"A task can explain a logon only if it runs on this server, as this account, at this minute. Name it and name the change that put it there.\"",
  objective: "Match the 02:00 logon on FLT-BILL02 to a scheduled task and to the change that registered it.",
  artifacts: [
    {
      id: "alert",
      title: "The alerting record, FLT-BILL02 Security log",
      format: "mono",
      body: "EventID=4624 TimeCreated=2026-11-26T02:00:01.4021786Z Computer=FLT-BILL02.corp.fairlight.example TargetUserName=ovaudrey TargetDomainName=FAIRLIGHT LogonType=4 LogonProcessName=Advapi AuthenticationPackageName=Negotiate ProcessName=C:\\Windows\\System32\\svchost.exe IpAddress=- WorkstationName=-",
    },
    {
      id: "tasks",
      title: "schtasks /query /v /fo csv, FLT-BILL01 and FLT-BILL02 (extract, times UTC)",
      format: "mono",
      body: [
        "\"HostName\",\"TaskName\",\"Next Run Time\",\"Status\",\"Last Run Time\",\"Author\",\"Task To Run\",\"Run As User\",\"Schedule Type\",\"Start Time\"",
        "\"FLT-BILL01\",\"\\Fairlight\\CDR-Feed-Check\",\"27/11/2026 02:00:00\",\"Disabled\",\"13/03/2026 02:00:00\",\"FAIRLIGHT\\ovaudrey\",\"D:\\cdr\\feedcheck.exe --all\",\"FAIRLIGHT\\ovaudrey\",\"Daily\",\"02:00:00\"",
        "\"FLT-BILL02\",\"\\Fairlight\\CDR-Archive\",\"27/11/2026 00:30:00\",\"Ready\",\"26/11/2026 00:30:00\",\"FAIRLIGHT\\svc-cdrfeed\",\"D:\\cdr\\archive.cmd\",\"FAIRLIGHT\\svc-cdrfeed\",\"Daily\",\"00:30:00\"",
        "\"FLT-BILL02\",\"\\Fairlight\\CDR-Feed-Check\",\"27/11/2026 02:00:00\",\"Ready\",\"26/11/2026 02:00:00\",\"FAIRLIGHT\\ovaudrey\",\"D:\\cdr\\feedcheck.exe --billing\",\"FAIRLIGHT\\ovaudrey\",\"Daily\",\"02:00:00\"",
      ].join("\n"),
    },
    {
      id: "chg",
      title: "Change records naming CDR-Feed-Check",
      format: "text",
      body: "CHG0049931, implemented 14 February 2026: register scheduled task \\Fairlight\\CDR-Feed-Check on FLT-BILL02, daily 02:00 UTC, run as FAIRLIGHT\\ovaudrey with stored password (billing platform team). State: Closed complete.\n\nCHG0050377, raised 2 March 2026: move \\Fairlight\\CDR-Feed-Check on FLT-BILL02 to the service account FAIRLIGHT\\svc-cdrfeed. State: Cancelled (resourcing).\n\nCHG0050112, implemented 13 March 2026: disable \\Fairlight\\CDR-Feed-Check on FLT-BILL01 after the feed moved to FLT-BILL02. State: Closed complete.",
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 20,
      prompt: "1. Read the alerting record: host, account, logon type, minute.\n2. Find the task in the export that runs on that host, as that account, at that minute, and is enabled.\n3. Find the change that put that task there and is complete. Watch for records that name the same task but cover something else.",
      artifactIds: ["alert", "tasks", "chg"],
      fields: [
        {
          id: "task", label: "The scheduled task that explains the logon (task name)", format: "text",
          accept: ["\\Fairlight\\CDR-Feed-Check", "CDR-Feed-Check", "Fairlight\\CDR-Feed-Check"],
          coach: "Match host, Run As User and Start Time with the record. The task on FLT-BILL01 has the same name but is on another server and disabled.",
          traps: [{ value: "\\Fairlight\\CDR-Archive", say: "CDR-Archive runs at 00:30 as svc-cdrfeed. The record is ovaudrey at 02:00." }],
        },
        {
          id: "chg", label: "The change that registered it (number)", format: "text",
          accept: ["CHG0049931"],
          coach: "Pick the completed change that registered the task on FLT-BILL02 as ovaudrey.",
          traps: [
            { value: "CHG0050377", say: "That change would have moved the task to svc-cdrfeed, but it was cancelled. It explains why the task still runs as ovaudrey; it did not register it." },
            { value: "CHG0050112", say: "That change disabled the copy on FLT-BILL01. It says nothing about the task on FLT-BILL02." },
          ],
        },
      ],
      hint: "Same task name, two servers, three changes. Only one task and one change fit this host, this account and this minute.",
      where: "Record: Computer, TargetUserName, LogonType, TimeCreated. Export: HostName, Status, Run As User, Start Time. Changes: what each did, where, and its state.",
      worked: "The record is LogonType 4 for ovaudrey on FLT-BILL02 at 02:00:01, run by svchost.exe, the Task Scheduler's host. The export's \\Fairlight\\CDR-Feed-Check on FLT-BILL02 is Ready, runs daily at 02:00 as FAIRLIGHT\\ovaudrey. CHG0049931 registered it on FLT-BILL02 and is closed complete. CHG0050377 (move it to svc-cdrfeed) was cancelled, and CHG0050112 disabled the FLT-BILL01 copy.",
      debrief: "The task, the host, the account and the minute all line up with a completed change, so the logon is explained. The cancelled change matters too: the task still stores ovaudrey's password as an LSA secret on FLT-BILL02, and a reset during containment will break it.",
    },
  ],
};
