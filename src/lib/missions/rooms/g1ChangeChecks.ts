/**
 * Verdict fix (variety audit, roadmap item 1) for four rooms whose verdict task used to
 * hand the answer over in an IT note ("change ticket X approves this"). The learner now
 * gets the change calendar as evidence, with one near miss (wrong host, wrong window or
 * wrong scope), and names the covering record BEFORE the verdict task.
 *
 *   memory-disk-forensics      mdf-chg1     before mdf-ac1   (near miss: another host)
 *   log-entry-anatomy          loganat-chg1 before loganat-ac1 (near miss: last month's window)
 *   edr-detection-investigation edr-chg1    before edr-ac1   (near miss: the pilot, closed)
 *   commodity-initial-access   mcia-chg1    before mcia-ac1  (near miss: the pilot hosts)
 *
 * The calendars are ServiceNow change_request list exports (number, short_description,
 * cmdb_ci, assignment_group, assigned_to, state, start_date, end_date), times in UTC.
 */
import type { MissionTask } from "../types";

const COVER_WHY = [
  "Another host",
  "Its window had ended",
  "Another account or scanner",
  "It was never approved",
];

const csv = (rows: string[][]) => rows.map(r => r.map(c => `"${c}"`).join(",")).join("\n");
const HEAD = ["number", "short_description", "cmdb_ci", "assignment_group", "assigned_to", "state", "start_date", "end_date"];

// ─── memory-disk-forensics ────────────────────────────────────────────────────

export const MDF_CHANGE_CHECK: MissionTask = {
  type: "mission",
  id: "mdf-chg1",
  heading: "Find the Change Record Before You Call It",
  story: "The detection on FS-BACKUP-02 is a shadow-copy deletion, the ransomware precursor from Reading 5. The backup team says \"that is our retention job, there is a change for it\". On shift you never take that on trust: you open the change calendar and find the record that covers this host, this account and this time.",
  objective: "Name the change record that covers the 04:00 deletion on FS-BACKUP-02, and say why the look-alike record does not.",
  artifacts: [
    {
      id: "mdf-alert", title: "The alert (CrowdStrike Falcon ProcessRollup2, UTC)", format: "mono",
      body: "timestamp           2026-04-20T04:00:12Z\nComputerName        FS-BACKUP-02\nUserName            SOLVIX\\svc-veeam-backup\nParentBaseFileName  VeeamAgentSvc.exe\nFileName            vssadmin.exe\nCommandLine         vssadmin.exe delete shadows /for=D: /oldest",
    },
    {
      id: "mdf-calendar", title: "Change calendar export, Infrastructure, week of 2026-04-20 (ServiceNow change_request, UTC)", format: "mono",
      body: csv([HEAD,
        ["CHG-40188", "Extend volume D: by 2 TB", "FS-BACKUP-02", "Storage Ops", "r.ilan", "Closed", "2026-04-18 22:00:00", "2026-04-18 23:00:00"],
        ["CHG-40209", "Veeam retention job: delete shadow copies older than 14 days on D: (nightly, run as svc-veeam-backup)", "FS-BACKUP-01", "Backup Ops", "t.mendel", "Implement", "2026-04-01 03:45:00", "2026-06-30 04:30:00"],
        ["CHG-40217", "Veeam retention job: delete shadow copies older than 14 days on D: (nightly 03:45-04:30, run as svc-veeam-backup)", "FS-BACKUP-02", "Backup Ops", "t.mendel", "Implement", "2026-04-01 03:45:00", "2026-06-30 04:30:00"],
        ["CHG-40230", "Monthly cumulative update", "FS-PRINT-03", "Windows Ops", "d.peretz", "Scheduled", "2026-04-21 20:00:00", "2026-04-21 23:00:00"],
      ]),
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 20,
      prompt: "1. Read the alert: host, account, command and time.\n2. Find the change record whose host, work and window all match it.\n3. Say why the record that looks most like it does not cover this alert.",
      artifactIds: ["mdf-alert", "mdf-calendar"],
      fields: [
        {
          id: "chg", label: "Change record that covers this alert", format: "text", placeholder: "CHG-...",
          accept: ["CHG-40217", "re:^chg-?\\s?40217$"],
          coach: "A record covers an alert only when its host (cmdb_ci), its work and its window all match the alert. Check each column against FS-BACKUP-02 at 04:00:12.",
          traps: [
            { value: "CHG-40209", say: "CHG-40209 describes the same job, but its cmdb_ci is FS-BACKUP-01. A change for one server does not approve the same command on another." },
            { value: "CHG-40188", say: "CHG-40188 is on the right host, but it extended a volume on 18 April and is closed. It approves no shadow-copy deletion." },
          ],
        },
        {
          id: "why", label: "Why CHG-40209 does not cover it", format: "choice", options: COVER_WHY,
          accept: ["Another host"],
          coach: "Compare CHG-40209's cmdb_ci with the alert's ComputerName.",
        },
      ],
      hint: "Match three things: the host, the work described, and the window around 04:00:12.",
      where: "Two records describe the Veeam retention job. Only one has cmdb_ci FS-BACKUP-02.",
      worked: "**CHG-40217**: cmdb_ci FS-BACKUP-02, the retention job run as svc-veeam-backup, nightly 03:45 to 04:30, in Implement. **CHG-40209** is the same job for **another host** (FS-BACKUP-01). CHG-40188 is the right host but other work, already closed.",
      debrief: "A change number in a ticket is a claim; the calendar is the evidence. Check host, work, account and window every time, because the record that \"covers\" an alert is often for the server next to it. You cite CHG-40217 in the verdict you give next.",
    },
  ],
};

// ─── log-entry-anatomy ────────────────────────────────────────────────────────

export const LOGANAT_CHANGE_CHECK: MissionTask = {
  type: "mission",
  id: "loganat-chg1",
  heading: "Is the Scanner Allowed Tonight?",
  story: "The dashboard escalates every FortiGate IPS event with severity=critical. The one on screen comes from 10.20.1.50 at 02:10 UTC. The vulnerability team says their scanner runs every month. Before you decide, find the change record that allows this scan, from this address, against this subnet, tonight.",
  objective: "Name the change record that covers the 02:10 IPS event, and say why the near miss does not.",
  artifacts: [
    {
      id: "loganat-ips", title: "The event (FortiGate UTM IPS log, key=value)", format: "mono",
      body: "date=2026-03-02 time=02:10:04 devname=\"FGT-MER-CORE01\" tz=\"+0000\" logid=\"0419016384\" type=\"utm\" subtype=\"ips\" eventtype=\"signature\" level=\"alert\" severity=\"critical\" srcip=10.20.1.50 srcintf=\"vlan20\" dstip=10.20.4.17 dstport=443 dstintf=\"vlan40\" dstintfrole=\"dmz\" action=\"detected\" attack=\"SQL.Injection.Generic\" attackid=15621 policyid=14",
    },
    {
      id: "loganat-calendar", title: "Change calendar export, Security, March 2026 (ServiceNow change_request, UTC)", format: "mono",
      body: csv([HEAD,
        ["CHG-90871", "Monthly authenticated vulnerability scan, DMZ 10.20.4.0/24, scanner QLYS-SCN01 (10.20.1.50)", "DMZ-SUBNET-10.20.4.0", "Vulnerability Mgmt", "o.sasson", "Closed", "2026-02-02 02:00:00", "2026-02-02 04:00:00"],
        ["CHG-91004", "Monthly authenticated vulnerability scan, DMZ 10.20.4.0/24, scanner QLYS-SCN01 (10.20.1.50)", "DMZ-SUBNET-10.20.4.0", "Vulnerability Mgmt", "o.sasson", "Scheduled", "2026-03-02 02:00:00", "2026-03-02 04:00:00"],
        ["CHG-91011", "Monthly authenticated vulnerability scan, server VLAN 10.20.3.0/24, scanner QLYS-SCN02 (10.20.1.51)", "SRV-SUBNET-10.20.3.0", "Vulnerability Mgmt", "o.sasson", "Scheduled", "2026-03-02 02:00:00", "2026-03-02 04:00:00"],
      ]),
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 20,
      prompt: "1. Read srcip, dstip and the time in the IPS log.\n2. Find the change record whose scanner, target subnet and window all match.\n3. Say why CHG-90871 does not cover tonight's event.",
      artifactIds: ["loganat-ips", "loganat-calendar"],
      fields: [
        {
          id: "chg", label: "Change record that covers this event", format: "text", placeholder: "CHG-...",
          accept: ["CHG-91004", "re:^chg-?\\s?91004$"],
          coach: "The record must name the scanner at srcip, the subnet that holds dstip, and a window around 02:10 on 2 March.",
          traps: [
            { value: "CHG-90871", say: "CHG-90871 is the same scan, but its window was 2 February and it is closed. Last month's approval does not cover tonight." },
            { value: "CHG-91011", say: "CHG-91011 is tonight, but for the other scanner (10.20.1.51) against the server VLAN. The event's srcip is 10.20.1.50 and its dstip is in the DMZ." },
          ],
        },
        {
          id: "why", label: "Why CHG-90871 does not cover it", format: "choice", options: COVER_WHY,
          accept: ["Its window had ended"],
          coach: "Compare CHG-90871's start_date and end_date with the event's date.",
        },
      ],
      hint: "Three columns decide it: the scanner in short_description, the subnet, and the dates.",
      where: "Two records name 10.20.1.50 and the DMZ. Only one has a window on 2026-03-02.",
      worked: "**CHG-91004**: QLYS-SCN01 (10.20.1.50) against the DMZ, 2026-03-02 02:00 to 04:00. **CHG-90871** is the same scan last month: **its window had ended**. CHG-91011 is tonight but another scanner and subnet.",
      debrief: "Recurring work gets a new record each time, so last month's number is a classic near miss. Severity=critical is the vendor's rating of the signature; whether this event is allowed is a fact you check in the calendar.",
    },
  ],
};

// ─── edr-detection-investigation ──────────────────────────────────────────────

export const EDR_CHANGE_CHECK: MissionTask = {
  type: "mission",
  id: "edr-chg1",
  heading: "Match the Detection to a Change",
  story: "Falcon fired High on regsvr32.exe on SRV-DEPLOY-07 during the afternoon. The deployment team says a rollout is on. A rollout is a claim until a change record matches the host, the module and the window.",
  objective: "Name the change record that covers the regsvr32 detection, and the detection field you matched to the record's work.",
  artifacts: [
    {
      id: "edr-detect", title: "The detection (Falcon EppDetectionSummaryEvent, UTC)", format: "mono",
      body: "timestamp          2026-02-03T15:10:04Z\nComputerName       SRV-DEPLOY-07\nUserName           NEXACORP\\svc-sccm\nParentImageFileName cmd.exe\nFileName           regsvr32.exe\nCommandLine        regsvr32.exe /s C:\\ProgramData\\NexaDeploy\\Modules\\ReportViewerCtl.dll\nSeverityName       High\nTactic             Stealth\nTechnique          System Binary Proxy Execution",
    },
    {
      id: "edr-calendar", title: "Change calendar export, Application Deployment (ServiceNow change_request, UTC)", format: "mono",
      body: csv([HEAD,
        ["CHG0052240", "Pilot: register ReportViewerCtl.dll on SRV-DEPLOY-07 with NexaDeploy", "SRV-DEPLOY-07", "App Deployment", "svc-sccm", "Closed", "2026-01-27 14:00:00", "2026-01-27 18:00:00"],
        ["CHG0052291", "Rollout: register ReportViewerCtl.dll on SRV-DEPLOY-07, then push to finance workstations (NexaDeploy, svc-sccm)", "SRV-DEPLOY-07", "App Deployment", "svc-sccm", "Implement", "2026-02-03 14:00:00", "2026-02-03 18:00:00"],
        ["CHG0052302", "Upgrade NexaDeploy agent to 5.4", "SRV-DEPLOY-08", "App Deployment", "svc-sccm", "Implement", "2026-02-03 14:00:00", "2026-02-03 18:00:00"],
      ]),
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 20,
      prompt: "1. Read the host, account, command line and time of the detection.\n2. Find the change record that matches all four.\n3. Name the detection field that ties it to the record's work.",
      artifactIds: ["edr-detect", "edr-calendar"],
      fields: [
        {
          id: "chg", label: "Change record that covers this detection", format: "text", placeholder: "CHG...",
          accept: ["CHG0052291", "re:^chg-?\\s?0052291$"],
          coach: "Check host, work and window. The detection fired at 15:10 on 3 February.",
          traps: [
            { value: "CHG0052240", say: "CHG0052240 is the same module on the same host, but it was the pilot on 27 January and is closed." },
            { value: "CHG0052302", say: "CHG0052302 is in tonight's window, but on SRV-DEPLOY-08 and for another piece of work." },
          ],
        },
        {
          id: "field", label: "Detection field that matches the record's work", format: "choice",
          options: ["CommandLine (the module path)", "SeverityName", "Tactic", "ParentImageFileName"],
          accept: ["CommandLine (the module path)"],
          coach: "Which field names the exact file the record says will be registered?",
        },
      ],
      hint: "The record describes the work by module name. Which field of the detection shows the module?",
      where: "Two records name ReportViewerCtl.dll on SRV-DEPLOY-07; only one has a window on 2026-02-03.",
      worked: "**CHG0052291**, matched on host, account, window and the module path in **CommandLine**. CHG0052240 was the closed pilot; CHG0052302 is another host.",
      debrief: "Severity and tactic are set by the pattern the moment it matches, so they cannot tell a rollout from an attack. The command line can: it names the exact module the record approves. A regsvr32 of a different DLL in the same window would not be covered.",
    },
  ],
};

// ─── commodity-initial-access ─────────────────────────────────────────────────

export const MCIA_CHANGE_CHECK: MissionTask = {
  type: "mission",
  id: "mcia-chg1",
  heading: "Is There a Change for This Paste-and-Run?",
  story: "Falcon fired on WS-6820: explorer.exe started PowerShell that downloaded a script and ran it in memory, the ClickFix shape. The user, y.cohen, is a DevOps engineer and says it was the Chocolatey install. Check the change calendar for a record that covers this host this week.",
  objective: "Name the change record that covers WS-6820 at 11:02 UTC on 17 April, and say why the pilot record does not.",
  artifacts: [
    {
      id: "mcia-detect", title: "The detection (Falcon DetectionSummaryEvent, UTC)", format: "mono",
      body: "timestamp     2026-04-17T11:02:08Z\nComputerName  WS-6820\nUserName      NEXACORP\\y.cohen\nParentBaseFileName explorer.exe\nCommandLine   powershell.exe -NoProfile -InputFormat None -ExecutionPolicy Bypass -Command \"[Net.ServicePointManager]::SecurityProtocol = 3072; iex ((New-Object Net.WebClient).DownloadString('<vendor install script URL>'))\"",
    },
    {
      id: "mcia-calendar", title: "Change calendar export, Engineering IT, April 2026 (ServiceNow change_request, UTC)", format: "mono",
      body: csv([HEAD,
        ["CHG-44102", "Pilot: install Chocolatey with the vendor's install script on WS-6801 to WS-6805", "ENG-WS-PILOT", "Engineering IT", "a.golan", "Closed", "2026-04-06 08:00:00", "2026-04-10 18:00:00"],
        ["CHG-44190", "Rollout: install Chocolatey with the vendor's install script on engineering workstations WS-6801 to WS-6840, run by each user", "ENG-WS", "Engineering IT", "a.golan", "Implement", "2026-04-13 08:00:00", "2026-04-19 18:00:00"],
        ["CHG-44201", "Rollout: install Chocolatey on finance workstations WS-7100 to WS-7140", "FIN-WS", "Engineering IT", "a.golan", "Scheduled", "2026-04-20 08:00:00", "2026-04-24 18:00:00"],
      ]),
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 20,
      prompt: "1. Read the host, user and time of the detection.\n2. Find the change record whose host range and window include them.\n3. Say why CHG-44102 does not cover this detection.",
      artifactIds: ["mcia-detect", "mcia-calendar"],
      fields: [
        {
          id: "chg", label: "Change record that covers this detection", format: "text", placeholder: "CHG-...",
          accept: ["CHG-44190", "re:^chg-?\\s?44190$"],
          coach: "The host must be inside the record's range and 11:02 on 17 April inside its window.",
          traps: [
            { value: "CHG-44102", say: "CHG-44102 was the pilot: WS-6801 to WS-6805, 6 to 10 April, closed. WS-6820 is outside its range and its window had ended." },
            { value: "CHG-44201", say: "CHG-44201 is for finance workstations and starts on 20 April. It covers neither this host nor this day." },
          ],
        },
        {
          id: "why", label: "Why CHG-44102 does not cover it", format: "choice",
          options: ["Another host range, and its window had ended", "Another account", "It was never approved", "It covers another tool"],
          accept: ["Another host range, and its window had ended"],
          coach: "Compare CHG-44102's host range and dates with WS-6820 on 17 April.",
        },
      ],
      hint: "Ranges matter: is 6820 between the first and last host of the record?",
      where: "Find the records whose short_description matches the work, then check that the host number falls inside the record's host range and the date inside its window.",
      worked: "**CHG-44190**: WS-6801 to WS-6840, 13 to 19 April, in Implement. **CHG-44102** was the pilot on **other hosts, and its window had ended**. CHG-44201 starts next week, for finance.",
      debrief: "A record covers the activity only when host, person and time fall inside it. You still check the download source in the verdict: a covering record approves the vendor's script, not any script pasted into the same window.",
    },
  ],
};
