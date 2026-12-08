/**
 * Room "ir-lifecycle-nist-csf" (Brackenford Rail): two practical missions.
 *
 *   irlc-mx1  the 01:40 count: sort the night's records (event, alert, case file, IT
 *             incident, declared incident), close the misfire, answer the manager   (fields, report)
 *   irlc-mx2  before the scanner verdict: find the change that covers the alert in the
 *             week's change calendar, with two near misses                           (fields)
 *
 * Fields steps only (no dataset): every value is read off the artifacts.
 */
import type { MissionTask } from "../types";
import { showArtifactsOnReports } from "./reportArtifacts";

const MENTOR = "Tomas Varga, Incident Response Lead, Brackenford Rail";

const RECORD_CHOICES = [
  "An event: an observation, nobody has judged it",
  "An alert: a tool's output, not yet a case",
  "A case file opened by a rule, waiting for triage",
  "An IT service incident, not a security case",
  "A declared cybersecurity incident",
];

export const IRLC_COUNT: MissionTask = {
  type: "mission",
  id: "irlc-mx1",
  heading: "The 01:40 Count: Sort the Night's Records",
  mentor: MENTOR,
  story: "Wednesday 14 October, 01:40 UTC. The night manager messages Priya: \"How many cybersecurity incidents do we have open right now?\" Five records sit on Priya's screens, from three tools. Two tools use the word incident, and they do not mean what NIST means by it.",
  objective: "Sort each record into what it really is, close the one that can close, and answer the manager with a count and a reason.",
  artifacts: [
    {
      id: "rec-a", title: "Record A: Microsoft Sentinel, SecurityIncident row", format: "mono",
      body: [
        "TimeGenerated      2026-10-14T01:31:16Z",
        "IncidentNumber     4471",
        "Title              Remote desktop logons from one workstation to several servers",
        "Severity           Medium",
        "Status             New",
        "Owner              {\"objectId\":null,\"email\":null,\"assignedTo\":null,\"userPrincipalName\":null}",
        "Classification     ",
        "FirstActivityTime  2026-10-14T01:12:14Z",
        "CreatedTime        2026-10-14T01:31:14Z",
        "AlertIds           [\"e5f6a9df-3f60-479f-bdcf-8fa8c4108440\"]",
        "ProviderName       Azure Sentinel",
      ].join("\n"),
    },
    {
      id: "rec-b", title: "Record B: Microsoft Sentinel, SecurityAlert row", format: "mono",
      body: [
        "TimeGenerated      2026-10-14T00:20:03Z",
        "AlertName          Interactive sign-ins at unusual hours",
        "AlertSeverity      Low",
        "Status             New",
        "StartTime          2026-10-13T23:05:00Z",
        "EndTime            2026-10-14T00:15:00Z",
        "CompromisedEntity  6 accounts (planning office)",
        "ExtendedProperties {\"Accounts\":\"6\",\"RuleWindowLocalHours\":\"23:00-05:00\",\"Parser\":\"BRK-Windows-Logon v2.3\"}",
        "",
        "Work note on the parser change ticket CHG0031240, 13 Oct 18:00 UTC:",
        "\"BRK-Windows-Logon v2.3 deployed. Known issue found at 01:10: v2.3 adds one hour to",
        "TimeCreated for every Windows sign-in. Roll back to v2.2 scheduled for 07:00.\"",
        "",
        "Same six sign-ins in the domain controller's own Security log: 22:05 to 23:15 UTC,",
        "normal end-of-shift planners, from their usual workstations.",
      ].join("\n"),
    },
    {
      id: "rec-c", title: "Record C: Windows Security event, BRK-DC-02", format: "mono",
      body: [
        "TimeCreated  2026-10-14T01:12:14.402Z",
        "EventID      4624",
        "Computer     BRK-DC-02.brackenford-rail.example",
        "TargetUserName   j.mercer",
        "TargetDomainName BRKRAIL",
        "LogonType    3",
        "IpAddress    10.40.22.17",
        "WorkstationName  BRK-WS-0417",
      ].join("\n"),
    },
    {
      id: "rec-d", title: "Record D: ServiceNow Incident Management, incident table", format: "mono",
      body: [
        "number             INC0041791",
        "opened_at          2026-10-14 00:52:33",
        "contact_type       phone",
        "short_description  Label printer offline in Crewe depot dispatch office",
        "category           hardware",
        "cmdb_ci            BRK-PRN-CRW-04",
        "priority           4 - Low",
        "state              New",
        "assignment_group   Service Desk",
      ].join("\n"),
    },
    {
      id: "rec-e", title: "Record E: Microsoft Sentinel, SecurityIncident row", format: "mono",
      body: [
        "TimeGenerated      2026-10-13T22:41:09Z",
        "IncidentNumber     4466",
        "Title              Mass download from the document library",
        "Status             Closed",
        "Owner              {\"assignedTo\":\"Priya Nandakumar\",\"userPrincipalName\":\"p.nandakumar@brackenford-rail.example\"}",
        "Classification     BenignPositive",
        "ClassificationReason SuspiciousButExpected",
        "ClassificationComment Records team archive export, approved in CHG0031233, confirmed by the records manager by phone.",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "sort", xp: 30,
      prompt: "1. Read records A to E.\n2. For each record, choose what it is under the words you just read (NIST's, not the tool's).\n3. Record B is the one record Priya can close tonight. Choose its Sentinel closing classification.",
      artifactIds: ["rec-a", "rec-b", "rec-c", "rec-d", "rec-e"],
      fields: [
        {
          id: "a", label: "Record A (Sentinel incident 4471)", format: "choice", options: RECORD_CHOICES, accept: [RECORD_CHOICES[2]],
          coach: "Look at who opened it and who owns it. A rule created the record nine minutes ago, Owner is empty and Status is New.",
          traps: [{ value: RECORD_CHOICES[4], say: "Sentinel calls the row an incident, but a rule created it and nobody has applied the incident criteria yet (DE.AE-08 is a person's decision). It is a case file waiting for triage." }],
        },
        {
          id: "b", label: "Record B (sign-ins at unusual hours)", format: "choice", options: RECORD_CHOICES, accept: [RECORD_CHOICES[1]],
          coach: "Is this the observation itself, or a tool's output about observations? Nobody has opened a case on it.",
        },
        {
          id: "c", label: "Record C (event 4624 on BRK-DC-02)", format: "choice", options: RECORD_CHOICES, accept: [RECORD_CHOICES[0]],
          coach: "A logon written by Windows is an observable occurrence. No tool and no person has judged it yet.",
          traps: [{ value: RECORD_CHOICES[4], say: "j.mercer's logon is one observation. It may later belong to an incident, but on its own nobody has applied any criteria to it." }],
        },
        {
          id: "d", label: "Record D (INC0041791)", format: "choice", options: RECORD_CHOICES, accept: [RECORD_CHOICES[3]],
          coach: "Anyone can log an incident in ServiceNow Incident Management to get a service restored. What is broken here, and is anything linking it to security activity?",
          traps: [{ value: RECORD_CHOICES[4], say: "ServiceNow's word incident means a service problem: a printer is offline. Nothing links it to activity that meets the security criteria." }],
        },
        {
          id: "e", label: "Record E (Sentinel incident 4466)", format: "choice", options: [...RECORD_CHOICES, "A closed case file: handled, benign, not an incident"], accept: ["A closed case file: handled, benign, not an incident"],
          coach: "Read Status and Classification. What did the analyst decide about it?",
        },
        {
          id: "close", label: "Closing classification for record B", format: "choice",
          options: ["True Positive - suspicious activity", "Benign Positive - suspicious but expected", "False Positive - incorrect alert logic", "False Positive - incorrect data", "Undetermined"],
          accept: ["False Positive - incorrect data"],
          coach: "Did the rule's logic go wrong, or the data it read? Compare the times in the alert with the domain controller's own log.",
          traps: [
            { value: "Benign Positive - suspicious but expected", say: "Benign Positive needs the behavior the rule looks for to have really happened. The sign-ins were at 22:05 to 23:15, outside the rule's night window: the behavior never happened." },
            { value: "False Positive - incorrect alert logic", say: "The rule's logic is fine: sign-ins between 23:00 and 05:00. The parser fed it times one hour late, so the data was wrong." },
          ],
        },
      ],
      hint: "Ask two questions of each record: did a tool or a person produce it, and has anyone applied the incident criteria?",
      where: "The first reading's NIST words and tool words, and its closing classifications.",
      worked: "A: a case file opened by a rule (Status New, no Owner). B: an alert, and it closes as False Positive - incorrect data, because parser v2.3 added an hour to every sign-in time. C: an event. D: an IT service incident about a printer. E: a closed case file, benign. None of them is a declared cybersecurity incident.",
      debrief: "Two tools use the word incident: Sentinel for a rule's case file and ServiceNow for a service problem. Neither is a declaration. Under NIST and CSF 2.0 DE.AE-08 an incident exists when a person applies the incident criteria, and at 01:40 nobody had. A misfire caused by bad input data closes as False Positive - incorrect data, so the fix goes to the parser, not to the rule.",
    },
    {
      kind: "report", id: "answer", xp: 20,
      prompt: "Answer the night manager in the chat. Two short lines: the count, then why, naming the record that might become one.",
      slots: [
        {
          id: "count", label: "How many declared cybersecurity incidents are open", maxWords: 15, placeholder: "The number",
          checks: [{ label: "Gives the count (zero)", anyOf: ["re:\\b(0|zero|none|no)\\b"] }],
          forbidden: [{ pattern: "re:\\b(1|one|2|two|3|three|5|five)\\b[^.]{0,20}(open|declared|incident)", say: "Count only declarations. A rule's case file, an alert and a service desk ticket are not declared incidents." }],
        },
        {
          id: "why", label: "Why, and what could change it", maxWords: 50, placeholder: "What 4471 is, what Priya is doing next",
          checks: [
            { label: "Names Sentinel record 4471", anyOf: ["4471"] },
            { label: "Says it is not declared yet, or still being triaged", anyOf: ["not declared", "not yet", "triage", "undeclared", "case file", "being validated", "validating", "criteria"] },
          ],
          forbidden: [{ pattern: "INC0041791", say: "The printer ticket is a service problem, not something that could become a security incident." }],
        },
      ],
      solution: { slots: { count: "Zero declared cybersecurity incidents.", why: "Sentinel record 4471 is a case file a rule opened at 01:31; I am triaging it now and will tell you if it meets the incident criteria." } },
      hint: "The manager wants a number, then the one thing that could change it.",
      where: "Record A is the one that could become an incident.",
      worked: "Count: zero declared cybersecurity incidents. Why: Sentinel record 4471 is a case file a rule opened at 01:31; I am triaging it now and will say if it meets the incident criteria.",
      debrief: "A manager asking how many incidents are open is asking how many declarations exist, because declarations start the response, the clock and the people. Giving the count and naming the case that might change it is the honest answer at 01:40.",
    },
  ],
};

export const IRLC_CHANGE_CHECK: MissionTask = {
  type: "mission",
  id: "irlc-mx2",
  heading: "Before the Verdict: Which Change Covers the Scanner?",
  mentor: MENTOR,
  story: "Tuesday 13 October, 21:06 UTC. A Sentinel alert fires: BRK-VS-SCAN01 (10.40.8.15) connected to 214 internal hosts on 1024 ports between 20:48:30 and 21:03:44. A change record may make it expected, but only if a record covers this source, this time and this scope. Priya opens the week's change calendar.",
  objective: "Find the one change that covers the alert, or say none does.",
  artifacts: [
    {
      id: "cal", title: "Change calendar export, week of 12 October (times UTC)", format: "mono",
      body: [
        "number      | type     | short_description                                   | source        | scope                    | planned_start        | planned_end",
        "CHG0031190  | Standard | Weekly discovery scan, workstation networks         | 10.40.8.15    | 10.40.20.0/22            | 2026-10-13 18:00     | 2026-10-13 20:00",
        "CHG0031207  | Standard | Weekly authenticated scan, server networks          | 10.40.8.15    | 10.40.0.0/20 servers     | 2026-10-13 20:30     | 2026-10-13 22:30",
        "CHG0031212  | Standard | PCI segment scan, card payment hosts                | 10.40.8.16    | 10.40.30.0/24            | 2026-10-13 20:30     | 2026-10-13 22:30",
        "CHG0031219  | Normal   | Firmware upgrade, core switch BRK-CSW-01            | n/a           | BRK-CSW-01               | 2026-10-15 01:00     | 2026-10-15 03:00",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 15,
      prompt: "1. Compare each change with the alert: source address, time window, and what was scanned.\n2. Type the number of the change that covers the alert, or none.",
      artifactIds: ["cal"],
      fields: [
        {
          id: "chg", label: "Covering change", format: "text", placeholder: "CHG number, or none", accept: ["CHG0031207"],
          coach: "Check three things for each change: the source is 10.40.8.15, the window holds 20:48 to 21:03, and the scope is the server networks.",
          traps: [
            { value: "CHG0031190", say: "Right scanner, wrong window: CHG0031190 ended at 20:00, and the alert started at 20:48:30." },
            { value: "CHG0031212", say: "Right window, wrong source: CHG0031212 is the PCI scanner at 10.40.8.16, and the alert came from 10.40.8.15." },
            { value: "none", say: "One change matches the source, the window and the scope. Read the server networks row again." },
          ],
        },
        {
          id: "still", label: "What the calendar alone cannot prove", format: "choice",
          options: [
            "That tonight's job really ran from the scanner, so call its owner on a number you look up yourself",
            "Nothing: a covering change record closes the alert by itself",
            "That the rule is tuned well, so raise its threshold before closing",
          ],
          accept: ["That tonight's job really ran from the scanner, so call its owner on a number you look up yourself"],
          coach: "A change record says the work was allowed. Does it say the work happened tonight, from that host?",
        },
      ],
      hint: "Line the alert's source, StartTime and EndTime up against each row.",
      where: "The alert's source is 10.40.8.15; its activity runs 20:48:30 to 21:03:44.",
      worked: "CHG0031207 covers it: source 10.40.8.15, window 20:30 to 22:30, server networks. CHG0031190 is the same scanner but ended at 20:00; CHG0031212 is another scanner. The calendar proves authorization, not that tonight's activity was the job, so Priya still confirms with the owner out of band.",
      debrief: "A change record is evidence only when it matches the source, the window and the scope of the alert. Near misses are common: the same scanner on another night, or another scanner the same night. Name the covering record before the verdict, and confirm with the owner on a channel you choose.",
    },
  ],
};

showArtifactsOnReports(IRLC_COUNT);
