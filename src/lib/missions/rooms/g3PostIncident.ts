/**
 * post-incident-review-closure (room review wave 2).
 *  - IRPIR_CC1: the change record check before the controlled-test verdict (irpir-ac1).
 *  - IRPIR_MX1 (signature): build the metrics sheet for the review from the records: the raw
 *    SecurityIncident rows, the investigation timeline and the action log. Each number starts and
 *    ends where Sandbourne's IR plan says, not where the nearest field happens to be.
 */
import type { MissionTask } from "../types";
import { changeCheck } from "./g3ChangeCheck";

export const IRPIR_CC1: MissionTask = changeCheck({
  id: "irpir-cc1",
  heading: "Before the Verdict: Which Change Record Covers the 13:41 Shell?",
  story: "20 November, 13:42 UTC. The new rule from action PIR-01, IIS worker process starts a command shell, fires on the booking server. Two controlled tests of the rule are booked today. Match the alert to the change record that covers this server and this time before you decide what it is.",
  alert: {
    title: "Microsoft Sentinel SecurityAlert (trimmed)",
    body: [
      "TimeGenerated: 2026-11-20T13:42:18Z   AlertName: IIS worker process starts a command shell   AlertSeverity: High",
      "CompromisedEntity: sba-park-web01.sandbourne-airport.example",
      "Description: w3wp.exe started cmd.exe on sba-park-web01.sandbourne-airport.example. Command line: cmd.exe /c whoami",
      "StartTime: 2026-11-20T13:41:02Z   EndTime: 2026-11-20T13:41:02Z",
    ].join("\n"),
  },
  calendar: {
    title: "ServiceNow change records, 20 November (times UTC)",
    body: [
      "Number      | Short description                                            | Configuration item | Window          | Tester contact",
      "CHG0031862  | PIR-01 controlled test, test page pir01-check.aspx, whoami    | SBA-PARK-WEB02     | 13:00 to 15:00  | +44 20 7946 0318",
      "CHG0031877  | PIR-01 controlled test, test page pir01-check.aspx, whoami    | SBA-PARK-WEB01     | 13:00 to 15:00  | +44 20 7946 0318",
      "CHG0031880  | Monthly IIS patching, booking servers                         | SBA-PARK-WEB01     | 22:00 to 23:30  | (internal)",
      "",
      "SBA-PARK-WEB02 is the staging copy of the booking site. The SOC agreed both tests in advance.",
    ].join("\n"),
  },
  recordNoun: "change record",
  record: ["CHG0031877"],
  coachRecord: "Two test records share the window and the test page. Which server is in the alert?",
  nearMiss: {
    id: "CHG0031862",
    reason: "It names a different server",
    say: "CHG0031862 is the same test in the same window, but on SBA-PARK-WEB02, the staging copy. The alert's entity is sba-park-web01.",
  },
  otherTraps: [{ value: "CHG0031880", say: "CHG0031880 is patching on the right server, but from 22:00, and patching does not run whoami through a web page." }],
  reasonOptions: ["It names a different server", "Its window does not hold 13:41", "It describes a different activity", "Nothing, it covers the alert as well"],
  coachReason: "Same test, same window. Compare the configuration item with CompromisedEntity.",
  hint: "Server, window, activity: the record must match all three.",
  where: "CompromisedEntity, StartTime and Description in the alert; the configuration item, window and description of each record.",
  worked: "CHG0031877 covers it: SBA-PARK-WEB01, 13:41:02 inside 13:00 to 15:00, w3wp.exe starting cmd.exe /c whoami as the test describes. CHG0031862 is the same test on the staging server, SBA-PARK-WEB02.",
  debrief: "A test record for the wrong server covers nothing. Had the alert named SBA-PARK-WEB02, the production server's record would not cover it either, and a shell on a server nobody planned to test is the original attack all over again.",
});

const ROWS = [
  "SecurityIncident | where IncidentNumber == 7314 | project TimeGenerated, Status, Owner, CreatedTime, FirstActivityTime, FirstModifiedTime, ClosedTime",
  "(no arg_max: one row per create or update, 9 rows, 4 shown)",
  "",
  "TimeGenerated          Status   Owner     CreatedTime            FirstActivityTime      FirstModifiedTime      ClosedTime",
  "2026-10-28T06:24:31Z   New      (none)    2026-10-28T06:24:31Z   2026-10-28T06:21:47Z",
  "2026-10-28T06:31:10Z   Active   d.imrie   2026-10-28T06:24:31Z   2026-10-28T06:21:47Z   2026-10-28T06:31:10Z",
  "2026-10-28T08:41:55Z   Active   w.brackley 2026-10-28T06:24:31Z  2026-10-28T06:21:47Z   2026-10-28T06:31:10Z",
  "2026-11-03T16:02:44Z   Active   w.brackley 2026-10-28T06:24:31Z  2026-10-28T06:21:47Z   2026-10-28T06:31:10Z",
].join("\n");

const TIMELINE = [
  "Investigation timeline SBA-IR-2026-014 (extract, UTC)",
  "T-01  2026-10-25 21:10  IIS log: GET /admin.php from 198.51.100.73, 404        not linked to the intruder",
  "T-02  2026-10-25 23:52  IIS log: POST to the upload form, web shell placed      first action tied to the intruder",
  "T-03  2026-10-26 00:07  IIS log: first command through the web shell             intruder",
  "T-04  2026-10-28 06:18  RDP session by svc-parkdb to SBA-FIDS-APP02              intruder",
  "",
  "Action log (completed, UTC)",
  "A-02  2026-10-28 07:12  Isolate SBA-FIDS-APP02 (Defender, Succeeded)",
  "A-04  2026-10-28 09:48  Isolate SBA-PARK-WEB01 (Defender, Succeeded)",
  "A-05  2026-10-28 10:05  Disable svc-parkdb (last containment action)",
  "A-11  2026-10-30 17:40  Eradication verified",
  "A-14  2026-11-01 14:00  Fennick Yarwood confirms normal car park bookings",
].join("\n");

export const IRPIR_MX1: MissionTask = {
  type: "mission",
  id: "irpir-mx1",
  heading: "Build the Metrics Sheet From the Records",
  story: "3 November. The review is tomorrow and the sheet goes on the screen first. Dovid's first query returned nine rows for one incident, and three people have already quoted three different dwell times in chat. Compute each number from the record where Sandbourne's IR plan says it starts and ends.",
  objective: "Compute time to triage, dwell time, time to contain and time to recover from the incident rows, the timeline and the action log.",
  artifacts: [
    { id: "rows", title: "SecurityIncident rows, incident 7314", format: "mono", body: ROWS },
    { id: "timeline", title: "Timeline and action log", format: "mono", body: TIMELINE },
  ],
  steps: [
    {
      kind: "fields",
      id: "metrics",
      prompt: [
        "1. Time to triage: from the incident's creation to the first analyst change. Use the incident rows. Answer in seconds.",
        "2. Dwell time: from the first action the investigation ties to the intruder to detection (the incident's creation). Answer in minutes.",
        "3. Time to contain: from detection to the last containment action. Answer in minutes.",
        "4. Time to recover: from detection to the owner's confirmation. Answer in hours, to one decimal place.",
      ].join("\n"),
      artifactIds: ["rows", "timeline"],
      fields: [
        { id: "triage", label: "Time to triage (seconds)", format: "int", accept: ["399"],
          coach: "FirstModifiedTime minus CreatedTime.",
          traps: [{ value: "164", say: "164 seconds is FirstActivityTime to CreatedTime: how long the alert took to become an incident, not triage." }] },
        { id: "dwell", label: "Dwell time (minutes)", format: "int", accept: ["3272"],
          coach: "Start at the row the investigation ties to the intruder, end at CreatedTime. Count across both midnights.",
          traps: [
            { value: "3434", say: "That starts at T-01, the scanner request, which the investigation does not link to the intruder." },
            { value: "3", say: "FirstActivityTime is the earliest event inside the alerts, not the start of the intrusion. The upload sits in IIS logs no alert covered." },
          ] },
        { id: "contain", label: "Time to contain (minutes)", format: "int", accept: ["221"],
          coach: "From CreatedTime to the completion of the last containment action.",
          traps: [
            { value: "214", say: "That starts at 06:31, Dovid's first change: triage, not detection." },
            { value: "48", say: "That ends at A-02, the first containment action. The measure runs to the last one." },
          ] },
        { id: "recover", label: "Time to recover (hours)", format: "number", accept: ["103.6"], tolerance: 0.1,
          coach: "28 October 06:24 to 1 November 14:00.",
          traps: [{ value: "59.3", say: "That ends at A-11, eradication verified. Recovery ends at the owner's confirmation that the service runs normally." }] },
      ],
      xp: 45,
      hint: "Every number here is end minus start; the work is choosing the right start and end.",
      where: "CreatedTime and FirstModifiedTime in the rows; T-02 in the timeline; A-05 and A-14 in the action log.",
      worked: "Triage: 06:24:31 to 06:31:10, 399 seconds. Dwell: 25 October 23:52 (T-02) to 28 October 06:24 is 8 + 2,880 + 384 = 3,272 minutes. Contain: 06:24 to 10:05 (A-05), 221 minutes. Recover: 28 October 06:24 to 1 November 14:00 (A-14), 4 days 7 hours 36 minutes, 103.6 hours. ClosedTime is empty, and time to closure would measure the life of the case, not the response.",
      debrief: "Each wrong number on the sheet answers a different question: the scanner start hides nothing but inflates dwell; FirstActivityTime shrinks it to minutes and hides two and a half days of web shell. The review argues about the response, not the arithmetic, only when the sheet names each start and end.",
    },
  ],
};
