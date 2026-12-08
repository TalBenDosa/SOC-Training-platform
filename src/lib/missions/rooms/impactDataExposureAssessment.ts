/**
 * impact-data-exposure-assessment (IR track): the room's practical missions.
 *
 *  - irimp-mx1 (SIGNATURE) "Label the Data Sets, Write the Finding": the learner labels each data set
 *    accessed, exfiltrated or exposed with its strength, from the records, then writes the impact
 *    finding counsel will read: data, record, count, people and the revised information impact.
 *  - irimp-mx2 "Whose Reads Were These?": before the verdict on the bulk read the learner matches
 *    the source and account to the asset list and the change calendar (one near miss).
 */
import type { MissionTask } from "../types";

const MENTOR = "Ondine Brannigan";
const LABELS = ["Exfiltrated, confirmed", "Exfiltrated, supported", "Accessed, confirmed", "Exposed, possible", "Not supported: logging complete and empty"];

export const IRIMP_MX1: MissionTask = {
  type: "mission",
  id: "irimp-mx1",
  heading: "Label the Data Sets, Write the Finding",
  mentor: MENTOR,
  story: "18 November, 16:00 UTC. Lisbet Fairbairn, the privacy officer, and counsel meet at 17:00. They will ask one question per data set: was it actually acquired, or viewed, or could it only have been reached? Ondine wants every data set labeled from its records and the finding written so that each sentence names its data, its record and its count.",
  objective: "Label each data set with its word and strength, then write the impact finding with the people count and the revised information impact.",
  artifacts: [
    {
      id: "sets",
      title: "Evidence per data set, intruder window 17 Nov 22:40 to 18 Nov 03:10 UTC",
      format: "text",
      body: [
        "1. Billing share on ELM-FS02 (41 files). 5145 ReadData in logon session 0x5d1c27a from 10.40.12.114 (ELM-WS-114). Archive D:\\Billing\\_tmp\\bk1118.7z (1,856,203,114 bytes) of those 41 files written at 02:14. ELM-FGT01 close records to 203.0.113.88: sessions 70412257 and 70413908, 1,909,872,551 bytes sent in total. No record of the archive's content arriving anywhere.",
        "2. Remittance-Export-2026-10.xlsx on the PatientBilling SharePoint site. UAL: FileAccessed at 01:33:51, then FileDownloaded at 01:37:42, ClientIP 203.0.113.61, a Linux browser; IsManagedDevice false. (Labeled in the log task: exfiltrated, confirmed.)",
        "3. Payroll-HR share on ELM-FS03. j.lowther's group has read permission. ELM-FS03 auditpol: Detailed File Share and File Share are No Auditing; no other record of file reads on that server.",
        "4. HR SharePoint site. j.lowther could open it. Unified audit log search for the site, 17 Nov 22:00 to 18 Nov 04:00: logging on and complete for the tenant; no records for j.lowther or 203.0.113.61.",
      ].join("\n\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "labels", xp: 25,
      prompt: "For data sets 1, 3 and 4, pick the word (accessed, exfiltrated, exposed) and the strength (confirmed, supported, possible, not supported) that its records support. Use the first reading's tables.",
      artifactIds: ["sets"],
      fields: [
        {
          id: "billing", label: "1. Billing share files on ELM-FS02", format: "choice", options: LABELS, accept: ["Exfiltrated, supported"],
          coach: "The reads are a record of the act. The departure rests on two sources that fit only one way: an archive and matching outbound bytes.",
          traps: [{ value: "Exfiltrated, confirmed", say: "No single record shows these files leaving: the archive and the byte count fit together only one way, which makes it supported, not confirmed." }],
        },
        {
          id: "fs03", label: "3. Payroll-HR share on ELM-FS03", format: "choice", options: LABELS, accept: ["Exposed, possible"],
          coach: "The account could reach it, and the logs that would show use were never on.",
          traps: [{ value: "Not supported: logging complete and empty", say: "An empty result only counts when the record would have been written. Share auditing on ELM-FS03 was off." }],
        },
        {
          id: "hr", label: "4. HR SharePoint site", format: "choice", options: LABELS, accept: ["Not supported: logging complete and empty"],
          coach: "Here the logs that would record use were on and complete. What does their silence mean?",
          traps: [{ value: "Exposed, possible", say: "Possible fits when the logs were never on or are gone. Here they were on and complete for the window and hold nothing." }],
        },
      ],
      hint: "Ask two questions per set: what does the record show (opened, copied out, only reachable), and would a record have been written if it had happened?",
      where: "Each set's evidence: the operation or event, whose session, where to, and whether its logging was on.",
      worked: "1. Exfiltrated, supported: the 41 reads are confirmed, and the archive of those files plus 1,909,872,551 bytes out fit together one way. (2 was labeled in the log task: exfiltrated, confirmed.) 3. Exposed, possible: reachable, share auditing off. 4. Not supported: logging complete for the window and empty.",
      debrief: "The labels give counsel a different answer per data set, each with its reason. Set 3 is the one that stays open: without share auditing on ELM-FS03 nobody can say it was not read, so it goes in as a known gap.",
    },
    {
      kind: "report", id: "finding", xp: 35,
      prompt: "Write the impact finding for Lisbet and counsel. Each sentence names the data, the record that proves it and the count.",
      slots: [
        {
          id: "left", label: "What left, and how sure", maxWords: 80, placeholder: "41 Billing share files ... very likely left ... Remittance-Export ... downloaded ...",
          checks: [
            { label: "The 41 Billing files", anyOf: ["41"] },
            { label: "The intruder's session", anyOf: ["0x5d1c27a"] },
            { label: "The bytes that left", anyOf: ["1,909,872,551", "1909872551", "1.9 GB", "1.91 GB"] },
            { label: "A likelihood word for the supported departure", anyOf: ["very likely", "likely", "supported"] },
            { label: "The downloaded export", anyOf: ["Remittance-Export", "FileDownloaded", "export"] },
          ],
          forbidden: [{ pattern: "re:\\bno other\\b", say: "\"No other\" needs complete logging everywhere, and ELM-FS03 had no share auditing." }],
        },
        {
          id: "people", label: "People, gaps and information impact", maxWords: 70, placeholder: "Unique patients ..., ELM-FS03 ..., information impact ...",
          checks: [
            { label: "Unique patients", anyOf: ["6448", "6,448"] },
            { label: "Names the gap on ELM-FS03", anyOf: ["ELM-FS03", "FS03", "Payroll-HR"] },
            { label: "Revised information impact", anyOf: ["PRIVACY DATA BREACH"] },
          ],
        },
      ],
      solution: {
        slots: {
          left: "41 files from the Billing share on ELM-FS02 were read in logon session 0x5d1c27a and very likely left in two firewall sessions totaling 1,909,872,551 bytes (supported). Remittance-Export-2026-10.xlsx was downloaded (FileDownloaded) in the intruder's session to an unmanaged device (confirmed).",
          people: "The exfiltrated data holds 6,448 unique patients by MRN. The Payroll-HR share on ELM-FS03 was reachable but had no share auditing, so its use is possible and unknown. Information impact changes to PRIVACY DATA BREACH.",
        },
      },
      hint: "No sentence without a record and a number. Strength words where the evidence is supported, not confirmed.",
      where: "Your labels, the evidence per set, the people count from the MRN task, and the severity values in the third reading.",
      worked: "Left: 41 Billing files read in session 0x5d1c27a, very likely left in 1,909,872,551 bytes over two sessions (supported); Remittance-Export-2026-10.xlsx FileDownloaded to an unmanaged device (confirmed).\nPeople and gaps: 6,448 unique patients by MRN; ELM-FS03 Payroll-HR reachable without share auditing, possible; information impact PRIVACY DATA BREACH.",
      debrief: "This finding answers counsel's acquired-or-viewed question set by set, gives the people count the notification clocks run on, and names its one gap instead of hiding it behind \"no other\".",
    },
  ],
};

export const IRIMP_MX2: MissionTask = {
  type: "mission",
  id: "irimp-mx2",
  heading: "Whose Reads Were These?",
  mentor: MENTOR,
  story: "The rule 'Bulk read of the Billing share by one account' fired at 01:12 on 18 November: 9,371 ReadData events from svc-nasbackup at 10.40.2.30 in 26 minutes, inside the intruder's window. Ondine's first draft counted them as the intruder's. Before anything goes into the finding: \"Whose host is 10.40.2.30, and which change, if any, covers that account reading that share at that hour?\"",
  objective: "Identify the source host and name the change that covers the bulk read, if any.",
  artifacts: [
    {
      id: "assets",
      title: "Asset list, server VLAN (extract)",
      format: "mono",
      body: "10.40.2.15  ELM-FS02   file server (Billing, Finance shares)\n10.40.2.16  ELM-FS03   file server (Payroll-HR share)\n10.40.2.30  ELM-BKP01  backup server (backup agent runs as svc-nasbackup)\n10.40.12.114 ELM-WS-114 workstation, billing coordinator",
    },
    {
      id: "cal",
      title: "Change calendar, backup jobs (extract; times UTC)",
      format: "mono",
      body: [
        "Number     | Short description                              | Configuration items | Schedule        | State",
        "CHG0041877 | Nightly file backup of ELM-FS02 via ELM-BKP01   | ELM-FS02, ELM-BKP01 | daily 01:00     | Implemented (March 2026)",
        "CHG0041902 | Nightly file backup of ELM-FS03 via ELM-BKP01   | ELM-FS03, ELM-BKP01 | daily 02:00     | Implemented (April 2026)",
        "CHG0042110 | Weekly full backup of ELM-FS02                  | ELM-FS02, ELM-BKP01 | Sundays 23:00   | Scheduled (from 29 November)",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 20,
      prompt: "1. Find the host behind 10.40.2.30.\n2. Find the change whose configuration items, schedule and state cover a bulk read of ELM-FS02 starting about 01:00 on Wednesday 18 November.",
      artifactIds: ["assets", "cal"],
      fields: [
        { id: "host", label: "Host at 10.40.2.30", format: "host", accept: ["ELM-BKP01"], coach: "Read the asset list." },
        {
          id: "chg", label: "The change that covers the read (number, or none)", format: "text",
          accept: ["CHG0041877"],
          coach: "Server, schedule and state must all fit a Wednesday 01:00 read of ELM-FS02.",
          traps: [
            { value: "CHG0041902", say: "That job backs up ELM-FS03 at 02:00. The reads are on ELM-FS02 from 01:00." },
            { value: "CHG0042110", say: "That weekly job runs on Sundays and has not started yet." },
          ],
        },
      ],
      hint: "Same backup server, three jobs. The server being read and the hour decide.",
      where: "Asset list: the address. Calendar: Configuration items, Schedule, State.",
      worked: "10.40.2.30 is ELM-BKP01, whose agent runs as svc-nasbackup. CHG0041877 is the nightly 01:00 backup of ELM-FS02, implemented since March. CHG0041902 is ELM-FS03 at 02:00, and CHG0042110 is a weekly Sunday job not yet live.",
      debrief: "The account, the host, the server and the hour fit an implemented change, so these 9,371 reads are the backup, not the intruder. Filtering the count to the intruder's own session is what turns 9,412 into 41.",
    },
  ],
};
