/**
 * Room "discovery-and-enumeration": the tuning exception for the no-allowlist enumeration rule.
 *
 *   disc-mx1  a week of rule hits against the approved automation register: which entry covers
 *             which hits, which hit only looks covered, then the allowlist exception     (fields, report)
 *
 * Artifacts: rule hits (Sysmon event 1 fields as the SIEM lists them) and the automation
 * register export. Answers are server-side.
 */
import type { MissionTask } from "../types";

const HITS = [
  "Rule: Domain account enumeration command executed (no allowlist). Hits, last 7 days, Sysmon event 1",
  "UtcTime              Computer                          User                     Image     CommandLine          ParentCommandLine",
  "2026-03-27 03:00:09  SRV-ITAUDIT01.meridiancap.local   MERIDIANCAP\\svc-itaudit   net.exe   net.exe user /domain  powershell.exe -NoProfile -File D:\\Audit\\Nightly-AD-Account-Audit.ps1",
  "2026-03-28 03:00:12  SRV-ITAUDIT01.meridiancap.local   MERIDIANCAP\\svc-itaudit   net.exe   net.exe user /domain  powershell.exe -NoProfile -File D:\\Audit\\Nightly-AD-Account-Audit.ps1",
  "2026-03-29 03:00:10  SRV-ITAUDIT01.meridiancap.local   MERIDIANCAP\\svc-itaudit   net.exe   net.exe user /domain  powershell.exe -NoProfile -File D:\\Audit\\Nightly-AD-Account-Audit.ps1",
  "2026-03-30 14:22:47  WKS-HD14.meridiancap.local        MERIDIANCAP\\svc-itaudit   net.exe   net.exe user /domain  cmd.exe",
  "2026-03-31 03:00:08  SRV-ITAUDIT01.meridiancap.local   MERIDIANCAP\\svc-itaudit   net.exe   net.exe user /domain  powershell.exe -NoProfile -File D:\\Audit\\Nightly-AD-Account-Audit.ps1",
  "2026-04-01 02:00:31  SRV-IAM02.meridiancap.local       MERIDIANCAP\\svc-iamgov    net.exe   net.exe group \"Domain Admins\" /domain  powershell.exe -NoProfile -File E:\\Gov\\Weekly-Privileged-Review.ps1",
  "2026-04-01 03:00:11  SRV-ITAUDIT01.meridiancap.local   MERIDIANCAP\\svc-itaudit   net.exe   net.exe user /domain  powershell.exe -NoProfile -File D:\\Audit\\Nightly-AD-Account-Audit.ps1",
].join("\n");

const REGISTER = [
  `"id","name","host","account","schedule (UTC)","command","owner","approved_until"`,
  `"AUT-0142","Nightly-AD-Account-Audit","SRV-ITAUDIT01","svc-itaudit","daily 03:00","D:\\Audit\\Nightly-AD-Account-Audit.ps1","IT Audit","2026-12-31"`,
  `"AUT-0157","Weekly-Privileged-Review","SRV-IAM02","svc-iamgov","Tuesday 02:00","E:\\Gov\\Weekly-Privileged-Review.ps1","IAM Governance","2026-03-15"`,
  `"AUT-0163","Printer-Inventory","SRV-PRINT01","svc-printinv","daily 06:00","C:\\Scripts\\printers.ps1","Facilities IT","2026-09-30"`,
].join("\n");

export const DISC_MX1: MissionTask = {
  type: "mission",
  id: "disc-mx1",
  heading: "Write the Exception, Not a Hole",
  mentor: "Bahar Nkemelu, Detection Analyst",
  story: "The enumeration rule fires every night and the queue is tired of it. The detection lead wants an allowlist entry by the end of the shift. Bahar: \"An exception is a rule too. Tie it to the register entry that approved the job, and make it narrow enough that the same account doing the same thing from anywhere else still fires.\"",
  objective: "Match the hits to the automation register, find the hit that must keep firing, and write the exception.",
  artifacts: [
    { id: "hits", title: "Rule hits, last 7 days", format: "mono", body: HITS },
    { id: "register", title: "Approved automation register (export)", format: "mono", body: REGISTER },
  ],
  steps: [
    {
      kind: "fields", id: "match", xp: 35,
      prompt: "1. For each hit, look for a register entry with the same host, account, command and schedule, still approved on that date.\n2. Type the entry that covers the nightly hits.\n3. Type the host of the hit that uses an approved account but is covered by nothing.\n4. Say whether the Weekly-Privileged-Review hit is covered.",
      artifactIds: ["hits", "register"],
      fields: [
        {
          id: "entry", label: "Register entry that covers the nightly hits", format: "text", placeholder: "AUT-", accept: ["AUT-0142"],
          coach: "Match host, account, the script in ParentCommandLine and the 03:00 schedule.",
          traps: [{ value: "AUT-0157", say: "That entry is the IAM review on SRV-IAM02. The nightly hits come from SRV-ITAUDIT01." }],
        },
        {
          id: "outlier", label: "Host of the hit that must keep firing", format: "host", accept: ["WKS-HD14", "WKS-HD14.meridiancap.local"],
          coach: "One hit has the audit account but not the audit server, not the script and not the schedule.",
          traps: [{ value: "SRV-ITAUDIT01", say: "Those hits match AUT-0142 on every point. Look for the same account somewhere else." }],
        },
        {
          id: "iam", label: "Is the 2026-04-01 Weekly-Privileged-Review hit covered?", format: "choice",
          options: ["Yes, AUT-0157 covers it", "No: AUT-0157's approval expired on 2026-03-15", "No: it runs on the wrong host"],
          accept: ["No: AUT-0157's approval expired on 2026-03-15"],
          coach: "Read approved_until against the hit's date.",
        },
      ],
      hint: "Covered means every column matches and the approval is still valid on the day of the hit.",
      where: "Compare Computer, User, ParentCommandLine and UtcTime with host, account, command, schedule and approved_until.",
      worked: "**AUT-0142** covers the five 03:00 hits on SRV-ITAUDIT01: same account, same script, same schedule, approved to 2026-12-31. **WKS-HD14** ran net user /domain as svc-itaudit at 14:22 from cmd.exe: a service account with no interactive role, on a helpdesk workstation, by hand. That is the hit an allowlist on the account alone would have hidden. The IAM review matches AUT-0157 on host, account and script, but **its approval expired on 2026-03-15**: it goes back to its owner for renewal, not into the allowlist.",
      debrief: "An exception keyed on the account name alone would have silenced the one hit in seven days that matters: the audit account used by hand from a workstation. Key the exception on every attribute the register approves, and let expired approvals fail.",
    },
    {
      kind: "report", id: "exception", xp: 35,
      prompt: "Write the allowlist exception the detection lead will paste into the rule's tuning record. One slot at a time.",
      slots: [
        {
          id: "match", label: "Match conditions (all must hold)", maxWords: 60, placeholder: "Host, account, parent command line, time",
          checks: [
            { label: "Host SRV-ITAUDIT01", anyOf: ["srv-itaudit01"] },
            { label: "Account svc-itaudit", anyOf: ["svc-itaudit"] },
            { label: "The parent script", anyOf: ["nightly-ad-account-audit.ps1", "nightly-ad-account-audit", "parentcommandline", "parent command line", "d:\\audit"] },
            { label: "The 03:00 window", anyOf: ["03:00", "3:00", "3 am", "03:0"] },
          ],
          forbidden: [{ pattern: "re:\\b(any host|all hosts|wks-hd14)\\b", say: "The exception must not cover other hosts, and WKS-HD14 is the hit that must keep firing." }],
        },
        {
          id: "basis", label: "Approval it rests on", maxWords: 30, placeholder: "Register entry and its end date",
          checks: [
            { label: "Cites AUT-0142", anyOf: ["aut-0142"] },
            { label: "Gives the review or expiry date", anyOf: ["2026-12-31", "31 dec", "december 31", "dec 31", "review"] },
          ],
        },
        {
          id: "stillfires", label: "What still fires, and what you did with it", maxWords: 50, placeholder: "The outlier and the expired job",
          checks: [
            { label: "WKS-HD14 still fires / is escalated", anyOf: ["wks-hd14"] },
            { label: "AUT-0157 expired, back to its owner", anyOf: ["aut-0157", "expired", "renew"] },
          ],
        },
      ],
      solution: {
        slots: {
          match: "Computer SRV-ITAUDIT01 AND User svc-itaudit AND ParentCommandLine Nightly-AD-Account-Audit.ps1 AND time 03:00 to 03:15 UTC.",
          basis: "AUT-0142, approved until 2026-12-31; review the exception then.",
          stillfires: "WKS-HD14 (svc-itaudit by hand at 14:22) is escalated; AUT-0157 expired, sent back to IAM Governance to renew.",
        },
      },
      hint: "Narrow on every attribute the register approved; name the record and when the exception must be reviewed.",
      where: "Your answers from the step before.",
      worked: "Match: Computer = SRV-ITAUDIT01 AND User = svc-itaudit AND ParentCommandLine contains Nightly-AD-Account-Audit.ps1 AND UtcTime between 03:00 and 03:15.\nBasis: AUT-0142, approved until 2026-12-31; the exception expires with it.\nStill fires: WKS-HD14, svc-itaudit by hand from cmd.exe at 14:22, escalated as a new case; AUT-0157 expired on 2026-03-15, sent back to IAM Governance to renew before any exception.",
      debrief: "A tuning record is evidence too: the next reviewer sees which approval the exception rests on, when it lapses, and that it was written narrow enough to leave the real outlier visible.",
    },
  ],
};
