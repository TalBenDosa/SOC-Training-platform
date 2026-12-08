/**
 * Room "ir-readiness-access-logging" (Kelderwick Shipping): two practical missions.
 *
 *   irready-mx1  before the emergency-account verdict: find the drill ticket that covers the
 *                sign-in, with near misses on account and date                      (fields)
 *   irready-mx2  the drill scorecard: test each source against 13 October and write the gap
 *                register lines                                                     (fields, report)
 */
import type { MissionTask } from "../types";
import { showArtifactsOnReports } from "./reportArtifacts";

const MENTOR = "Dervla Ruskin, IR Readiness Lead, Kelderwick Shipping";

export const IRREADY_DRILL_CHECK: MissionTask = {
  type: "mission",
  id: "irready-mx1",
  heading: "Before the Verdict: Which Ticket Covers the Emergency Sign-In?",
  mentor: MENTOR,
  story: "10:05 UTC, 17 November. \"Emergency access account sign-in\" lands in Esperanza Nyquist's queue: the emergency access account bg-02 signed in to the Azure Portal at 10:04:29 from 203.0.113.40 with a FIDO2 security key. Every use of an emergency account must be matched to a record or treated as an attack. Esperanza opens the change calendar.",
  objective: "Name the ticket that covers this sign-in, or say none does.",
  artifacts: [
    {
      id: "cal", title: "Change calendar, emergency access accounts (times UTC)", format: "mono",
      body: [
        "ticket     | summary                                   | account | custodian         | from                           | window",
        "CHG-20398  | Emergency access validation drill, Q3      | bg-02   | Maelle Fenwright  | head office SAW, 203.0.113.40  | 18 Aug 10:00 to 10:30",
        "CHG-20431  | Emergency access validation drill, Q4      | bg-02   | Maelle Fenwright  | head office SAW, 203.0.113.40  | 17 Nov 10:00 to 10:30",
        "CHG-20432  | Emergency access validation drill, Q4      | bg-01   | Rhodri Pask       | head office SAW, 203.0.113.40  | 17 Nov 11:00 to 11:30",
        "CHG-20440  | Passkey rotation, emergency accounts       | bg-01   | Rhodri Pask       | head office SAW, 203.0.113.40  | 24 Nov 09:00 to 10:00",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 15,
      prompt: "1. Match the account, the date and time, and the source address to one ticket.\n2. Type the covering ticket, or none.\n3. Say what else must hold before a benign verdict.",
      artifactIds: ["cal"],
      fields: [
        {
          id: "chg", label: "Covering ticket", format: "text", placeholder: "CHG number, or none", accept: ["CHG-20431", "CHG20431"],
          coach: "bg-02, 17 November, 10:04, 203.0.113.40: one row has all four.",
          traps: [
            { value: "CHG-20398", say: "CHG-20398 is last quarter's drill on 18 August. An old ticket for the same account covers nothing today." },
            { value: "CHG-20432", say: "CHG-20432 is today's drill for the other account, bg-01, and it starts at 11:00." },
            { value: "CHG-20440", say: "CHG-20440 is next week's passkey rotation for bg-01." },
            { value: "none", say: "One ticket matches the account, the date, the window and the address. Read today's rows again." },
          ],
        },
        {
          id: "also", label: "What else must hold", format: "choice",
          options: [
            "The drill lead told the SOC it was starting, and the sign-in used the account's passkey",
            "Nothing: an emergency sign-in inside a ticket's window needs no other check",
            "Conditional Access must show success, or the sign-in was blocked",
          ],
          accept: ["The drill lead told the SOC it was starting, and the sign-in used the account's passkey"],
          coach: "A ticket says the drill was planned. What tells you this sign-in is the drill?",
        },
      ],
      hint: "Account, date, window, address.",
      where: "The sign-in's UserPrincipalName, CreatedDateTime and IPAddress.",
      worked: "CHG-20431 covers it: bg-02, 17 November 10:00 to 10:30, from 203.0.113.40. CHG-20398 is August's drill, CHG-20432 is bg-01 at 11:00, CHG-20440 is next week. The drill lead's 09:52 call to the SOC and the FIDO2 key in AuthenticationDetails complete the match.",
      debrief: "Emergency accounts must alert on every use, and every use is matched to a record: account, date, window and source. A drill ticket for the other account or for last quarter is the near miss that turns a drill into an incident.",
    },
  ],
};

export const IRREADY_SCORECARD: MissionTask = {
  type: "mission",
  id: "irready-mx2",
  heading: "Drill Scorecard: Can Each Source Answer for 13 October?",
  mentor: MENTOR,
  story: "17 November, 11:30 UTC. Step two of the drill: prove that each source can produce a record from 13 October, 35 days ago. Corvin ran a test against each source and pasted the results. A source passes only if a record from 13 October actually came back.",
  objective: "Mark each source pass or fail for 13 October, then write the gap register lines for the failures.",
  artifacts: [
    {
      id: "tests", title: "Drill test results, 17 November", format: "mono",
      body: [
        "S1  DC Security logs (Sentinel)",
        "    SecurityEvent | where TimeGenerated between (datetime(2026-10-13) .. 1d) | where Computer startswith \"KLW-DC\" | count",
        "    -> 412,906",
        "S2  Entra ID sign-in logs (Sentinel)",
        "    SigninLogs | where TimeGenerated between (datetime(2026-10-13) .. 1d) | count",
        "    -> 18,240",
        "S3  Microsoft 365 audit log (Purview Audit Standard), search 13 Oct 00:00 to 23:59 UTC",
        "    -> 9,872 records",
        "S4  Depot file server KLW-HUL-FS01 Security log",
        "    Sentinel: SecurityEvent | where Computer startswith \"KLW-HUL-FS01\" | summarize min(TimeGenerated)",
        "    -> 2026-11-01T08:14:22Z   (agent onboarded 1 November)",
        "    Local: Get-WinEvent -LogName Security -MaxEvents 1 -Oldest  -> TimeCreated 2026-11-08 06:02:51",
        "S5  Depot file server KLW-RTM-FS01 Security log",
        "    Sentinel: SecurityEvent | where TimeGenerated between (datetime(2026-10-13) .. 1d) | where Computer startswith \"KLW-RTM-FS01\" | count",
        "    -> 61,033",
        "S6  DHCP audit log, KLW-DHCP01 (local files, not forwarded)",
        "    dir C:\\Windows\\System32\\dhcp\\DhcpSrvLog-*.log  -> 7 files, oldest LastWriteTime 2026-11-10",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "score", xp: 25,
      prompt: "1. For each source, read what the test returned for 13 October.\n2. List the sources that FAIL (no record from 13 October), as S numbers.\n3. Give the first date Sentinel holds for KLW-HUL-FS01.",
      artifactIds: ["tests"],
      fields: [
        {
          id: "fail", label: "Sources that fail", format: "set", item: "text", accept: ["S4", "S6"],
          coach: "A source fails when its oldest record is newer than 13 October.",
          traps: [
            { value: "S6", say: "DHCP fails, yes. One more source also has nothing older than November: read both of its results." },
            { value: "S5", item: true, say: "S5 returned 61,033 records for 13 October from Sentinel. The 9-day local edge does not matter when the forwarded copy reaches back." },
            { value: "S3", item: true, say: "Audit (Standard) keeps 180 days, and the search returned records for 13 October." },
          ],
        },
        {
          id: "hul", label: "First date Sentinel holds for KLW-HUL-FS01", format: "text", placeholder: "YYYY-MM-DD",
          accept: ["2026-11-01", "re:^(1 nov(ember)?( 2026)?|nov(ember)? 1(,? 2026)?|01/11/2026|11/01/2026)$"],
          coach: "Read the min(TimeGenerated) result for that computer.",
        },
      ],
      hint: "Pass needs a record from 13 October in hand, not a retention setting on paper.",
      where: "S4 has two results, Sentinel and local; both start in November.",
      worked: "S4 and S6 fail. KLW-HUL-FS01 reached Sentinel only from 2026-11-01, when its agent was onboarded, and its local log starts 8 November. DHCP keeps one file per weekday, so its oldest file is a week old. S1, S2, S3 and S5 all returned records for 13 October.",
      debrief: "Readiness is proven by asking each source the drill's question and getting an answer, not by reading retention settings. A server onboarded late has a gap that no retention policy can fill, and a local-only log rolls over whatever the policy says.",
    },
    {
      kind: "report", id: "gaps", xp: 20,
      prompt: "Write one gap register line for each failed source: the source, what is missing, and the fix.",
      slots: [
        {
          id: "g1", label: "Gap 1", maxWords: 40, placeholder: "Source, missing range, fix",
          checks: [
            { label: "Names KLW-HUL-FS01", anyOf: ["hul-fs01"] },
            { label: "Says what is missing (before 1 November)", anyOf: ["1 nov", "11-01", "november", "before onboard", "onboard"] },
            { label: "A fix (onboarding checklist, retention check at onboarding, or keeping the local log longer)", anyOf: ["onboard", "checklist", "local log", "maximum log size", "log size", "retention", "archive"] },
          ],
        },
        {
          id: "g2", label: "Gap 2", maxWords: 40, placeholder: "Source, missing range, fix",
          checks: [
            { label: "Names DHCP on KLW-DHCP01", anyOf: ["dhcp"] },
            { label: "Says it keeps about a week", anyOf: ["week", "7 days", "seven days", "weekday", "overwrit"] },
            { label: "Fix: forward DHCP events to the SIEM", anyOf: ["forward", "sentinel", "siem", "collect", "ship"] },
          ],
        },
      ],
      solution: { slots: {
        g1: "KLW-HUL-FS01 Security log: nothing before 1 November in Sentinel, local log starts 8 November. Fix: add a retention check to the onboarding checklist and keep the local log larger.",
        g2: "DHCP audit log on KLW-DHCP01: only about a week kept, files overwritten by weekday. Fix: forward DHCP events to Sentinel.",
      } },
      hint: "One line per failed source, so someone can own each fix.",
      where: "Your failed sources and the second reading's DHCP rule.",
      worked: "Gap 1: KLW-HUL-FS01 Security log, nothing before 1 November (agent onboarded late, local edge 8 November); fix: retention check on the onboarding checklist and a larger local log. Gap 2: DHCP on KLW-DHCP01 keeps about a week (weekday files overwritten); fix: forward DHCP events to Sentinel.",
      debrief: "A drill is only useful if each failure becomes a register line someone owns. The fix targets the cause: a process gap for the late onboarding, a collection gap for DHCP.",
    },
  ],
};

showArtifactsOnReports(IRREADY_SCORECARD);
