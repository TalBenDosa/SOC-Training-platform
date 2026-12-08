/**
 * Room "alert-triage", signature exercise (room review wave 2): work the Monday queue.
 * Four incidents from a weekend at Dunmore Credit Union, each with the evidence rows
 * the analyst pulled. The learner gives each a disposition (escalate, benign true
 * positive, false positive with a rule fix, duplicate to merge), then writes the
 * closing comment for the benign one and the escalation note for the real one.
 *
 * Built on the fields and report steps (engine-ready). The console version, where the
 * learner sets owner, classification and closing comment in the XDR console, needs a
 * console registry entry (src/lib/missions/consoles/index.ts, a shared file).
 */
import type { MissionTask } from "../types";

const QUEUE = [
  "Microsoft Sentinel incidents, Dunmore Credit Union, Saturday 00:00 to Monday 07:00 UTC, status New",
  "",
  "#4102  Medium  Encoded PowerShell command line              IT-WS-11        Sat 10:00",
  "#4105  Medium  Impossible travel to atypical locations      l.ferreira      Sun 07:41",
  "#4110  High    Brute force then successful sign-in          k.ahmed         Mon 03:12",
  "#4113  Medium  Multiple failed sign-ins for one user        k.ahmed         Mon 03:10",
].join("\n");

const EVIDENCE = [
  "#4102  DeviceProcessEvents (Defender for Endpoint), IT-WS-11",
  "  2026-05-09 10:00:04  AccountName: svc-rmm  InitiatingProcessFileName: AEMAgent.exe (Datto RMM agent, signed Datto Inc.)",
  "  FileName: powershell.exe  ProcessCommandLine: powershell.exe -NoProfile -EncodedCommand JABwAGEAdABoACAAPQAgACcAQwA6AFwAVwBpAG4AZABvAHcAcwBcAFQAZQBtAHAAJwA... (decodes to: Remove-Item C:\\Windows\\Temp\\* -Recurse -Force)",
  "  Datto RMM job log: job 88214 'Weekly temp cleanup', target group IT workstations, scheduled Saturdays 10:00, owner IT Operations",
  "",
  "#4105  SigninLogs, l.ferreira@dunmorecu.example",
  "  2026-05-10 07:02:15  IPAddress 198.51.100.36   Location Lisbon, PT   ResultType 0  DeviceDetail: Windows 11, compliant, LT-0388",
  "  2026-05-10 07:40:52  IPAddress 203.0.113.250   Location Boston, US   ResultType 0  DeviceDetail: Windows 11, compliant, LT-0388",
  "  Asset note: 203.0.113.250 is the egress address of Dunmore's VPN concentrator in Boston. Travel desk: l.ferreira at a conference in Lisbon, 8 to 12 May.",
  "",
  "#4110 and #4113  SigninLogs, k.ahmed@dunmorecu.example (accountant, Dublin office, works 08:00 to 17:00)",
  "  2026-05-11 03:06:02 to 03:11:58  IPAddress 203.0.113.77 (hosting provider)  58 rows ResultType 50126  AppDisplayName: Office 365 Exchange Online",
  "  2026-05-11 03:12:09              IPAddress 203.0.113.77  ResultType 0  AuthenticationRequirement: singleFactorAuthentication  ClientAppUsed: Browser",
  "  No other account had failures from 203.0.113.77.",
  "  #4113 was raised at 03:10 by the failed sign-in rule on the same rows; #4110 by the brute-force-then-success rule two minutes later.",
].join("\n");

const DISPOSITIONS = [
  "True positive: escalate to Tier 2",
  "Benign true positive: close with the evidence",
  "False positive: close and request a rule fix",
  "Duplicate: merge into the related incident",
];

export const ALERT_TRIAGE_QUEUE: MissionTask = {
  type: "mission",
  id: "alert-triage-queue",
  heading: "Work the Monday Queue",
  mentor: "Siobhan Kerr, SOC Shift Lead, Dunmore Credit Union",
  story: "Monday, 07:00. Four incidents came in over the weekend and they are yours. Siobhan's rule for the queue: \"Every incident leaves your hands with a disposition and a reason someone else can check. Use the five steps from the reading on each one: what fired, what the evidence says, what context explains it, how bad it is, and what you do.\"",
  objective: "Give each incident its disposition, then write the closing comment for the benign one and the escalation note for the real one.",
  artifacts: [
    { id: "queue", title: "The queue", format: "mono", body: QUEUE },
    { id: "evidence", title: "Evidence pulled for each incident", format: "mono", body: EVIDENCE },
  ],
  steps: [
    {
      kind: "fields", id: "dispositions", xp: 40,
      prompt: "1. Read each incident's evidence.\n2. Ask: did the rule match **real** activity? Is that activity **authorized**? Is it the **same event** as another incident?\n3. Give each incident its disposition.",
      artifactIds: ["queue", "evidence"],
      fields: [
        {
          id: "i4102", label: "#4102 Encoded PowerShell on IT-WS-11", format: "choice", options: DISPOSITIONS, accept: [DISPOSITIONS[1]],
          coach: "The command really was encoded PowerShell, so the rule was right. Who started it, from which tool, and does a scheduled job explain it?",
          traps: [{ value: DISPOSITIONS[2], say: "The rule did not misfire: it matched a real encoded command. The command is authorized IT automation, which makes it benign, not false." }],
        },
        {
          id: "i4105", label: "#4105 Impossible travel for l.ferreira", format: "choice", options: DISPOSITIONS, accept: [DISPOSITIONS[2]],
          coach: "Is the second location real? Read the asset note on 203.0.113.250 and the device on both rows.",
          traps: [{ value: DISPOSITIONS[1], say: "Nobody actually travelled: the same laptop connected to the company VPN, and the rule read the VPN's Boston exit as her location. The rule's logic is wrong for VPN egress addresses, which is a false positive and needs a rule fix." }],
        },
        {
          id: "i4110", label: "#4110 Brute force then success for k.ahmed", format: "choice", options: DISPOSITIONS, accept: [DISPOSITIONS[0]],
          coach: "58 wrong passwords in six minutes from a hosting provider, at 03:00 for a 9-to-5 user, then a success on a password alone.",
        },
        {
          id: "i4113", label: "#4113 Failed sign-ins for k.ahmed", format: "choice", options: DISPOSITIONS, accept: [DISPOSITIONS[3]],
          coach: "Read the last evidence line: which rows raised #4113?",
          traps: [{ value: DISPOSITIONS[0], say: "It is the same attack, but escalating it separately splits one case across two tickets. It was raised on the same rows as #4110: merge it there." }],
        },
      ],
      hint: "Four incidents, four different answers.",
      where: "#4102: the parent process and the RMM job log. #4105: the asset note on the Boston address. #4110: the failure count, the time and the success. #4113: the last line of the evidence.",
      worked: "**#4102 benign true positive**: Datto RMM job 88214, IT's weekly temp cleanup. **#4105 false positive**: the Boston address is Dunmore's own VPN egress, same compliant laptop. **#4110 true positive, escalate**: 58 failures then a single-factor success at 03:12 from a hosting address. **#4113 duplicate**: same rows, merge into #4110.",
      debrief: "Four labels, four reasons. Benign true positive and false positive are not the same: one is a right rule on authorized activity (close with the evidence), the other is a rule that needs fixing. A duplicate closed on its own splits the story; merged, the Tier-2 analyst sees everything in one place.",
    },
    {
      kind: "report", id: "notes", xp: 50,
      prompt: "Write the two notes. Short sentences; cite the evidence, not your feelings about it.",
      slots: [
        {
          id: "close4102", label: "Closing comment for #4102", maxWords: 50, placeholder: "What fired, what explains it, the disposition",
          checks: [
            { label: "Names the RMM tool or agent", anyOf: ["datto", "rmm", "aemagent"] },
            { label: "Names the job", anyOf: ["88214", "temp cleanup", "weekly cleanup"] },
            { label: "States the disposition", anyOf: ["benign true positive", "benign", "btp"] },
          ],
          forbidden: [{ pattern: "re:(?<!not a |not )\\bfalse positive\\b", say: "The rule matched a real encoded command; it did not misfire. Call it a benign true positive." }],
        },
        {
          id: "esc4110", label: "Escalation note for #4110", maxWords: 90, placeholder: "Account, source, what happened and when, why it is real, ATT&CK, what to do now",
          checks: [
            { label: "Names the account", anyOf: ["k.ahmed"] },
            { label: "Names the source IP", anyOf: ["203.0.113.77"] },
            { label: "Gives the failure count", anyOf: ["58"] },
            { label: "Says the sign-in succeeded, and when", anyOf: ["03:12", "3:12"] },
            { label: "Maps it to ATT&CK (password guessing)", anyOf: ["T1110.001"] },
            { label: "Recommends containment", anyOf: ["revoke", "reset", "disable", "block"] },
          ],
          forbidden: [
            { pattern: "T1110.003", say: "Spraying is one password against many accounts. Here one account took 58 guesses: password guessing, T1110.001." },
            { pattern: "re:\\b(no|without)\\b[^.]{0,30}\\b(success|successful)\\b", say: "There was a success: ResultType 0 at 03:12:09 from the same address." },
          ],
        },
      ],
      solution: {
        slots: {
          close4102: "Encoded PowerShell on IT-WS-11 was started by the Datto RMM agent (AEMAgent.exe) as job 88214, IT's weekly temp cleanup, Saturdays 10:00. Benign true positive, closed.",
          esc4110: "k.ahmed: 58 failed sign-ins (50126) from 203.0.113.77, a hosting address, 03:06 to 03:11, then a single-factor success at 03:12:09. Dublin 9-to-5 user, one account targeted: password guessing, T1110.001. Revoke sessions, reset the password, block the IP, check mailbox activity after 03:12. #4113 merged.",
        },
      },
      hint: "The reading lists what an escalation must include: alert ID and time, what you found, why it is real, and the action you recommend.",
      where: "#4102: parent process and job log line. #4110: the failure rows, the success row, the user's working pattern, and one account targeted many times.",
      worked: "#4102: Datto RMM (AEMAgent.exe) job 88214, weekly temp cleanup, scheduled. Benign true positive.\n#4110: k.ahmed, 58 failures from 203.0.113.77 (hosting) from 03:06, success 03:12:09 on a password alone; 9-to-5 user in Dublin. T1110.001. Revoke sessions, reset, block the IP, review mailbox activity after 03:12. #4113 merged.",
      debrief: "Tier 2 should be able to act on the escalation without opening the alert: who, from where, how many, when it succeeded, and what to do first. The ATT&CK ID is one line of that note, not a task of its own.",
    },
  ],
};
