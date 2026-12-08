/**
 * Room "auth-identity-monitoring": the investigation of auth-r3 run end to end on one export.
 *
 *   auth-mx1  confirm the spray, find who logged on from it afterwards, follow the account that
 *             went further, and note the name guessing                                   (fields)
 *             then the escalation note to Tier 2 with the timeline and the action        (report)
 *
 * Rows are Microsoft Sentinel SecurityEvent columns. A KQL version over a mission dataset needs
 * a registry entry in src/lib/missions/datasets/index.ts (shared file). Answers are server-side.
 */
import type { MissionTask } from "../types";

const SPRAY = "10.20.52.114";

const EVENTS = [
  "SecurityEvent, Computer in (SV-DC01, SV-DC02, SV-FS02), 2026-11-25 01:40 to 03:40 UTC",
  "TimeGenerated   Computer  EventID  TargetUserName  IpAddress      LogonType  SubStatus    AuthPackage  TargetLogonId  ShareName",
  "01:44:10  SV-DC01  4625  t.hale          10.20.12.31    3   0xC000006A   Kerberos     -              -",
  "01:44:19  SV-DC01  4625  t.hale          10.20.12.31    3   0xC000006A   Kerberos     -              -",
  "01:44:31  SV-DC01  4625  t.hale          10.20.12.31    3   0xC000006A   Kerberos     -              -",
  "01:44:52  SV-DC01  4624  t.hale          10.20.12.31    3   -            Kerberos     0x5C1A02       -",
  "01:52:06  SV-DC02  4624  svc-backup      10.20.8.15     3   -            Kerberos     0x5D0071       -",
  `01:58:02  SV-DC01  4625  a.abbott        ${SPRAY}   3   0xC000006A   NTLM         -              -`,
  `01:58:04  SV-DC01  4625  a.bauer         ${SPRAY}   3   0xC000006A   NTLM         -              -`,
  `01:58:05  SV-DC01  4625  a.patel         ${SPRAY}   3   0xC000006A   NTLM         -              -`,
  `01:58:07  SV-DC01  4625  admin           ${SPRAY}   3   0xC0000064   NTLM         -              -`,
  `   ... 4625 from ${SPRAY} every 2 to 5 s, one attempt per name, until 02:02:40:`,
  `       68 events, 68 distinct TargetUserName: 62 with SubStatus 0xC000006A, 6 with 0xC0000064`,
  `       (0xC0000064 names: admin, administrator, test, scanner, backup, helpdesk)`,
  `02:02:40  SV-DC01  4625  z.yilmaz        ${SPRAY}   3   0xC000006A   NTLM         -              -`,
  "02:05:33  SV-DC02  4624  m.ferris        10.20.14.77    3   -            Kerberos     0x5E3310       -",
  `02:09:11  SV-DC01  4624  a.patel         ${SPRAY}   3   -            NTLM         0x7E21A3       -`,
  `02:09:12  SV-DC01  4624  r.nolan         ${SPRAY}   3   -            NTLM         0x7E21B9       -`,
  `02:09:14  SV-DC01  4624  s.okoye         ${SPRAY}   3   -            NTLM         0x7E21D0       -`,
  `02:11:40  SV-FS02  4624  r.nolan         ${SPRAY}   3   -            NTLM         0x31F0A8       -`,
  `02:11:41  SV-FS02  5140  r.nolan         ${SPRAY}   -   -            -            0x31F0A8       \\\\*\\Finance`,
  `02:11:58  SV-FS02  5140  r.nolan         ${SPRAY}   -   -            -            0x31F0A8       \\\\*\\HR-Payroll`,
  "02:30:00  SV-DC02  4624  svc-backup      10.20.8.15     3   -            Kerberos     0x5F7720       -",
  "",
  `${SPRAY} is in the VPN address pool (vpn-pool-b, 10.20.52.0/24). No 4740 lockouts in the window.`,
].join("\n");

export const AUTH_MX1: MissionTask = {
  type: "mission",
  id: "auth-mx1",
  heading: "From the Spray to the Accounts That Fell",
  mentor: "Tove Ramirez, Identity Security Lead",
  story: "Silverpine Credit Union's night alert says 'many failed logons on SV-DC01'. Tove exports two hours of SecurityEvent from both domain controllers and the file server. \"The alert is the alarm. Find the fire: who the spray hit, who it got, and where they went.\"",
  objective: "Run the authentication investigation on the export: the source, the accounts that fell, the one that went further, then the escalation note.",
  artifacts: [{ id: "sec", title: "SecurityEvent export", format: "mono", body: EVENTS }],
  steps: [
    {
      kind: "fields", id: "trace", xp: 45,
      prompt: "1. Confirm the pattern: find the source of the spray.\n2. Check for success: list the accounts that logged on from that source after the spray.\n3. Follow those logons: name the account that reached another server and the first share it opened.\n4. Check the target names: did the attacker also guess names that do not exist?",
      artifactIds: ["sec"],
      fields: [
        {
          id: "source", label: "Spray source address", format: "ip", accept: [SPRAY],
          coach: "One address, many accounts, one attempt each.",
          traps: [{ value: "10.20.12.31", say: "That is one user, t.hale, mistyping three times and then logging on: one account, a few attempts, Kerberos. Not a spray." }],
        },
        {
          id: "fell", label: "Accounts that logged on from the spray source (comma separated)", format: "set", item: "account",
          accept: ["a.patel", "r.nolan", "s.okoye"],
          coach: "4624 rows whose IpAddress is the spray source, after the last 4625.",
          traps: [
            { value: "t.hale", item: true, say: "t.hale logged on from 10.20.12.31 after three typos, before the spray started." },
            { value: "m.ferris", item: true, say: "m.ferris logged on from 10.20.14.77 with Kerberos: a different machine." },
          ],
        },
        {
          id: "further", label: "Account that reached another server", format: "account", accept: ["r.nolan"],
          coach: "Look past the domain controllers: which 4624 is on a member server?",
        },
        {
          id: "share", label: "First share it opened", format: "text", accept: ["Finance", "\\\\*\\Finance", "\\Finance"],
          coach: "Event 5140 on SV-FS02, the earliest one.",
          traps: [{ value: "HR-Payroll", say: "HR-Payroll came 17 seconds later. The field asks for the first." }],
        },
        {
          id: "enum", label: "Did the attacker also try names that do not exist?", format: "choice",
          options: ["Yes: some failures are 0xC0000064 (no such user)", "No: every failure is 0xC000006A (wrong password)", "Cannot tell from 4625"],
          accept: ["Yes: some failures are 0xC0000064 (no such user)"],
          coach: "Read the SubStatus summary under the spray.",
        },
      ],
      hint: "Work the reading's steps in order: pattern, success, then where the successful logons went.",
      where: "The 4625 summary under the spray; the 4624 rows after 02:02:40; the SV-FS02 rows and their TargetLogonId.",
      worked: "Source **10.20.52.114** (VPN pool): 68 names in under five minutes, one attempt each, NTLM. Seven minutes later **a.patel, r.nolan and s.okoye** logged on from it. **r.nolan** then logged on to SV-FS02 (logon ID 0x31F0A8) and opened **\\\\*\\Finance**, then HR-Payroll. Six failures are 0xC0000064, so the list included guessed names: **yes**, enumeration too. t.hale is a typo before the spray; m.ferris and svc-backup are other machines.",
      debrief: "No 4740 lockouts: one attempt per name stays under the lockout threshold, which is the point of a spray. The TargetLogonId ties the 4624 and the 5140s on SV-FS02 into one session, so you can say exactly what r.nolan's stolen logon touched.",
    },
    {
      kind: "report", id: "escalate", xp: 35,
      prompt: "Write the escalation note to Tier 2, one slot at a time. Short sentences, facts from the export.",
      slots: [
        {
          id: "timeline", label: "Timeline (UTC)", maxWords: 50, placeholder: "First failure, last failure, the successes, the share access",
          checks: [
            { label: "First failure (01:58)", anyOf: ["01:58"] },
            { label: "The successes (02:09)", anyOf: ["02:09"] },
            { label: "The share access on SV-FS02 (02:11)", anyOf: ["02:11"] },
          ],
        },
        {
          id: "scope", label: "Source and accounts", maxWords: 50, placeholder: "Where from, which accounts",
          checks: [
            { label: "Names the source", anyOf: [SPRAY, "vpn"] },
            { label: "Names a.patel", anyOf: ["a.patel"] },
            { label: "Names r.nolan", anyOf: ["r.nolan"] },
            { label: "Names s.okoye", anyOf: ["s.okoye"] },
          ],
        },
        {
          id: "action", label: "Action taken and asked for", maxWords: 60, placeholder: "Contain the accounts, review the session, the VPN user",
          checks: [
            { label: "Disables or resets the three accounts", anyOf: ["disable", "reset", "revoke"] },
            { label: "Reviews what r.nolan opened on the shares", anyOf: ["finance", "hr-payroll", "share", "fs02"] },
            { label: "Finds who held the VPN address", anyOf: ["vpn"] },
          ],
          forbidden: [{ pattern: "re:\\bclose(d)?\\b.*\\b(alert|case|ticket)\\b", say: "Three accounts fell and one reached payroll data: this is escalated, not closed." }],
        },
      ],
      solution: {
        slots: {
          timeline: "01:58:02 first 4625 from 10.20.52.114; 02:02:40 last; 02:09:11 to 02:09:14 three 4624 successes; 02:11:41 r.nolan opens Finance on SV-FS02, then HR-Payroll.",
          scope: "Source 10.20.52.114 in the VPN pool sprayed 68 names (6 not existing). a.patel, r.nolan and s.okoye logged on from it.",
          action: "Disable a.patel, r.nolan and s.okoye and reset their passwords; review r.nolan's access to Finance and HR-Payroll on SV-FS02; identify the VPN user who held 10.20.52.114 at 01:58 and cut that session.",
        },
      },
      hint: "Step 7 of the reading: first failure, last failure, successes, source, accounts, then the action.",
      where: "Everything is in your answers above and the export's times.",
      worked: "Timeline: 01:58:02 to 02:02:40 spray; 02:09 three successes; 02:11:41 r.nolan on SV-FS02, Finance then HR-Payroll.\nSource and accounts: 10.20.52.114 (VPN pool), 68 names; a.patel, r.nolan, s.okoye.\nAction: disable and reset the three, review r.nolan's share access, find the VPN user behind the address.",
      debrief: "An address in your own VPN pool means a VPN account is in the attacker's hands too: the VPN logs name it, and it may be a fourth account the spray did not show.",
    },
  ],
};
