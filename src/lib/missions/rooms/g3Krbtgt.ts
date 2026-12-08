/**
 * credential-reset-krbtgt (room review wave 2).
 *  - IRKRB_CC1: the runbook check before the service-account reset verdict (irkrb-ac1).
 *  - IRKRB_MX1 (signature): run the reset window clock. From the Kerberos policy, pwdLastSet and
 *    repadmin metadata, give the earliest second reset, the DC that blocks it and the key version
 *    it must show; then sweep the inventory for secrets still carrying a pre-window password.
 */
import type { MissionTask } from "../types";
import { changeCheck } from "./g3ChangeCheck";

export const IRKRB_CC1: MissionTask = changeCheck({
  id: "irkrb-cc1",
  heading: "Before the Verdict: Which Runbook Row Covers the 23:05 Reset?",
  story: "23:52 UTC Saturday. Greywell's rule Password reset on privileged service account fires on svc-claimsdoc. Lorcan's runbook lists every reset of the window as its own row, and two rows look alike. Before anyone classifies the alert, match it to the row that covers this account, this DC and this minute.",
  alert: {
    title: "GWM-DC02: Windows Security event 4724 (trimmed)",
    body: [
      "TimeCreated: 2026-11-28T23:05:41.2286415Z  Computer: GWM-DC02.corp.greywell.example  EventID: 4724",
      "An attempt was made to reset an account's password.",
      "Subject:  SubjectUserName: adm-lquenell  SubjectDomainName: GREYWELL  SubjectLogonId: 0xb886e1",
      "Target:   TargetUserName: svc-claimsdoc  TargetDomainName: GREYWELL  TargetSid: S-1-5-21-1500886674-2268523805-1613235395-2214",
    ].join("\n"),
  },
  calendar: {
    title: "Eradication runbook GWM-IR-2026-031, reset rows (times UTC, Saturday 28 November)",
    body: [
      "Row  | Action                                                             | DC        | Run as        | Window",
      "R-20 | Reset svc-backupexec; update the backup media server                 | GWM-DC01  | adm-lquenell  | 23:25 to 23:40",
      "R-21 | Reset svc-payrun; payroll owner updates the batch host               | GWM-DC02  | adm-lquenell  | 23:45 to 00:00",
      "R-22 | Reset svc-claimsdoc; Thandeka updates GWM-APP04 and GWM-APP05         | GWM-DC02  | adm-lquenell  | 23:00 to 23:15",
      "R-26 | Reset svc-claimsdoc-uat (test copy of the claims document service)    | GWM-DC02  | adm-lquenell  | 23:00 to 23:15",
    ].join("\n"),
  },
  recordNoun: "runbook row",
  record: ["R-22", "R22"],
  coachRecord: "Two rows share the DC, the run-as account and the window. Read TargetUserName letter by letter.",
  nearMiss: {
    id: "R-26",
    reason: "It is for a different account",
    say: "R-26 has the same DC, run-as account and window, but it resets svc-claimsdoc-uat, the test copy. The event's TargetUserName is svc-claimsdoc.",
  },
  otherTraps: [
    { value: "R-20", say: "R-20 resets svc-backupexec on GWM-DC01 from 23:25; the event is svc-claimsdoc on GWM-DC02 at 23:05." },
    { value: "R-21", say: "R-21 resets svc-payrun from 23:45; the event is svc-claimsdoc at 23:05." },
  ],
  reasonOptions: ["It is for a different account", "Its window does not hold 23:05", "It names a different domain controller", "Nothing, it covers the alert as well"],
  coachReason: "Same DC, same run-as account, same window. What is left to compare?",
  hint: "Account, DC, run-as account, window: the row must match all four.",
  where: "TargetUserName, Computer, SubjectUserName and TimeCreated in the event; every column of the runbook rows.",
  worked: "R-22 covers it: TargetUserName svc-claimsdoc, Computer GWM-DC02, SubjectUserName adm-lquenell, 23:05:41 inside 23:00 to 23:15. R-26 matches on DC, run-as account and window but is for svc-claimsdoc-uat, a different account.",
  debrief: "Look-alike account names are where rubber-stamping goes wrong. If the event had named svc-claimsdoc-uat while the outage hit production, the row would cover the reset but not the outage, and the outage would need its own explanation.",
});

const POLICY = [
  "\\\\corp.greywell.example\\SYSVOL\\corp.greywell.example\\Policies\\{31B2F340-016D-11D2-945F-00C04FB984F9}\\MACHINE\\Microsoft\\Windows NT\\SecEdit\\GptTmpl.inf",
  "(Default Domain Policy, excerpt)",
  "",
  "[Kerberos Policy]",
  "MaxTicketAge=10",
  "MaxRenewAge=7",
  "MaxServiceAge=600",
  "MaxClockSkew=5",
  "TicketValidateClient=1",
].join("\n");

const FIRST = [
  "PS C:\\> Get-ADUser krbtgt -Server GWM-DC01 -Properties PasswordLastSet,msDS-KeyVersionNumber | Format-List Name,SID,PasswordLastSet,msDS-KeyVersionNumber",
  "",
  "Name                  : krbtgt",
  "SID                   : S-1-5-21-1500886674-2268523805-1613235395-502",
  "PasswordLastSet       : 11/28/2026 9:14:07 PM",
  "msDS-KeyVersionNumber : 58",
  "",
  "(Rasmus's note: the server clock and this console are on UTC. Before the window every writable DC read 57.)",
].join("\n");

const META = [
  "Rasmus, 21:30 UTC Saturday: repadmin /showobjmeta <DC> \"CN=krbtgt,CN=Users,DC=corp,DC=greywell,DC=example\" (unicodePwd line only)",
  "",
  "DC        Loc.USN   Originating DSA                         Org.USN   Org.Time/Date         Ver  Attribute",
  "GWM-DC01  9902871   Default-First-Site-Name\\GWM-DC01        9902871   2026-11-28 21:14:07    58  unicodePwd",
  "GWM-DC02  7741203   Default-First-Site-Name\\GWM-DC01        9902871   2026-11-28 21:14:07    58  unicodePwd",
  "GWM-DC03  6120488   Default-First-Site-Name\\GWM-DC01        9811402   2026-03-02 04:11:52    57  unicodePwd",
  "GWM-DC04  5530917   Default-First-Site-Name\\GWM-DC01        9902871   2026-11-28 21:14:07    58  unicodePwd",
  "",
  "repadmin /showrepl GWM-DC03 (excerpt)",
  "DR-Site\\GWM-DC03",
  "DC=corp,DC=greywell,DC=example",
  "    Default-First-Site-Name\\GWM-DC02 via RPC",
  "        Last attempt @ 2026-11-28 21:12:40 was successful.",
  "    (next scheduled inter-site pull 22:00)",
].join("\n");

const SWEEP = [
  "Rasmus, 06:30 UTC Sunday 29 November. Inventory accounts only (admins, services, break-glass, RODC):",
  "PS C:\\> Get-Content .\\inventory.txt | Get-ADUser -Properties PasswordLastSet | Sort-Object PasswordLastSet | Format-Table SamAccountName,PasswordLastSet",
  "",
  "SamAccountName    PasswordLastSet",
  "--------------    ---------------",
  "svc-payrun        7/14/2025 10:02:18 AM",
  "krbtgt_24117      3/2/2026 4:12:30 AM",
  "bg-emergency02    3/9/2026 2:40:11 PM",
  "adm-lquenell      11/28/2026 8:41:55 PM",
  "adm-fmarrable     11/28/2026 8:43:10 PM",
  "krbtgt            11/28/2026 9:14:07 PM",
  "bg-emergency01    11/28/2026 9:48:22 PM",
  "svc-claimsdoc     11/28/2026 11:05:41 PM",
  "svc-backupexec    11/28/2026 11:31:04 PM",
  "(other inventory rows trimmed: all set on 11/28/2026 after 8:30 PM)",
].join("\n");

export const IRKRB_MX1: MissionTask = {
  type: "mission",
  id: "irkrb-mx1",
  heading: "Run the Reset Window Clock",
  story: "Saturday night into Sunday. Fenna will not let Lorcan run the second krbtgt reset on a guess. Rasmus owns the clock: when the wait ends, which DC still holds things up, what proof closes action log row A-17, and which secrets the window has not yet touched.",
  objective: "Work out the earliest second reset, the DC that blocks it and the key version it must show, then list the inventory secrets still carrying a password from before the window.",
  artifacts: [
    { id: "policy", title: "Default Domain Policy, Kerberos section", format: "mono", body: POLICY },
    { id: "first", title: "First reset on GWM-DC01", format: "mono", body: FIRST },
    { id: "meta", title: "Replication metadata for krbtgt, 21:30", format: "mono", body: META },
    { id: "sweep", title: "Inventory sweep, 06:30 Sunday", format: "mono", body: SWEEP },
  ],
  steps: [
    {
      kind: "fields",
      id: "clock",
      prompt: [
        "1. Read MaxTicketAge and MaxClockSkew in the policy, and PasswordLastSet of the first reset.",
        "2. Apply the script's rule: pwdLastSet plus MaxTicketAge plus MaxClockSkew twice. Type that time.",
        "3. In the replication metadata, find the writable DC that has not received the first reset.",
        "4. Type the msDS-KeyVersionNumber that DC must show after the second reset before row A-17 closes.",
      ].join("\n"),
      artifactIds: ["policy", "first", "meta"],
      fields: [
        { id: "earliest", label: "Earliest second reset (UTC)", format: "utc", accept: ["2026-11-29T07:24:07Z"],
          coach: "Ten hours from 21:14:07, then the skew margin the script adds.",
          traps: [
            { value: "2026-11-29T07:14:07Z", say: "That is the ticket lifetime alone. The script also adds MaxClockSkew, twice." },
            { value: "2026-11-29T07:19:07Z", say: "That adds the clock skew once. The script adds it twice, one margin for each end of the ticket's life." },
          ] },
        { id: "blocker", label: "Writable DC that blocks the second reset", format: "choice",
          options: ["GWM-DC01", "GWM-DC02", "GWM-DC03", "GWM-DC04", "GWM-RODC01"],
          accept: ["GWM-DC03"],
          coach: "Which row still shows the March originating time and version 57?",
          traps: [{ value: "GWM-RODC01", say: "The RODC signs with its own account, krbtgt_24117; the domain krbtgt check is about the writable DCs." }] },
        { id: "kvno", label: "Key version that DC must show after the second reset", format: "int", accept: ["59"],
          coach: "Each originating write to the password adds one to the version behind the attribute.",
          traps: [{ value: "58", say: "58 only proves the first reset arrived. Row A-17 is the second reset, one more originating write." }] },
      ],
      xp: 40,
      hint: "Add the hours first, then the minutes. For the DC, compare Org.Time/Date and Ver across the four rows.",
      where: "MaxTicketAge and MaxClockSkew in GptTmpl.inf; PasswordLastSet on GWM-DC01; the GWM-DC03 row in repadmin.",
      worked: "21:14:07 plus 10 hours is 07:14:07, plus 2 times 5 minutes is 07:24:07 on Sunday. GWM-DC03, at the disaster recovery site, still shows version 57 with a March originating time, so the first reset has not reached it; its next inter-site pull is 22:00. After the second reset it must read 59: 57 before the window, plus two originating writes.",
      debrief: "The clock has two conditions, and both must hold: the wait has passed AND the first reset has reached every writable DC. A second reset at 07:24 while GWM-DC03 still read 57 would leave that DC skipping a key, and tickets would fail there until replication caught up.",
    },
    {
      kind: "fields",
      id: "sweep",
      prompt: [
        "1. The window opened at 20:30 UTC on Saturday. In the sweep, find every inventory account whose password is older than that.",
        "2. Type those accounts.",
        "3. Pick how the RODC's account gets rotated.",
      ].join("\n"),
      artifactIds: ["sweep"],
      fields: [
        { id: "stale", label: "Inventory accounts with a pre-window password", format: "set", item: "account",
          accept: ["svc-payrun", "krbtgt_24117", "bg-emergency02"],
          coach: "Sort is by date. Where do the dates stop being 28 November?",
          traps: [
            { value: "krbtgt", item: true, say: "krbtgt was reset at 21:14 Saturday, inside the window. Its second reset waits on the clock, not on the sweep." },
            { value: "svc-claimsdoc", item: true, say: "svc-claimsdoc was reset at 23:05 under R-22, inside the window." },
            { value: "adm-lquenell", item: true, say: "adm-lquenell was reset at 20:41, after the window opened." },
          ] },
        { id: "rodc", label: "How krbtgt_24117 gets rotated", format: "choice",
          options: [
            "Its own reset with New-KrbtgtKeys.ps1, made on GWM-DC02 and replicated to GWM-RODC01",
            "Nothing extra: the second domain krbtgt reset rotates it",
            "Reboot GWM-RODC01 so it generates a new key",
            "Reset it with ntdsutil on GWM-RODC01 itself",
          ],
          accept: ["Its own reset with New-KrbtgtKeys.ps1, made on GWM-DC02 and replicated to GWM-RODC01"],
          coach: "Which writable DC does the RODC replicate from?",
          traps: [
            { value: "Nothing extra: the second domain krbtgt reset rotates it", say: "Resetting the domain krbtgt does not change the RODC's key; krbtgt_24117 is its own account." },
            { value: "Reset it with ntdsutil on GWM-RODC01 itself", say: "An RODC cannot originate the write; ntdsutil set dsrm password is for the DSRM administrator, a different item." },
          ] },
      ],
      xp: 25,
      hint: "Anything dated before 28 November 20:30 was not touched by this window.",
      where: "The PasswordLastSet column of the sweep; the read-only DC section of the reading.",
      worked: "Three inventory accounts still carry an old password: svc-payrun (July 2025; row R-21 was planned for 23:45 and never ran), krbtgt_24117 (the RODC's own key, March), and bg-emergency02 (March; bg-emergency01 was done at 21:48, its pair was missed). krbtgt_24117 is reset with the script on GWM-DC02, the writable DC the RODC replicates from, and the secret is replicated to GWM-RODC01.",
      debrief: "The sweep is only as complete as the inventory it reads. It proves what the window touched; anything the inventory never listed stays invisible to it, which is why scope findings feed straight back into the inventory.",
    },
  ],
};
