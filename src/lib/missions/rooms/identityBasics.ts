/**
 * identity-basics (variety audit P1 signature and P2).
 *  idbasics-m2 (SIGNATURE) Spray, Guess or Forgot? Three Microsoft Entra ID sign-in bursts,
 *    each classified with its source, whether a password worked, and the first action.
 *    Replaces idbasics-q1, idbasics-m1 and idbasics-f1.
 *  idbasics-m1w Contain the token theft: a ticket note in the right order, on an
 *    adversary-in-the-middle sign-in pair. Replaces idbasics-o1.
 */
import type { MissionTask } from "../types";

const PATTERN = ["Password spray", "Brute force on one account", "User error (old or mistyped password)"];
const FIRST = [
  "Reset the account whose password worked, revoke its sessions, block the address",
  "Block the address and watch the targeted account; no password worked",
  "Help the user update the saved password; no security incident",
  "Disable every account that was tried",
];

const SPRAY = [
  "SigninLogs | where IPAddress == \"198.51.100.74\" | summarize Attempts=count(), Accounts=dcount(UserPrincipalName), First=min(TimeGenerated), Last=max(TimeGenerated) by IPAddress, ResultType",
  "",
  "IPAddress       ResultType  Attempts  Accounts  First                 Last",
  "198.51.100.74   50126       59        59        2026-05-12 02:10:04   2026-05-12 02:41:57",
  "198.51.100.74   50074       1         1         2026-05-12 02:26:31   2026-05-12 02:26:31",
  "",
  "Sample rows (TimeGenerated UTC | UserPrincipalName | AppDisplayName | ResultType | ResultDescription):",
  "2026-05-12 02:10:04 | a.bergstrom@kelvane.example | OfficeHome | 50126 | Error validating credentials due to invalid username or password.",
  "2026-05-12 02:10:37 | a.diaz@kelvane.example      | OfficeHome | 50126 | Error validating credentials due to invalid username or password.",
  "2026-05-12 02:26:31 | p.okafor@kelvane.example    | OfficeHome | 50074 | Strong Authentication is required.",
  "2026-05-12 02:26:58 | r.quinn@kelvane.example     | OfficeHome | 50126 | Error validating credentials due to invalid username or password.",
].join("\n");

const BRUTE = [
  "SigninLogs | where UserPrincipalName == \"r.chen@kelvane.example\" and TimeGenerated > ago(1d) | summarize Attempts=count(), First=min(TimeGenerated), Last=max(TimeGenerated) by IPAddress, ResultType",
  "",
  "IPAddress       ResultType  Attempts  First                 Last",
  "203.0.113.61    50126       38        2026-05-12 04:02:11   2026-05-12 04:09:40",
  "203.0.113.61    50053       2         2026-05-12 04:09:52   2026-05-12 04:10:05",
  "10.44.6.31      0           1         2026-05-12 08:31:22   2026-05-12 08:31:22",
  "",
  "ResultDescription for 50053: Account is locked because the user tried to sign in too many times with an incorrect user ID or password.",
  "10.44.6.31 is r.chen's own office PC (compliant device), at the start of her working day.",
].join("\n");

const FORGOT = [
  "AuditLogs | where TargetResources has \"m.duarte\"   ->   2026-05-12 09:02:10  Change user password (self-service)  m.duarte@kelvane.example",
  "",
  "SigninLogs | where UserPrincipalName == \"m.duarte@kelvane.example\" and TimeGenerated > datetime(2026-05-12 09:00)",
  "TimeGenerated         IPAddress      AppDisplayName                  ClientAppUsed                    DeviceDetail.displayName  ResultType",
  "2026-05-12 09:05:13   10.44.9.87     Microsoft Outlook               Mobile Apps and Desktop clients  MD-IPHONE-14              50126",
  "2026-05-12 09:10:14   10.44.9.87     Microsoft Outlook               Mobile Apps and Desktop clients  MD-IPHONE-14              50126",
  "2026-05-12 09:15:13   10.44.9.87     Microsoft Outlook               Mobile Apps and Desktop clients  MD-IPHONE-14              50126",
  "2026-05-12 09:20:15   10.44.9.87     Microsoft Outlook               Mobile Apps and Desktop clients  MD-IPHONE-14              50126",
  "2026-05-12 09:25:14   10.44.9.87     Microsoft Outlook               Mobile Apps and Desktop clients  MD-IPHONE-14              50126",
  "2026-05-12 09:27:40   10.44.9.87     Microsoft Outlook               Mobile Apps and Desktop clients  MD-IPHONE-14              0",
  "",
  "10.44.9.87 is the office Wi-Fi. MD-IPHONE-14 is m.duarte's enrolled, compliant phone.",
].join("\n");

const burst = (id: string, art: string, label: string, a: { pattern: string; patternCoach: string; src: string; srcCoach: string; worked: string; worked2: string; first: string; firstCoach: string },
  t: { hint: string; where: string; worked: string; debrief: string }) => ({
  kind: "fields" as const, id, xp: 20,
  prompt: `**${label}.**\n1. Read who was tried, from where, how often, and the ResultType of each attempt.\n2. Name the pattern.\n3. Say whether any password was accepted (ResultType 0, or 50074 which means the password was right and MFA was still required).\n4. Pick the first action.`,
  artifactIds: [art],
  fields: [
    { id: "pattern", label: "Pattern", format: "choice" as const, options: PATTERN, accept: [a.pattern], coach: a.patternCoach },
    { id: "src", label: "Source address of the burst", format: "ip" as const, accept: [a.src], coach: a.srcCoach },
    { id: "pw", label: "Was any password accepted during the burst?", format: "choice" as const, options: ["Yes", "No"], accept: [a.worked], coach: a.worked2 },
    { id: "first", label: "First action", format: "choice" as const, options: FIRST, accept: [a.first], coach: a.firstCoach },
  ],
  ...t,
});

export const IDBASICS_BURSTS: MissionTask = {
  type: "mission",
  id: "idbasics-m2",
  heading: "Spray, Guess or Forgot? Classify Three Sign-in Bursts",
  mentor: "Noa Peretz, Identity Security Lead",
  story: "Kelvane's sign-in failures dashboard lit up three times on Tuesday. Noa pulled each burst out of Microsoft Entra ID's SigninLogs. They look alike on a chart: a run of failed sign-ins. They are three different stories, and each needs a different first move.",
  objective: "For each burst: the pattern, the source, whether any password worked, and the first action.",
  artifacts: [
    { id: "a", title: "Burst A: 02:10 to 02:42 UTC", format: "mono", body: SPRAY },
    { id: "b", title: "Burst B: 04:02 to 04:10 UTC", format: "mono", body: BRUTE },
    { id: "c", title: "Burst C: 09:05 to 09:28 UTC", format: "mono", body: FORGOT },
  ],
  steps: [
    burst("a", "a", "Burst A", {
      pattern: "Password spray", patternCoach: "Compare Attempts with Accounts: how many tries per account?",
      src: "198.51.100.74", srcCoach: "One address made every attempt.",
      worked: "Yes", worked2: "Read the second row: 50074 means the password was correct and MFA was then demanded.",
      first: "Reset the account whose password worked, revoke its sessions, block the address", firstCoach: "One account's password is now known to the attacker, even though MFA stopped the sign-in.",
    }, {
      hint: "60 accounts, one try each, from one address, through the night.",
      where: "59 rows of 50126 across 59 accounts plus one 50074 for p.okafor: one try per account.",
      worked: "**Password spray** from **198.51.100.74**: 60 accounts, one try each. **Yes**, a password worked: p.okafor's sign-in reached MFA (50074). First: **reset p.okafor's password, revoke the sessions, block the address**.",
      debrief: "A spray tries one common password against many accounts to stay under lockout. The row that matters is not a success: 50074 says the password was right and only MFA stood in the way. Treat that password as known, before the attacker tries push fatigue or another sign-in path.",
    }),
    burst("b", "b", "Burst B", {
      pattern: "Brute force on one account", patternCoach: "How many accounts were tried, and how many times each?",
      src: "203.0.113.61", srcCoach: "Which address made the 40 attempts? The last row is the user herself, hours later.",
      worked: "No", worked2: "Read the ResultTypes from that address: 50126 and then 50053, the lockout. The 0 is from her own office PC hours later.",
      first: "Block the address and watch the targeted account; no password worked", firstCoach: "Did the attacker's address ever get a password right?",
    }, {
      hint: "One account, many tries, then the lockout.",
      where: "Sort burst B by source and count the result codes per source: many 50126 rows on one account followed by 50053 is the pattern. A success from the user's own PC is not the attacker.",
      worked: "**Brute force on one account** (r.chen) from **203.0.113.61**: 40 tries, then smart lockout. **No** password worked from that address. First: **block the address and watch the account**; the morning success is her own compliant PC.",
      debrief: "Many guesses at one account is brute force, and Entra ID's smart lockout (50053) did its job. Do not confuse her later success with the attacker's: different address, compliant device, hours later. A reset here is optional hygiene, not containment.",
    }),
    burst("c", "c", "Burst C", {
      pattern: "User error (old or mistyped password)", patternCoach: "Read the AuditLogs line first. What changed at 09:02, and which device is failing?",
      src: "10.44.9.87", srcCoach: "Every row has the same address: the office Wi-Fi.",
      worked: "Yes", worked2: "Read the last row: ResultType 0 at 09:27.",
      first: "Help the user update the saved password; no security incident", firstCoach: "Her own compliant phone fails every five minutes after she changed her password, then succeeds.",
    }, {
      hint: "A password change at 09:02, then a phone that retries every five minutes.",
      where: "Self-service password change at 09:02; Outlook on MD-IPHONE-14 fails every 5 minutes with the old password, then succeeds at 09:27 once she updates it.",
      worked: "**User error**: m.duarte changed her password at 09:02 and Outlook on her own phone kept trying the old one every five minutes from **10.44.9.87** (office Wi-Fi). **Yes**, the new password worked at 09:27. First: **help her update the saved password**; no incident.",
      debrief: "A clock-regular burst from one enrolled device right after a password change is the most common failure pattern in any tenant. Read the context (the audit log, the device, the app) before you call it an attack, and write why in the ticket so the next analyst does not open it again.",
    }),
  ],
};

const AITM = [
  "SigninLogs, user j.amari@kelvane.example (TimeGenerated UTC)",
  "",
  "TimeGenerated         IPAddress       Location  AppDisplayName  ResultType  AuthenticationRequirement  UniqueTokenIdentifier  DeviceDetail.isCompliant",
  "2026-05-14 10:41:08   203.0.113.140   NL        OfficeHome      0           multiFactorAuthentication  rT8kQ2vN0aLm4Xc        false",
  "2026-05-14 10:43:51   198.51.100.212  US        Exchange Online 0           singleFactorAuthentication rT8kQ2vN0aLm4Xc        false",
  "",
  "j.amari confirms she clicked a \"shared document\" link at 10:40 and entered her password and MFA code on a sign-in page.",
  "Her usual sign-ins come from 10.44.0.0/16 on a compliant laptop.",
  "Since 10:44 the second address has read her mailbox and created an inbox rule named \".\".",
].join("\n");

export const IDBASICS_CONTAIN: MissionTask = {
  type: "mission",
  id: "idbasics-m1w",
  heading: "Contain the Token Theft: Write the Ticket Note",
  mentor: "Noa Peretz, Identity Security Lead",
  story: "j.amari typed her password and her MFA code into a phishing page that relayed both to Microsoft and kept the session cookie. Minutes later the same token was used from another country. Noa is on the phone with the identity team and needs the containment written in the ticket, in the order it must happen, so nobody resets the password and calls it done.",
  objective: "Write the containment note: what goes first and why, what follows, and what you check afterwards.",
  artifacts: [{ id: "aitm", title: "Sign-in pair and context", format: "mono", body: AITM }],
  steps: [
    {
      kind: "report", id: "note", xp: 25,
      prompt: "**Write the ticket note in three parts.**\n1. First: the action that ends the attacker's current access, and why a password reset alone does not.\n2. Then: what you do to the credentials and the sign-in methods.\n3. After: what you check for anything the attacker left behind.",
      slots: [
        {
          id: "first", label: "1. First, and why", maxWords: 60, placeholder: "Revoke ... because ...",
          checks: [
            { label: "Ends the stolen session: revoke sessions or tokens, or block sign-in", anyOf: ["revoke", "re:block (sign-?in|the account)", "disable the account", "re:sign (her|the user) out", "invalidate"] },
            { label: "Says why: the attacker holds a token that a password reset does not end", anyOf: ["token", "cookie", "session"] },
          ],
          forbidden: [{ pattern: "re:^\\s*reset (the |her )?password\\.?\\s*$", say: "A reset alone leaves the stolen session token working: the attacker is already past the password and MFA." }],
        },
        {
          id: "then", label: "2. Then", maxWords: 60, placeholder: "Reset ...",
          checks: [
            { label: "Resets the password", anyOf: ["reset", "change the password", "new password"] },
            { label: "Reviews the MFA methods for one the attacker added", anyOf: ["mfa method", "authentication method", "re:mfa (device|registration)", "authenticator"] },
          ],
        },
        {
          id: "after", label: "3. After: what you check", maxWords: 60, placeholder: "Check ...",
          checks: [
            { label: "The inbox rule the attacker created", anyOf: ["inbox rule", "mail rule", "rule named", "forwarding"] },
            { label: "Block the attacker's address or the phishing site", anyOf: ["198.51.100.212", "203.0.113.140", "re:block the (ip|address)", "re:block .*(ip|address|domain|url|site)"] },
          ],
        },
      ],
      hint: "The attacker never needed the password after 10:41: they hold the token. What ends a token?",
      where: "Same UniqueTokenIdentifier from two countries two minutes apart; the second sign-in is singleFactor because it replayed the token. Revoke first, then reset and review MFA methods, then the inbox rule and the two addresses.",
      worked: "1. **Revoke all of j.amari's sessions and refresh tokens** (Revoke sessions in Entra ID, or block sign-in until the reset is done): the attacker holds a stolen session token, which a password reset alone does not end. 2. **Reset her password** and **review her MFA methods** for one the attacker registered. 3. **Remove the inbox rule \".\"**, check what was read and forwarded, and **block 198.51.100.212 and 203.0.113.140** (the relay).",
      debrief: "Reading 5's order, written as a ticket: end the stolen session first, then change the secret, then look for what the attacker left. The same token id on both rows is the proof of replay, and the second row's singleFactorAuthentication is why: the token already carried the MFA claim. Microsoft documents this order for token theft; a note that says only \"password reset\" leaves the door open.",
      solution: { slots: {
        first: "Revoke all sessions and refresh tokens for j.amari now, because the attacker holds a stolen session token and a password reset alone does not end it.",
        then: "Reset her password and review her MFA methods for any authenticator the attacker added.",
        after: "Remove the inbox rule named . and block 198.51.100.212 and the relay 203.0.113.140.",
      } },
    },
  ],
};
