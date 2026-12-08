/**
 * identity-containment (room review wave 2).
 *  - IRIDC_CC1: the action log check before the service-account reset verdict (iridc-ac1).
 *  - IRIDC_MX1 (signature): the open-doors register for Saskia's identity. From the verification
 *    pull at 11:30, mark which access paths are still open, prove one with its record, pick the
 *    action that closes it, and say when the last one closes by itself.
 */
import type { MissionTask } from "../types";
import { changeCheck } from "./g3ChangeCheck";

export const IRIDC_CC1: MissionTask = changeCheck({
  id: "iridc-cc1",
  heading: "Before the Verdict: Which Action Log Entry Covers the 10:41 Reset?",
  story: "10:41 UTC. The rule for service-account password resets fires on svc-qsbuild. Wendeline's action log authorizes containment steps one entry at a time, and two entries name svc-qsbuild. Before anyone closes the alert, match it to the entry that covers this executor and this minute.",
  alert: {
    title: "QS-DC02: Windows Security event 4724 (trimmed)",
    body: [
      "TimeCreated: 2026-11-18T10:41:12.3317204Z  Computer: QS-DC02.corp.quarrystone.example  EventID: 4724",
      "An attempt was made to reset an account's password.",
      "Subject:  SubjectUserName: adm.cbrodrick  SubjectDomainName: QUARRYSTONE  SubjectLogonId: 0x5f3a21c",
      "Target:   TargetUserName: svc-qsbuild  TargetDomainName: QUARRYSTONE",
    ].join("\n"),
  },
  calendar: {
    title: "Action log QS-IR-2026-011 (approved entries, times UTC)",
    body: [
      "Entry | Action                                                       | Executor (account)         | Window          | Approved",
      "A-07  | Disable sverhagen in AD, run a delta sync                    | Caspian (adm.cbrodrick)    | 10:30 to 10:35  | Wendeline 10:28",
      "A-08  | Reset sverhagen's password in AD twice                       | Caspian (adm.cbrodrick)    | 10:32 to 10:38  | Wendeline 10:28",
      "A-09  | Reset svc-qsbuild, update the signing service on QS-BLD01-03 | Caspian (adm.cbrodrick)    | 10:40 to 11:10  | Wendeline 10:36",
      "A-11  | Second reset of svc-qsbuild after the builds are verified    | Caspian (adm.cbrodrick)    | 11:30 to 11:45  | Wendeline 10:36",
      "A-12  | Remove the secret added to QS Release Notifier               | Ottilie (adm.oranft)       | 11:15 to 11:30  | Wendeline 10:50",
    ].join("\n"),
  },
  recordNoun: "action log entry",
  record: ["A-09", "A09"],
  coachRecord: "Two entries reset svc-qsbuild with the same executor. Which window holds 10:41?",
  nearMiss: {
    id: "A-11",
    reason: "Its window does not hold 10:41",
    say: "A-11 is the second reset of the same account by the same executor, but its window is 11:30 to 11:45. At 10:41 it had not started.",
  },
  otherTraps: [
    { value: "A-08", say: "A-08 resets Saskia's own account, sverhagen, not the service account." },
    { value: "A-07", say: "A-07 disables Saskia's account; the event is a password reset of svc-qsbuild." },
  ],
  reasonOptions: ["Its window does not hold 10:41", "It names a different executor", "It is for a different account", "Nothing, it covers the alert as well"],
  coachReason: "Same account, same executor. Compare the windows.",
  hint: "Account, executor, window: the entry must match all three.",
  where: "TargetUserName, SubjectUserName and TimeCreated in the event; the Action, Executor and Window columns.",
  worked: "A-09 covers it: TargetUserName svc-qsbuild, SubjectUserName adm.cbrodrick (Caspian), 10:41:12 inside 10:40 to 11:10. A-11 is the same reset by the same person, planned for 11:30 to 11:45, so it cannot cover a reset at 10:41.",
  debrief: "Planned double resets create twin entries. If this reset had landed at 11:20, neither window would hold it, and a reset of a build-signing account outside its window in the middle of an intrusion is an escalation, whoever's name is on it.",
});

const REGISTER = [
  "Open-doors register for s.verhagen (QS-IR-2026-011): every way the intruder could still act as or for Saskia",
  "P1  Refresh tokens and session cookies issued to her before the second revocation",
  "P2  Her password (known to the intruder)",
  "P3  Her AD account: new Kerberos TGTs",
  "P4  The Microsoft Authenticator registered from 203.0.113.58 at 08:57",
  "P5  The client secret added to QS Release Notifier at 09:20",
  "P6  svc-qsbuild's old password (it was in her mailbox)",
  "P7  The service ticket for the release share held by QS-LT-0412, still logged on and unattended",
].join("\n");

const EVIDENCE = [
  "Verification pull at 11:30 UTC, 18 November",
  "E1  Entra audit   10:33:50  Reset password (by admin)          target s.verhagen  initiatedBy adm.cbrodrick (synchronized from AD 4724 x2, 10:33 and 10:34)",
  "E2  Entra audit   10:36:12  Update StsRefreshTokenValidFrom Timestamp  target s.verhagen  initiatedBy adm.cbrodrick",
  "E3  QS-DC02 4768  10:52:17  TargetUserName sverhagen  Status 0x12  IpAddress ::ffff:10.40.31.117",
  "E4  Entra audit   10:48:30  Admin deleted security info        target s.verhagen  (Microsoft Authenticator, registered 08:57 from 203.0.113.58)",
  "E5  QS-DC02 4724  10:41:12  TargetUserName svc-qsbuild  SubjectUserName adm.cbrodrick (A-09); builds confirmed 10:58",
  "E6  AADServicePrincipalSignInLogs  11:12:40  ServicePrincipalName QS Release Notifier  IPAddress 203.0.113.58  ResultType 0",
  "    ResourceDisplayName Microsoft Graph  ClientCredentialType clientSecret  ServicePrincipalCredentialKeyId 5d0c2b9e-61f4-4a5e-8f27-c3e91d04ab18",
  "E7  Entra audit   (no Remove service principal credentials for QS Release Notifier yet; A-12 is planned 11:15 to 11:30)",
  "E8  AADNonInteractiveUserSignInLogs  11:02:09  s.verhagen  IPAddress 203.0.113.58  ResultType 50057 (user account is disabled)",
  "E9  QS-DC02 4769  09:30:04  TargetUserName sverhagen@CORP.QUARRYSTONE.EXAMPLE  ServiceName QS-FS01$  Status 0x0  IpAddress ::ffff:10.40.31.117",
  "    Default domain policy: maximum lifetime for service ticket 600 minutes.",
].join("\n");

export const IRIDC_MX1: MissionTask = {
  type: "mission",
  id: "iridc-mx1",
  heading: "The Open-Doors Register: Every Way the Intruder Still Holds Saskia",
  story: "11:30 UTC. Wendeline will not restore Saskia until every door in the register is proven shut. You have the register's seven paths and the verification pull. Mark what is still open, prove it, and say what closes it.",
  objective: "Mark the paths still open with the record that proves each, pick the action for the app secret, and say when the last open path closes on its own.",
  artifacts: [
    { id: "register", title: "Open-doors register", format: "mono", body: REGISTER },
    { id: "evidence", title: "Verification pull, 11:30", format: "mono", body: EVIDENCE },
  ],
  steps: [
    {
      kind: "fields",
      id: "doors",
      prompt: [
        "1. For each path P1 to P7, find the evidence row that shows it closed, or the row that shows it still works.",
        "2. A path is closed only when a record shows the action AND, where it exists, a refusal afterwards.",
        "3. Type the paths still open, and the evidence row that proves the app path is open.",
      ].join("\n"),
      artifactIds: ["register", "evidence"],
      fields: [
        { id: "open", label: "Paths still open (P numbers)", format: "set", item: "text", accept: ["P5", "P7"],
          coach: "Two paths do not depend on Saskia's password or her account being enabled.",
          traps: [
            { value: "P1", item: true, say: "P1 is shut: E2 revoked the sessions after the reset, and E8 shows 203.0.113.58 refused with 50057." },
            { value: "P4", item: true, say: "P4 is shut: E4 records Admin deleted security info for that Authenticator." },
            { value: "P3", item: true, say: "P3 is shut: E3 shows the domain refusing a new TGT with 0x12." },
            { value: "P6", item: true, say: "P6 is shut: E5 is the A-09 reset of svc-qsbuild." },
            { value: "P2", item: true, say: "P2 is shut: E1 records the password reset, synchronized from AD." },
          ] },
        { id: "proof", label: "Evidence row proving the app path is open", format: "text", accept: ["E6"],
          coach: "Which row shows something succeeding from the intruder's address after the containment steps?",
          traps: [{ value: "E7", say: "E7 shows the secret was not removed, which is a missing action. E6 is the proof that the door is actually in use: a successful sign-in with that secret from 203.0.113.58 at 11:12." }] },
      ],
      xp: 30,
      hint: "Disabling the user shuts everything that runs as the user. Look for what runs as something else, or was issued before.",
      where: "E6 and E7 for the app; E9 and the ticket lifetime for the laptop.",
      worked: "Open: P5, the QS Release Notifier secret (E6: a clientSecret sign-in from 203.0.113.58 at 11:12, ResultType 0, after Saskia was disabled; E7: the secret is not yet removed) and P7, the service ticket QS-LT-0412 obtained at 09:30 (E9), valid for 600 minutes on an unattended, logged-on laptop. Shut: P1 (E2, E8), P2 (E1), P3 (E3), P4 (E4), P6 (E5).",
      debrief: "Containing an identity is containing everything that can act for it. The user block and the revocation shut every path that runs as Saskia; the app's own credential and a ticket already in a laptop's memory are outside their reach.",
    },
    {
      kind: "fields",
      id: "close",
      prompt: [
        "1. Pick the action that shuts P5 now.",
        "2. Work out the latest time P7 shuts by itself if nobody touches the laptop.",
      ].join("\n"),
      artifactIds: ["evidence"],
      fields: [
        { id: "action", label: "Action for P5", format: "choice",
          options: [
            "Remove the secret from QS Release Notifier (or disable its service principal) and confirm error 7000215 afterwards",
            "Add QS Release Notifier to the Conditional Access policy that blocks Saskia",
            "Revoke Saskia's sessions a third time",
            "Reset Saskia's password again",
          ],
          accept: ["Remove the secret from QS Release Notifier (or disable its service principal) and confirm error 7000215 afterwards"],
          coach: "The app signs in with its own secret, not as Saskia.",
          traps: [
            { value: "Add QS Release Notifier to the Conditional Access policy that blocks Saskia", say: "Conditional Access policies scoped to users do not block calls by service principals." },
            { value: "Revoke Saskia's sessions a third time", say: "The app holds no session of Saskia's; it authenticates with its own client secret." },
          ] },
        { id: "p7", label: "Latest time P7 shuts by itself (UTC)", format: "utc", accept: ["2026-11-18T19:30:00Z"], tolerance: 1,
          coach: "The ticket was issued at E9's time; add the maximum service ticket lifetime." },
      ],
      xp: 20,
      hint: "Close the app with the app's credential; the ticket closes on its clock unless someone signs the laptop out.",
      where: "The register's P5 line, E6 and E7; E9 and the 600-minute lifetime.",
      worked: "P5: remove the client secret from QS Release Notifier (Remove service principal credentials), or disable the service principal, then confirm the next attempt fails with 7000215. P7: the ticket from 09:30:04 lasts up to 600 minutes, so until about 19:30; sign the laptop out or lock it away rather than wait.",
      debrief: "The register is the incident lead's restore gate: every row closed with its record, or an action and an owner against it. Restoring Saskia with P5 open would hand the intruder a working door with nothing in the user's logs.",
    },
  ],
};
