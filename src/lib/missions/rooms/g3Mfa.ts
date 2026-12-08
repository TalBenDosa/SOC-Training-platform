/**
 * mfa-session-token-attacks (room review wave 2), signature: find the replayed session.
 * The learner hunts the day's interactive and non-interactive Entra sign-ins for session ids used
 * from two networks (the replay signal from la1, now across the tenant), separates the VPN user who
 * simply signed in again, and scopes what the replayed token reached for the new victim.
 */
import type { MissionTask } from "../types";

const SIGNINS = [
  "union SigninLogs, AADNonInteractiveUserSignInLogs",
  "| where TimeGenerated between (datetime(2026-08-03 08:00) .. datetime(2026-08-03 16:00)) and ResultType == 0",
  "| project TimeGenerated, Type, UserPrincipalName, SessionId, IPAddress, AutonomousSystemNumber, DeviceId = tostring(DeviceDetail.deviceId), AppDisplayName",
  "| sort by UserPrincipalName asc, TimeGenerated asc",
  "",
  "TimeGenerated          Type                             UserPrincipalName              SessionId                              IPAddress       ASN    DeviceId   AppDisplayName",
  "2026-08-03T14:41:02Z   SigninLogs                       d.okafor@castellanrisk.example 3d8a6f21-0c47-4e91-b3d0-7f2e9a541c86   198.51.100.24   7922   5f1c0a7e   Microsoft Office",
  "2026-08-03T14:52:17Z   AADNonInteractiveUserSignInLogs  d.okafor@castellanrisk.example 3d8a6f21-0c47-4e91-b3d0-7f2e9a541c86   203.0.113.203   64511             Microsoft Office",
  "2026-08-03T08:10:44Z   SigninLogs                       j.halloran@castellanrisk.example 1e07b9d2-5a63-4c1f-9e84-30c2d6f7a915 198.51.100.24   7922   a2d94e10   Microsoft Teams",
  "2026-08-03T09:10:51Z   AADNonInteractiveUserSignInLogs  j.halloran@castellanrisk.example 1e07b9d2-5a63-4c1f-9e84-30c2d6f7a915 198.51.100.24   7922   a2d94e10   Microsoft Teams",
  "2026-08-03T12:30:09Z   SigninLogs                       j.halloran@castellanrisk.example 6c4f18a0-93be-47d2-b1e5-8a0f27c9d346 198.51.100.180  64496  a2d94e10   Microsoft Teams",
  "2026-08-03T13:30:15Z   AADNonInteractiveUserSignInLogs  j.halloran@castellanrisk.example 6c4f18a0-93be-47d2-b1e5-8a0f27c9d346 198.51.100.180  64496  a2d94e10   Microsoft Teams",
  "2026-08-03T13:05:37Z   SigninLogs                       m.ventura@castellanrisk.example 9b2e44c0-7d18-4f5a-a6c3-e1d05b98f274  198.51.100.24   7922   c71e3b58   Microsoft Office",
  "2026-08-03T13:58:40Z   AADNonInteractiveUserSignInLogs  m.ventura@castellanrisk.example 9b2e44c0-7d18-4f5a-a6c3-e1d05b98f274  203.0.113.203   64511             Microsoft Office",
  "2026-08-03T14:20:12Z   AADNonInteractiveUserSignInLogs  m.ventura@castellanrisk.example 9b2e44c0-7d18-4f5a-a6c3-e1d05b98f274  203.0.113.203   64511             Microsoft Office",
  "2026-08-03T14:05:22Z   AADNonInteractiveUserSignInLogs  m.ventura@castellanrisk.example 9b2e44c0-7d18-4f5a-a6c3-e1d05b98f274  198.51.100.24   7922   c71e3b58   Microsoft Office",
  "2026-08-03T09:14:03Z   SigninLogs                       r.aldana@castellanrisk.example 4a90d3e7-2b51-48c6-9f0e-d7c1a85e3b62  198.51.100.24   7922   0b6f2d91   Microsoft Office",
  "2026-08-03T10:14:11Z   AADNonInteractiveUserSignInLogs  r.aldana@castellanrisk.example 4a90d3e7-2b51-48c6-9f0e-d7c1a85e3b62  198.51.100.24   7922   0b6f2d91   Microsoft Office",
].join("\n");

const NETWORKS = [
  "Castellan Risk Partners network notes",
  "198.51.100.24    ASN 7922    Chicago office internet",
  "198.51.100.180   ASN 64496   Castellan corporate VPN egress (staff working remotely connect through it)",
  "Anything else is not Castellan's.",
].join("\n");

const OFFICE = [
  "OfficeActivity | where UserId == \"m.ventura@castellanrisk.example\" and ClientIP == \"203.0.113.203\" | project TimeGenerated, Operation, OfficeWorkload, ObjectId",
  "",
  "TimeGenerated          Operation          OfficeWorkload  ObjectId",
  "2026-08-03T14:01:19Z   MailItemsAccessed  Exchange        m.ventura@castellanrisk.example (Inbox, 214 items)",
  "2026-08-03T14:09:47Z   FileDownloaded     SharePoint      https://castellanrisk.sharepoint.example/sites/Claims/Shared Documents/Claims-Reserve-2026Q3.xlsx",
  "2026-08-03T14:21:03Z   FileAccessed       SharePoint      https://castellanrisk.sharepoint.example/sites/Claims/Shared Documents/Broker-Contacts.xlsx",
].join("\n");

export const MFAST_MX1: MissionTask = {
  type: "mission",
  id: "mfast-mx1",
  heading: "Find the Replayed Session",
  story: "d.okafor's replay was not the only phish that morning: the AiTM page was sent to the whole underwriting team. Your lead wants every account whose session was replayed today, and the scope for any new one. You ran the day's sign-ins, interactive and non-interactive together.",
  objective: "Find each SessionId used from two networks, separate a user who simply signed in again, and scope what the replay reached.",
  artifacts: [
    { id: "signins", title: "Interactive and non-interactive sign-ins, 08:00 to 16:00 UTC", format: "mono", body: SIGNINS },
    { id: "networks", title: "Castellan's own networks", format: "mono", body: NETWORKS },
    { id: "office", title: "What the replaying address did as m.ventura", format: "mono", body: OFFICE },
  ],
  steps: [
    {
      kind: "fields",
      id: "hunt",
      prompt: [
        "1. For each user, group the rows by SessionId.",
        "2. A replay is ONE SessionId used from two networks (two ASNs), the second without the device id.",
        "3. A new SessionId from another network is a new sign-in, not a replay: check whose network it is.",
        "4. Type the account, besides the one you already have, whose session was replayed, and the address that replayed it.",
      ].join("\n"),
      artifactIds: ["signins", "networks"],
      fields: [
        { id: "user", label: "The other account whose session was replayed (the name before the @)", format: "account",
          accept: ["m.ventura", "m.ventura@castellanrisk.example"],
          coach: "Look for a SessionId that appears with two different AutonomousSystemNumber values, on an account other than the one from the log analysis.",
          traps: [
            { value: "j.halloran", say: "j.halloran's second network is the corporate VPN, and it came with a NEW SessionId from a fresh interactive sign-in on the same device. That is a person reconnecting, not a stolen session." },
            { value: "d.okafor", say: "That is the replay you already investigated. One more account shows the same pattern." },
          ] },
        { id: "sid", label: "SessionId replayed for that account", format: "text", accept: ["9b2e44c0-7d18-4f5a-a6c3-e1d05b98f274", "re:^\\s*9b2e44c0"], coach: "The SessionId that appears on both networks for that account." },
      ],
      xp: 30,
      hint: "Correlate by SessionId, not by user or by location.",
      where: "The SessionId, ASN and DeviceId columns, user by user.",
      worked: "d.okafor (3d8a6f21-...) and m.ventura (9b2e44c0-...): each session starts on the Chicago office network (ASN 7922) with a device id and is then used from 203.0.113.203 (ASN 64511) with none. j.halloran moved to the corporate VPN (ASN 64496) with a new interactive sign-in and a new SessionId on his own device: normal.",
      debrief: "The SessionId is the thread: one interactive sign-in creates it, everything that session does carries it. Seen from a second network, it is one artifact used twice. A VPN changes the network but starts a new session, which is why location alone misleads.",
    },
    {
      kind: "fields",
      id: "scope",
      prompt: [
        "1. For m.ventura, find when the replay started.",
        "2. Read what the replaying address did with her session, and name the file it downloaded.",
        "3. Pick the containment for her account.",
      ].join("\n"),
      artifactIds: ["signins", "office"],
      fields: [
        { id: "first", label: "First replay of m.ventura's session (UTC)", format: "utc", accept: ["2026-08-03T13:58:40Z"], tolerance: 0, coach: "Her first row from 203.0.113.203." },
        { id: "file", label: "File downloaded with the replayed session", format: "text", accept: ["Claims-Reserve-2026Q3.xlsx"], coach: "FileDownloaded, not FileAccessed.",
          traps: [{ value: "Broker-Contacts.xlsx", say: "Broker-Contacts.xlsx was opened (FileAccessed). The download was the claims reserve workbook." }] },
        { id: "contain", label: "Containment", format: "choice",
          options: [
            "Revoke her sign-in sessions and reset her password, then check for new sign-ins from 203.0.113.203",
            "Reset her password and close the case",
            "Block 203.0.113.203 at the office firewall",
            "Require MFA again at her next sign-in",
          ],
          accept: ["Revoke her sign-in sessions and reset her password, then check for new sign-ins from 203.0.113.203"],
          coach: "The attacker holds her session, not just her password. What ends a session that already passed MFA?",
          traps: [
            { value: "Reset her password and close the case", say: "The stolen session already satisfied MFA. Revoke the sessions as well, and check that the address stops appearing before closing." },
            { value: "Block 203.0.113.203 at the office firewall", say: "The attacker never touches the office network: the replay goes straight to Microsoft's cloud from their own address." },
            { value: "Require MFA again at her next sign-in", say: "The replayed token already carries a completed MFA claim. Prompting again does nothing until the session is revoked." },
          ] },
      ],
      xp: 30,
      hint: "Start time, what was touched, what ends it.",
      where: "The replayed account's rows from the replay address; the OfficeActivity rows; the reading on detecting session replay.",
      worked: "First replay 13:58:40 UTC. With her session the address read 214 inbox items, downloaded Claims-Reserve-2026Q3.xlsx and opened Broker-Contacts.xlsx. Contain: revoke her sign-in sessions and reset her password, then watch for 203.0.113.203 on any account.",
      debrief: "Scope comes from the second log: sign-ins say the session was stolen, OfficeActivity says what it reached. Revoking sessions plus a reset is the pair that actually ends an AiTM replay.",
    },
  ],
};
