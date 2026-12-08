/**
 * Room "okta-identity-fundamentals": walk an Okta System Log export from the burst to the intruder's
 * session and what it changed, then contain in Okta's order.
 *
 *   oktaf-mx1  the account that got in, its externalSessionId, the app and group the session
 *              reached, the session start                                                (fields)
 *              containment: the first action, and the one that waits for the app owner  (fields)
 *
 * The export is Okta System Log JSON (one event per line, fields trimmed to the ones used). A
 * workstation version with jq needs a machine image in src/lib/missions/machines/registry.ts
 * (shared file). Answers are server-side.
 */
import type { MissionTask } from "../types";

const D = "quaysidecapital.example";
const S_BAD = "102vXq7TfR2kWm9LpN4cA8e";
const S_OFFICE = "102hZt3MbK8wQe5RsJ1uY6d";
const ASN = `"securityContext":{"asNumber":64512,"asOrg":"Driftline Hosting","isProxy":false}`;
const OFFICE = `"securityContext":{"asNumber":64496,"asOrg":"Quayside Capital Ltd","isProxy":false}`;

const ev = (t: string, type: string, actor: string, ip: string, sc: string, result: string, reason: string | null, extra = "") =>
  `{"published":"2026-11-26T${t}Z","eventType":"${type}","actor":{"alternateId":"${actor}"},"client":{"ipAddress":"${ip}"},${sc},"outcome":{"result":"${result}","reason":${reason ? `"${reason}"` : "null"}}${extra}}`;

const sess = (id: string) => `,"authenticationContext":{"externalSessionId":"${id}"}`;

const LOG = [
  "okta-systemlog-2026-11-26.json (Okta System Log export, 01:00 to 09:00 UTC, fields trimmed)",
  ev("02:31:04.118", "user.session.start", `a.brandt@${D}`, "203.0.113.214", ASN, "FAILURE", "INVALID_CREDENTIALS"),
  ev("02:31:06.902", "user.session.start", `b.osei@${D}`, "203.0.113.214", ASN, "FAILURE", "INVALID_CREDENTIALS"),
  "... 140 more user.session.start FAILURE INVALID_CREDENTIALS from 203.0.113.214, one per account, until 02:37:52 ...",
  ev("02:34:41.330", "policy.evaluate_sign_on", `r.chao@${D}`, "203.0.113.214", ASN, "CHALLENGE", null),
  ev("02:34:58.004", "user.mfa.okta_verify.deny_push", `r.chao@${D}`, "203.0.113.214", ASN, "FAILURE", "User rejected Okta push verify"),
  ev("02:36:12.771", "policy.evaluate_sign_on", `l.moreau@${D}`, "203.0.113.214", ASN, "CHALLENGE", null),
  ev("02:36:40.215", "user.mfa.okta_verify.deny_push", `l.moreau@${D}`, "203.0.113.214", ASN, "FAILURE", "User rejected Okta push verify"),
  ev("02:38:03.660", "user.mfa.okta_verify.deny_push", `l.moreau@${D}`, "203.0.113.214", ASN, "FAILURE", "User rejected Okta push verify"),
  ev("02:39:21.448", "user.mfa.okta_verify.deny_push", `l.moreau@${D}`, "203.0.113.214", ASN, "FAILURE", "User rejected Okta push verify"),
  ev("02:40:55.902", "user.authentication.auth_via_mfa", `l.moreau@${D}`, "203.0.113.214", ASN, "SUCCESS", null, sess(S_BAD)),
  ev("02:41:07.316", "user.session.start", `l.moreau@${D}`, "203.0.113.214", ASN, "SUCCESS", null, sess(S_BAD)),
  ev("02:42:30.087", "user.authentication.sso", `l.moreau@${D}`, "203.0.113.214", ASN, "SUCCESS", null, sess(S_BAD) + `,"target":[{"type":"AppInstance","displayName":"Quayside Treasury Portal"}]`),
  ev("02:44:12.540", "group.user_membership.add", `l.moreau@${D}`, "203.0.113.214", ASN, "SUCCESS", null, sess(S_BAD) + `,"target":[{"type":"User","alternateId":"l.moreau@${D}"},{"type":"UserGroup","displayName":"Treasury-Payment-Approvers"}]`),
  ev("08:02:19.774", "user.session.start", `l.moreau@${D}`, "203.0.113.10", OFFICE, "SUCCESS", null, sess(S_OFFICE)),
  ev("08:02:44.120", "user.authentication.sso", `l.moreau@${D}`, "203.0.113.10", OFFICE, "SUCCESS", null, sess(S_OFFICE) + `,"target":[{"type":"AppInstance","displayName":"Slack"}]`),
].join("\n");

const FIRST = [
  "Clear l.moreau's Okta sessions and suspend the account",
  "Add Driftline Hosting's range to a blocked network zone",
  "Remove l.moreau from the group the session added",
  "Reset l.moreau's password",
];
const WAITS = [
  "Reviewing and reversing anything approved in the application the session opened",
  "Resetting l.moreau's Okta Verify enrollment",
  "Clearing l.moreau's sessions",
  "Blocking the hosting range in a network zone",
];

export const OKTA_MX1: MissionTask = {
  type: "mission",
  id: "oktaf-mx1",
  heading: "Follow the Session That Got In",
  mentor: "Ngaire Holm, IAM Security Analyst",
  story: "Quayside Capital's morning queue holds a password-spray detection on Okta. Ngaire exports the System Log for the night. \"A spray is noise until one account says yes. Find the yes, take its session ID, and follow everything that session touched.\"",
  objective: "Find the account that got in, its session, what that session reached and changed, then pick the containment order.",
  artifacts: [{ id: "syslog", title: "Okta System Log export (JSON)", format: "mono", body: LOG }],
  steps: [
    {
      kind: "fields", id: "session", xp: 45,
      prompt: "1. Find the account that passed MFA from the spraying address.\n2. Copy the externalSessionId of that session.\n3. Follow the session: the application it opened and the group it changed.\n4. Give the UTC time the session started.",
      artifactIds: ["syslog"],
      fields: [
        {
          id: "account", label: "Account that got in", format: "email", accept: [`l.moreau@${D}`],
          coach: "outcome.result SUCCESS from the spray's client.ipAddress.",
          traps: [{ value: `r.chao@${D}`, say: "r.chao's password was right too (the policy challenged), but r.chao denied the push and no session followed." }],
        },
        {
          id: "sid", label: "Intruder's externalSessionId", format: "text", accept: [S_BAD],
          coach: "authenticationContext.externalSessionId on the session.start from the hosting address.",
          traps: [{ value: S_OFFICE, say: "That is l.moreau's own session at 08:02 from the Quayside office network." }],
        },
        {
          id: "app", label: "Application the session opened", format: "text", accept: ["Quayside Treasury Portal", "Treasury Portal"],
          coach: "user.authentication.sso with the same externalSessionId.",
          traps: [{ value: "Slack", say: "Slack was opened in the 08:02 office session, a different externalSessionId." }],
        },
        {
          id: "group", label: "Group the session added the account to", format: "text", accept: ["Treasury-Payment-Approvers"],
          coach: "group.user_membership.add, the UserGroup target.",
        },
        {
          id: "start", label: "Session start (UTC)", format: "utc", placeholder: "yyyy-mm-dd hh:mm", accept: ["2026-11-26 02:41"], tolerance: 0,
          coach: "user.session.start SUCCESS with the intruder's externalSessionId.",
          traps: [{ value: "2026-11-26 02:40", say: "02:40:55 is the MFA success. The session starts a few seconds later, at 02:41:07." }],
        },
      ],
      hint: "Okta ties every event of one sign-in together with authenticationContext.externalSessionId. Find the success, then filter on that ID.",
      where: "The SUCCESS events from the hosting address; the externalSessionId on them; the target array of the events that share it.",
      worked: "Three denied pushes, then **l.moreau@quaysidecapital.example** approved the fourth at 02:40:55 (push fatigue). Session **102vXq7TfR2kWm9LpN4cA8e** started at **2026-11-26 02:41** from Driftline Hosting, opened **Quayside Treasury Portal** at 02:42:30 and added l.moreau to **Treasury-Payment-Approvers** at 02:44:12. The 08:02 session from the office is the real l.moreau. r.chao's password was also right, but the push was denied: reset that password too.",
      debrief: "In Entra you pivot on a correlation or session ID in KQL; in Okta the externalSessionId does the same job across sign-on, SSO and admin events. The group add matters most: it gives the account payment approval rights that outlast the session.",
    },
    {
      kind: "fields", id: "contain", xp: 30,
      prompt: "1. Choose the first containment action.\n2. Choose the action that waits for the application owner.",
      artifactIds: ["syslog"],
      fields: [
        {
          id: "first", label: "First action", format: "choice", options: FIRST, accept: [FIRST[0]],
          coach: "What stops the intruder right now, from any address?",
          traps: [
            { value: FIRST[1], say: "A network zone stops the next sign-in from that range, but the live session keeps working, and the attacker can move to another range." },
            { value: FIRST[3], say: "A new password does not end a session that already exists. Clear the sessions first." },
          ],
        },
        {
          id: "waits", label: "Waits for the application owner", format: "choice", options: WAITS, accept: [WAITS[0]],
          coach: "Which one happens inside the application, not in Okta?",
        },
      ],
      hint: "Okta actions you can take now; actions inside an application need the people who own it.",
      where: "The SSO event and the group add tell you what the intruder could do, and where.",
      worked: "First **clear the sessions and suspend** l.moreau (kills 102vXq7...). Then reset the password and Okta Verify enrollment, remove the account from Treasury-Payment-Approvers, and add the hosting range to a blocked network zone. **Reviewing approvals in the Treasury Portal** needs its owner: Okta cannot see what was approved there.",
      debrief: "Push fatigue means the second factor was handed over, so a factor reset is part of eradication, and a number-matching or FIDO2 policy is the lessons-learned item for the Treasury group.",
    },
  ],
};
