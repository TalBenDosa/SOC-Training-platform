/**
 * vishing-helpdesk-social-engineering, wave 2 signature: audit Thursday's three help-desk resets at
 * Brindle Mutual Insurance against the verification standard, tie the one that broke it to the Entra
 * audit and sign-in records, and write the note to the service desk lead. Applies vish-r4 (post-call
 * fingerprints), vish-r5 (the discriminator) and vish-r7 (hardening the help desk).
 *
 * The tickets are ServiceNow incident records with the agents' work notes. The Entra rows are the
 * SOC's Sentinel projections of AuditLogs and SigninLogs (operation names and result codes as Entra
 * writes them: 50079 is "user must enroll for multifactor authentication").
 */
import type { MissionTask } from "../types";

const POLICY = [
  "Brindle Mutual service desk standard SD-07, identity verification (rev. 4, March 2026)",
  "",
  "1. Before any password reset or change to a user's MFA methods, end the inbound call and call the",
  "   user back on the mobile number held in Workday. Never use a number the caller gives.",
  "2. Accounts with a directory admin role also need their manager's confirmation by Teams call or in",
  "   person, recorded in the ticket with the time.",
  "3. Knowledge questions (employee ID, manager's name, office, date of birth) never verify on their own.",
  "4. Record in the work notes the number you called and where it came from.",
  "5. A user who lost every MFA method gets a one-hour Temporary Access Pass, not a deletion of methods.",
].join("\n");

const TICKETS = [
  "ServiceNow, Incident, category Access > Password reset, Thursday 19 Nov 2026 (times UTC)",
  "",
  "INC0091466  opened 08:47  caller Priya Nandakumar (p.nandakumar), Underwriting  agent d.nakamura",
  "  work notes: Locked out after a week off. Ended call, called back Workday mobile ending 3318,",
  "  answered by Priya, confirmed. Reset password, change forced at next sign-in. Resolved 08:56.",
  "",
  "INC0091471  opened 11:02  caller Tomas Reyes (t.reyes), IT Messaging, role Exchange Administrator",
  "  agent l.fischer",
  "  work notes: New phone from the device upgrade. Called back Workday mobile ending 7702, answered.",
  "  Admin account: manager Katrin Brandt confirmed on a Teams call at 11:09. Removed the old",
  "  Authenticator, issued a Temporary Access Pass (1 hour, one use). Resolved 11:14.",
  "",
  "INC0091478  opened 16:26  caller Hanna Lindqvist (h.lindqvist), Claims Payments  agent d.nakamura",
  "  work notes: Caller on leave abroad, phone stolen, cannot get MFA. Verified employee ID 40718,",
  "  manager (S. Ito) and office (Leeds). Caller asked for a callback on her travel number",
  "  +44 7700 900481; called back, she answered. Reset password and deleted her MFA methods so she",
  "  can set up again. Resolved 16:33.",
].join("\n");

const AUDIT = [
  "AuditLogs | project TimeGenerated, OperationName, Initiator, Target, Result, Detail",
  "",
  "08:52:31  Reset password (by admin)        d.nakamura@brindlemutual.example  p.nandakumar@brindlemutual.example  success",
  "09:01:12  Change password (self-service)   p.nandakumar@brindlemutual.example  p.nandakumar@brindlemutual.example  success",
  "11:11:05  Admin deleted security info      l.fischer@brindlemutual.example   t.reyes@brindlemutual.example       success  Microsoft Authenticator",
  "11:11:47  Admin registered security info   l.fischer@brindlemutual.example   t.reyes@brindlemutual.example       success  Temporary Access Pass",
  "11:16:20  User registered security info    t.reyes@brindlemutual.example     t.reyes@brindlemutual.example       success  Microsoft Authenticator (notification and code)",
  "16:31:08  Reset password (by admin)        d.nakamura@brindlemutual.example  h.lindqvist@brindlemutual.example   success",
  "16:31:40  Admin deleted security info      d.nakamura@brindlemutual.example  h.lindqvist@brindlemutual.example   success  Phone (mobile), Microsoft Authenticator",
  "16:38:02  User registered security info    h.lindqvist@brindlemutual.example h.lindqvist@brindlemutual.example   success  Microsoft Authenticator (notification and code)",
].join("\n");

const SIGNIN = [
  "SigninLogs | project TimeGenerated, User, IPAddress, Location, DeviceTrust, AppDisplayName, ResultType",
  "",
  "09:00:44  p.nandakumar  198.51.100.20   Leeds, GB      Hybrid joined  Microsoft Office          0",
  "11:15:58  t.reyes       198.51.100.20   Leeds, GB      Hybrid joined  My Signins                0",
  "16:36:51  h.lindqvist   203.0.113.88    Rotterdam, NL  (none)         OfficeHome                50079",
  "16:38:30  h.lindqvist   203.0.113.88    Rotterdam, NL  (none)         OfficeHome                0",
  "16:41:12  h.lindqvist   203.0.113.88    Rotterdam, NL  (none)         Office 365 Exchange Online 0",
  "",
  "Brindle's office egress is 198.51.100.20. h.lindqvist's last 30 days: Leeds and Harrogate only.",
].join("\n");

const HOW = [
  "Knowledge questions, then a callback to a number the caller supplied",
  "No callback was made at all",
  "The manager's confirmation for an admin account is missing",
  "The reset was done before the ticket was opened",
];

const METHOD = [
  "Microsoft Authenticator (notification and code)",
  "Temporary Access Pass",
  "Phone (mobile)",
  "FIDO2 security key",
];

export const VISH_AUDIT: MissionTask = {
  type: "mission",
  id: "vish-mx1",
  heading: "Audit Thursday's Resets",
  mentor: "Marek Oduya, Identity Response Lead, Brindle Mutual Insurance",
  story: "Marek has pulled every password reset the service desk closed on Thursday, the verification standard the desk signed up to, and the Entra records around each one. \"Hanna was on leave with no signal and never rang anyone. One of these tickets says Resolved and should never have been. Find it against the standard, not against your gut, then show me what the caller did with it.\"",
  objective: "Check each reset ticket against SD-07, tie the one that broke it to the audit and sign-in records, then write the note to the service desk lead.",
  artifacts: [
    { id: "policy", title: "Service desk standard SD-07", format: "mono", body: POLICY },
    { id: "tickets", title: "ServiceNow reset tickets, Thursday", format: "mono", body: TICKETS },
    { id: "audit", title: "Entra AuditLogs, Thursday", format: "mono", body: AUDIT },
    { id: "signin", title: "Entra SigninLogs, after each reset", format: "mono", body: SIGNIN },
  ],
  steps: [
    {
      kind: "fields",
      id: "audit",
      xp: 35,
      prompt: "1. Read each ticket's work notes against the five rules of SD-07.\n2. Name the ticket that broke the standard and how.\n3. Follow that account into the audit log and the sign-in log: the method registered after the reset, and the first sign-in that succeeded.",
      artifactIds: ["policy", "tickets", "audit", "signin"],
      fields: [
        {
          id: "ticket", label: "Ticket that broke SD-07", format: "text", accept: ["INC0091478"],
          coach: "Check each callback: whose number was called, and where did it come from?",
          traps: [{ value: "INC0091471", say: "An admin account and a new device afterwards, but the callback went to the Workday number and the manager's confirmation is recorded with a time. That is SD-07 followed to the letter." }],
        },
        {
          id: "how", label: "How it broke the standard", format: "choice", options: HOW, accept: [HOW[0]],
          coach: "Rules 1 and 3. A callback is only out of band if the number comes from Workday.",
          traps: [{ value: HOW[1], say: "A callback was made, to the number the caller gave. That is why it proved nothing: the caller answered her own callback." }],
        },
        {
          id: "method", label: "MFA method registered on that account after the reset", format: "choice", options: METHOD, accept: [METHOD[0]],
          coach: "The User registered security info row for that account.",
          traps: [{ value: METHOD[1], say: "The Temporary Access Pass was issued to t.reyes in the compliant ticket." }],
        },
        {
          id: "first", label: "First successful sign-in after the reset (UTC)", format: "utc", placeholder: "hh:mm:ss", accept: ["16:38"], tolerance: 0,
          coach: "ResultType 0 is success. Read what the attempt before it was stopped for.",
          traps: [{ value: "16:36", say: "16:36:51 ended with 50079: the account had no MFA method left, so Entra sent the caller to register one. The first success came after the registration." }],
        },
        {
          id: "ip", label: "Address of that sign-in", format: "ip", accept: ["203.0.113.88"],
          coach: "The IPAddress column of the successful row.",
          traps: [{ value: "198.51.100.20", say: "198.51.100.20 is Brindle's office egress, used by the two compliant resets." }],
        },
      ],
      hint: "Rule 1 decides it: the number must come from Workday. Then the account's rows in time order: reset, methods deleted, sign-in stopped for enrollment, method registered, sign-in succeeds.",
      where: "The work notes of each ticket, the Target column of the audit log, and the ResultType column of the sign-in log.",
      worked: "**INC0091478** (Hanna Lindqvist) broke SD-07: **knowledge questions, then a callback to a number the caller supplied**, followed by a deletion of every MFA method instead of a Temporary Access Pass. The caller registered **Microsoft Authenticator** at 16:38:02 and signed in at **16:38:30** from **203.0.113.88** in Rotterdam, on an unmanaged device, then opened Exchange Online at 16:41. INC0091471 looks riskier (an admin account and a new device) but followed every rule.",
      debrief: "The verdict came from the ticket, not from the logs: the same audit rows appear in a legitimate reset. The logs then show what the caller did with the opening: the deleted methods let them register their own Authenticator, which survives the next password reset unless someone removes it.",
    },
    {
      kind: "report",
      id: "note",
      xp: 30,
      prompt: "Write the note to the service desk lead. One slot per part; the checklist reads for facts, not length.",
      slots: [
        {
          id: "failed", label: "What failed", maxWords: 60, placeholder: "The ticket, the agent's steps, the rule it broke.",
          checks: [
            { label: "the ticket or account (INC0091478, h.lindqvist)", anyOf: ["inc0091478", "lindqvist", "hanna"] },
            { label: "the callback went to a number the caller gave", anyOf: ["caller gave", "caller supplied", "caller-supplied", "caller provided", "travel number", "number given", "her own number", "not the workday", "not from workday"] },
            { label: "knowledge questions do not verify", anyOf: ["knowledge", "employee id", "kba", "manager's name", "manager name"] },
          ],
        },
        {
          id: "contain", label: "The account now", maxWords: 60, placeholder: "What to remove, revoke and redo, and how.",
          checks: [
            { label: "revoke the sessions", anyOf: ["revoke", "sign out", "sign-out", "session"] },
            { label: "remove the Authenticator registered at 16:38", anyOf: ["authenticator", "registered method", "security info", "mfa method"] },
            { label: "re-verify Hanna through Workday or in person before restoring access", anyOf: ["workday", "number on file", "in person", "badge", "manager"] },
          ],
          forbidden: [{ pattern: "re:\\breset (the )?password (again )?(only|alone|is enough)", say: "A new password alone leaves the caller's Authenticator on the account. Remove the method and revoke the sessions." }],
        },
        {
          id: "fix", label: "Control fix", maxWords: 60, placeholder: "What changes at the desk so the next call fails.",
          checks: [
            { label: "callback only to the Workday number, recorded in the ticket", anyOf: ["workday", "on file", "number source", "record the number"] },
            { label: "a Temporary Access Pass instead of deleting methods, or a second approver", anyOf: ["temporary access pass", "tap", "second approver", "two-person", "two person", "manager confirmation"] },
          ],
        },
      ],
      hint: "Failed: the rule and the step. Now: the caller still holds a method and a session. Fix: what the desk does differently tomorrow.",
      where: "SD-07 rules 1, 3 and 5, the 16:31 to 16:41 rows, and the reading on hardening the help desk.",
      worked: "Failed: INC0091478 (h.lindqvist) was verified with knowledge questions and a callback to the travel number the caller gave, not the Workday number; then every MFA method was deleted. Now: revoke Hanna's sessions, remove the Authenticator registered at 16:38 from 203.0.113.88, block sign-in until Hanna is re-verified in person or on her Workday number, then reset again. Fix: callbacks only to the Workday number, with the number's source recorded in the ticket; lost methods get a Temporary Access Pass, never a deletion; a second approver for any MFA removal.",
      debrief: "A note like this turns one bad ticket into a control change. The desk did not fail for lack of a procedure; it failed at the one step a prepared caller can steer: where the callback number came from.",
      solution: {
        slots: {
          failed: "INC0091478 for h.lindqvist: knowledge questions and a callback to the travel number the caller gave, not the Workday number.",
          contain: "Revoke her sessions, remove the Authenticator registered at 16:38 and re-verify Hanna in person or on her Workday number before a new reset.",
          fix: "Callbacks only to the Workday number, with the source recorded in the ticket; a Temporary Access Pass instead of deleting methods, and a second approver for MFA removal.",
        },
      },
    },
  ],
};
