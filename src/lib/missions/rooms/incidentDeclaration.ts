/**
 * Room "incident-declaration-severity" (Pinecrest Credit Union): two practical missions.
 *
 *   irdecl-mx1  before the spray verdict: find the record that covers incident 2291 in the
 *               change calendar, with near misses on source, window and accounts        (fields)
 *   irdecl-mx2  declare INC0081734: category, impact, urgency, priority by the lookup, the
 *               start time from the sign-in log, and the declaration work note          (fields, report)
 */
import type { MissionTask } from "../types";
import { showArtifactsOnReports } from "./reportArtifacts";

const MENTOR = "Owen Castellane, SOC Analyst, Pinecrest Credit Union";

export const IRDECL_CHANGE_CHECK: MissionTask = {
  type: "mission",
  id: "irdecl-mx1",
  heading: "Before the Verdict: Does a Record Cover the Spray?",
  mentor: MENTOR,
  story: "07:09 UTC, Tuesday 18 November. Sentinel incident 2291 shows a password spray against online banking: source 203.0.113.9, 46 usernames between pt-001 and pt-050, activity 07:02:10 to 07:08:44, and one successful sign-in for pt-017. Pinecrest's exclusions say: do not declare when the activity matches an approved change or test, proven by a change number or an engagement letter. Owen opens the change calendar to see whether one does.",
  objective: "Name the record that covers the spray, if one does, after checking source, window and accounts.",
  artifacts: [
    {
      id: "cal", title: "Change calendar, online banking, week of 17 November (UTC)", format: "mono",
      body: [
        "number      | short_description                         | source range      | accounts           | window",
        "CHG0031869  | Online banking load test                  | 198.51.100.40/32  | lt-001 to lt-200   | 18 Nov 05:00 to 07:00",
        "CHG0031877  | Annual external penetration test          | 203.0.113.0/28    | pt-001 to pt-050   | 17 to 19 Nov, 06:00 to 10:00 daily",
        "CHG0031881  | Penetration test retest of findings       | 203.0.113.0/28    | pt-001 to pt-050   | 24 to 26 Nov, 06:00 to 10:00 daily",
        "CHG0031884  | Web application firewall rule update      | n/a               | n/a                | 18 Nov 22:00 to 23:00",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 15,
      prompt: "1. For each change, check the source range against 203.0.113.9, the window against 07:02 to 07:08 on 18 November, and the accounts against pt-001 to pt-050.\n2. Type the change that covers all three, or none.\n3. Answer whether 203.0.113.9 sits inside the covering range.",
      artifactIds: ["cal"],
      fields: [
        {
          id: "chg", label: "Covering record", format: "text", placeholder: "CHG number, or none", accept: ["CHG0031877"],
          coach: "Only one change matches the address, the date and the test profiles at once.",
          traps: [
            { value: "CHG0031869", say: "The load test ran from 198.51.100.40, ended at 07:00 and used lt- accounts. Source, window and accounts all miss." },
            { value: "CHG0031881", say: "Right range and right profiles, but the retest runs 24 to 26 November. On 18 November it does not exist yet." },
            { value: "none", say: "One change matches the range, the date and the accounts. Read the penetration test rows again, date by date." },
          ],
        },
        {
          id: "inrange", label: "Is 203.0.113.9 inside 203.0.113.0/28?", format: "choice",
          options: ["Yes: a /28 holds 203.0.113.0 to 203.0.113.15", "No: a /28 holds only 203.0.113.0 to 203.0.113.7", "No: a /28 holds a single address"],
          accept: ["Yes: a /28 holds 203.0.113.0 to 203.0.113.15"],
          coach: "A /28 leaves 4 bits for hosts: 16 addresses.",
        },
      ],
      hint: "Three checks per row: source, date and time, accounts. One miss and the row does not cover the alert.",
      where: "The incident's entities: 203.0.113.9, pt- usernames, 07:02 to 07:08 on 18 November.",
      worked: "CHG0031877 covers it: 203.0.113.9 is inside 203.0.113.0/28 (203.0.113.0 to .15), 18 November 07:02 is inside 06:00 to 10:00 on 17 to 19 November, and every username is a pt- test profile. The load test is another source and window; the retest is next week.",
      debrief: "An exclusion is a match on every condition, not on the topic. A pen test next week, or a load test from another address an hour earlier, looks like cover and is not. Name the covering record before you close, and write it in the closing comment.",
    },
  ],
};

const SCALE_IMPACT = ["1 - High", "2 - Medium", "3 - Low"];
const PRIORITY = ["1 - Critical", "2 - High", "3 - Moderate", "4 - Low", "5 - Planning"];

export const IRDECL_DECLARE: MissionTask = {
  type: "mission",
  id: "irdecl-mx2",
  heading: "Declare INC0081734: Score It and Write the Note",
  mentor: MENTOR,
  story: "08:40 UTC. Owen has taken INC0081734 from the service desk queue. Lena Hartwick approved one sign-in request she did not start, and a rule named with a single dot moves payments mail out of sight. The Exchange team confirms the rule is still running; nobody has yet seen proof that member data left. Owen now fills in the record as the declaration, on Pinecrest's scale.",
  objective: "Set category, impact, urgency, priority and the incident start time, then write the declaration work note.",
  artifacts: [
    {
      id: "signin", title: "Microsoft Entra ID sign-in logs, lena.hartwick@pinecrestcu.example (SigninLogs)", format: "mono",
      body: [
        "TimeGenerated        ResultType  ResultDescription                                  IPAddress      AppDisplayName       AuthenticationRequirement",
        "2026-11-18T07:58:12Z 500121      Authentication failed during strong authentication request.  198.51.100.61  Office 365 Exchange Online  multiFactorAuthentication",
        "2026-11-18T08:00:40Z 500121      Authentication failed during strong authentication request.  198.51.100.61  Office 365 Exchange Online  multiFactorAuthentication",
        "2026-11-18T08:02:47Z 0           (success)                                          198.51.100.61  Office 365 Exchange Online  multiFactorAuthentication",
        "2026-11-18T08:33:05Z 0           (success)                                          10.20.4.118    Microsoft Office     multiFactorAuthentication",
      ].join("\n"),
    },
    {
      id: "rule", title: "Exchange Online audit record (OfficeActivity)", format: "mono",
      body: [
        "TimeGenerated   2026-11-18T08:06:13Z",
        "Operation       New-InboxRule",
        "UserId          lena.hartwick@pinecrestcu.example",
        "ClientIP        198.51.100.61:50412",
        "Parameters      [{\"Name\":\"Name\",\"Value\":\".\"},{\"Name\":\"From\",\"Value\":\"payments@pinecrestcu.example\"},{\"Name\":\"MoveToFolder\",\"Value\":\"RSS Feeds\"},{\"Name\":\"StopProcessingRules\",\"Value\":\"True\"}]",
        "ResultStatus    True",
      ].join("\n"),
    },
    {
      id: "note", title: "Exchange team, 08:38 UTC", format: "text",
      body: "The dot rule is still active and still moving payment confirmations. We have not yet found any forwarding or download of those messages. Payment confirmations hold members' names and account numbers.",
    },
  ],
  steps: [
    {
      kind: "fields", id: "score", xp: 30,
      prompt: "1. Choose the category and set impact and urgency from Pinecrest's scale, using only what is known at 08:40.\n2. Set the priority the lookup gives for that pair.\n3. Type the incident start time: the first action the attacker took, from the logs (UTC, hh:mm).",
      artifactIds: ["signin", "rule", "note"],
      fields: [
        {
          id: "cat", label: "Category", format: "choice", options: ["security", "software", "inquiry / help", "network"], accept: ["security"],
          coach: "The service desk filed it as a user problem. What did Owen just decide it is?",
        },
        {
          id: "impact", label: "Impact", format: "choice", options: SCALE_IMPACT, accept: ["2 - Medium"],
          coach: "Member data is possibly exposed, not confirmed. No critical service is down and no core credential is involved.",
          traps: [
            { value: "1 - High", say: "Impact 1 needs confirmed exposure, a core credential or a lost critical service. The Exchange team has not found any data leaving yet: possible, not confirmed." },
            { value: "3 - Low", say: "Impact 3 means no sensitive data is exposed. The rule hides mail that carries members' names and account numbers, so exposure is possible." },
          ],
        },
        {
          id: "urgency", label: "Urgency", format: "choice", options: SCALE_IMPACT, accept: ["1 - High"],
          coach: "Is the attacker's work still happening right now?",
          traps: [{ value: "2 - Medium", say: "Urgency 2 means activity has stopped. The Exchange team says the rule is still moving mail now." }],
        },
        {
          id: "priority", label: "Priority", format: "choice", options: PRIORITY, accept: ["2 - High"],
          coach: "Priority is never typed by feel: read it from the lookup row for your impact and column for your urgency.",
          traps: [{ value: "1 - Critical", say: "1 - Critical needs impact 1 and urgency 1. With impact 2 and urgency 1 the lookup gives 2 - High." }],
        },
        {
          id: "start", label: "Incident start (UTC)", format: "utc", placeholder: "hh:mm", accept: ["07:58"], tolerance: 1,
          coach: "The start is the attacker's first action, not the time someone noticed. Which row is the first one Lena did not make?",
          traps: [
            { value: "08:15", say: "08:15 is when the service desk opened the ticket. The attacker was already active before that." },
            { value: "08:02", say: "08:02 is the first success. The attacker already had her password at 07:58, when the first approval request was sent." },
            { value: "08:06", say: "08:06 is the inbox rule, after the attacker was already in." },
          ],
        },
      ],
      hint: "Read the scale lines word by word: confirmed or possible, happening now or stopped.",
      where: "The Exchange team's note decides impact and urgency; the sign-in log gives the start.",
      worked: "Category security; impact 2 (member data possibly exposed); urgency 1 (the rule still runs); priority 2 - High from the lookup; start 07:58, the first sign-in attempt from 198.51.100.61 with Lena's password. 08:33 from 10.20.4.118 is Lena at her desk.",
      debrief: "A declaration records facts at a moment in time, so it scores what is known now and re-scores later. Priority is the lookup's output, so a wrong priority always means a wrong impact or urgency. The start time comes from the logs, not the ticket: it decides the search window and every clock that follows.",
    },
    {
      kind: "report", id: "note", xp: 20,
      prompt: "Write the declaration work note in INC0081734. A reviewer who reads only this note must see why it is an incident and what proves it.",
      slots: [
        {
          id: "criteria", label: "Criteria met", maxWords: 40, placeholder: "Which of Pinecrest's criteria, in plain words",
          checks: [
            { label: "Names criterion 1 (account used without authority)", anyOf: ["criterion 1", "criteria 1", "re:\\b1\\b[^.]{0,30}(and|,)\\s*3", "without authority", "unauthori"] },
            { label: "Names criterion 3 (member data may be exposed)", anyOf: ["criterion 3", "re:\\b(1|one)\\b[^.]{0,30}(and|,)\\s*(3|three)\\b", "personal data", "member data", "account numbers"] },
          ],
        },
        {
          id: "evidence", label: "Evidence", maxWords: 60, placeholder: "The records that prove it",
          checks: [
            { label: "Cites the attacker's sign-in address", anyOf: ["198.51.100.61"] },
            { label: "Cites the inbox rule", anyOf: ["inbox rule", "new-inboxrule", "dot rule", "rule named", "rss feeds"] },
            { label: "Cites the approved request she did not start", anyOf: ["approv", "mfa", "sign-in request", "08:02"] },
          ],
          forbidden: [{ pattern: "10.20.4.118", say: "10.20.4.118 is Lena's own sign-in from her desk at 08:33, not the attacker." }],
        },
      ],
      solution: { slots: { criteria: "Declared under criterion 1, her account was used without authority, and criterion 3, member data in payments mail may be exposed.", evidence: "Successful sign-in at 08:02 from 198.51.100.61 after she approved an MFA request she did not start; New-InboxRule '.' at 08:06 moving payments mail to RSS Feeds, still active." } },
      hint: "Criteria by number, then the records that prove each one.",
      where: "The sign-in log and the inbox rule audit record.",
      worked: "Criteria: 1, the account was used without authority, and 3, member data in payments mail may be exposed. Evidence: approved MFA at 08:02 from 198.51.100.61 after two failed attempts from the same address; New-InboxRule '.' at 08:06 from the same address moving payments@ mail to RSS Feeds, confirmed still active at 08:38.",
      debrief: "A declaration note is the record a reviewer, an auditor or a regulator reads first. It names the criteria and points at the records, so the decision can be checked without the person who made it.",
    },
  ],
};

showArtifactsOnReports(IRDECL_DECLARE);
