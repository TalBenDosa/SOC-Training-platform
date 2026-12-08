/**
 * playbook-execution-and-escalation, rule-1 production task (room review wave 2): "Write the Page".
 * The learner closes the INC-40912 ticket the way the room's reading 3 says: pins the scope facts
 * from the three sign-in records (accounts, shared ASN, window), then writes the escalation page
 * to the IR lead in its four parts plus the stated bounds of the search, and the playbook feedback
 * line that turns the ticket into a control change. Replaces pbk-o1 (ordering copied from the
 * reading), pbk-m1 (matching steps to outputs), pbk-q2 (why the stop is correct, as MCQ) and
 * pbk-f1 (ASN read off a record).
 *
 * Sources: NIST SP 800-61r3 (escalation criteria, incident reporting, lessons learned feeding
 * procedures); SANS Incident Handler's Handbook (escalation contents, documenting actions taken);
 * Microsoft Learn, Entra ID sign-in log schema (IPAddress, AutonomousSystemNumber, UserAgent,
 * ConditionalAccessStatus, AuthenticationRequirement).
 */
import type { MissionTask } from "../types";

export const PBK_WRITE_THE_PAGE: MissionTask = {
  type: "mission",
  id: "pbk-esc1",
  heading: "Write the Page",
  mentor: "Sanaa Kowalczyk",
  story: "03:52, 14 July. You have stopped INC-40912 at Step 3 of IR-014, as its last line tells you to. The on-call IR lead, Owen Clarke, has been paged and will read your ticket on his phone before he calls back. Sanaa looks over your shoulder. \"He will make his first decision from what you write in the next two minutes. Facts first, then the page, then one line for whoever rewrites IR-014.\"",
  objective: "Pin the scope facts, then write the escalation page and the playbook feedback line.",
  artifacts: [
    {
      id: "pbk-esc1-rec", title: "INC-40912: Step 3 pivot result (Entra ID SigninLogs, IPAddress == 203.0.113.71, last 6 hours)", format: "mono",
      body: [
        "TimeGenerated (UTC)   UserPrincipalName             AppDisplayName             ResultType  AuthenticationRequirement     ConditionalAccessStatus  AutonomousSystemNumber  UserAgent",
        "2026-07-14 02:47:31   a.brennan@northvale.example   Northvale Expense Portal   0           singleFactorAuthentication   notApplied               64506                   Chrome/109.0.0.0 (Windows 10)",
        "2026-07-14 02:59:06   t.okafor@northvale.example    Northvale Expense Portal   0           singleFactorAuthentication   notApplied               64506                   Chrome/109.0.0.0 (Windows 10)",
        "2026-07-14 03:06:44   m.devlin@northvale.example    Northvale Expense Portal   0           singleFactorAuthentication   notApplied               64506                   Chrome/109.0.0.0 (Windows 10)",
        "",
        "SigninLogs | where IPAddress == \"203.0.113.71\" and ResultType != \"0\" | where TimeGenerated > ago(14d)  ->  0 rows",
      ].join("\n"),
    },
    {
      id: "pbk-esc1-tkt", title: "INC-40912: ticket activity so far", format: "text",
      body: [
        "03:10 Ticket assigned to you. Alert: impossible travel, a.brennan (Dublin then Vilnius, 47 minutes apart).",
        "03:14 Step 1 Validate: done. ResultType 0, correct password, a real sign-in.",
        "03:31 Step 2 Collect: done. Sign-in records, mailbox rules and app consents exported for a.brennan. No changes made.",
        "03:44 Step 3 Scope: pivot on source IP, ASN and user agent across the tenant. Two more accounts returned. Scope condition (one account) does not hold.",
        "03:52 Step 4 Contain and Step 5 Recover: not started. IR lead paged per IR-014 final line.",
        "IR-014 header: \"Scope: one user account accessed by someone other than its owner.\"",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "facts", xp: 20,
      prompt: "1. From the pivot result, list every account that signed in from the source.\n2. Read the network number they share.\n3. Work out how many minutes the sign-ins span, first to last.\n4. From the ticket activity, note the last playbook step you completed.",
      artifactIds: ["pbk-esc1-rec", "pbk-esc1-tkt"],
      fields: [
        { id: "accts", label: "Accounts in scope", format: "set", item: "email", placeholder: "comma separated", accept: ["a.brennan@northvale.example", "t.okafor@northvale.example", "m.devlin@northvale.example"], coach: "Every row in the pivot result is a different person." },
        { id: "asn", label: "Shared AutonomousSystemNumber", format: "int", placeholder: "number", accept: ["64506"], coach: "The same value on all three rows." },
        { id: "span", label: "Minutes from the first sign-in to the last", format: "int", placeholder: "minutes", accept: ["19"], tolerance: 1, coach: "02:47 to 03:06." },
        {
          id: "lastStep", label: "Last IR-014 step completed", format: "choice",
          options: ["Step 2: Collect", "Step 3: Scope", "Step 4: Contain", "Step 5: Recover and close"],
          accept: ["Step 3: Scope"],
          coach: "Step 3 ran and gave its answer; nothing after it was started.",
        },
      ],
      hint: "Everything you need is in the pivot table and the ticket activity.",
      where: "UserPrincipalName, AutonomousSystemNumber and TimeGenerated in the pivot result; the 03:44 and 03:52 lines in the ticket.",
      worked: "Three accounts, a.brennan, t.okafor and m.devlin, all from 203.0.113.71 in AS 64506 with the same user agent, between 02:47:31 and 03:06:44: 19 minutes. Step 3 completed; Steps 4 and 5 not started.",
      debrief: "Before writing a page, pin the facts it rests on. A page with the wrong account count or a vague time window sends the IR lead off with the wrong plan.",
    },
    {
      kind: "report", id: "page", xp: 40,
      prompt: "Write the page to Owen Clarke, in the order Reading 3 gives. Short lines; he reads it on a phone.\n1. What you have.\n2. The evidence.\n3. Why it is escalated, not handled under IR-014.\n4. What has and has not been done.\n5. What you do not know: the bounds of your search.\n6. One line for the IR-014 revision.",
      slots: [
        {
          id: "have", label: "What you have", maxWords: 30, placeholder: "One sentence",
          checks: [
            { label: "Three accounts", anyOf: ["three", "3 accounts", "3 users"] },
            { label: "Signed in successfully from one source", anyOf: ["203.0.113.71", "one source", "same source", "single source", "one ip", "same ip"] },
          ],
        },
        {
          id: "evidence", label: "Evidence", maxWords: 50, placeholder: "The shared values and the pattern",
          checks: [
            { label: "Shared IP, ASN or user agent", anyOf: ["64506", "asn", "user agent", "useragent", "203.0.113.71"] },
            { label: "First-attempt correct passwords, no failures", anyOf: ["no fail", "zero fail", "0 fail", "first attempt", "first-attempt", "no failed"] },
            { label: "The window", anyOf: ["19 min", "nineteen", "02:47", "03:06"] },
          ],
        },
        {
          id: "why", label: "Why escalated", maxWords: 40, placeholder: "Why IR-014 does not fit",
          checks: [
            { label: "IR-014 covers one account; this is more than one", anyOf: ["one account", "single account", "single compromised", "one compromised", "scope condition", "out of scope", "outside its scope", "scope gate"] },
          ],
        },
        {
          id: "done", label: "Done and not done", maxWords: 40, placeholder: "Actions taken and not taken",
          checks: [
            { label: "Collection is complete", anyOf: ["collect", "exported", "evidence preserved", "steps 1", "step 1"] },
            { label: "Nothing changed: no reset, no revoke, owners not contacted", anyOf: ["no reset", "not reset", "no password", "nothing changed", "no changes", "not revoked", "no session", "not contacted", "no containment"] },
          ],
          forbidden: [
            { pattern: "re:\\b(i|we)\\s+(have\\s+)?(reset|revoked|disabled)\\b", say: "Nothing was changed: the ticket shows Steps 4 and 5 not started. Saying you reset or revoked misleads the IR lead about which levers are left." },
          ],
        },
        {
          id: "unknown", label: "What you do not know", maxWords: 40, placeholder: "The limits of your search",
          checks: [
            { label: "States the search bounds (six hours, one address) or that more accounts may exist", anyOf: ["6 hour", "six hour", "6h", "only searched", "window", "more accounts", "other accounts", "other address", "second address", "may be more", "might be more", "could be more"] },
          ],
          forbidden: [
            { pattern: "re:only\\s+three\\s+accounts\\s+(are|were)\\s+affected", say: "Your pivot covered six hours and one address. Three is what you found, not what exists." },
            { pattern: "re:(passwords?\\s+were\\s+(phished|leaked|stolen)\\s+(in|from|by))", say: "How the passwords were obtained is the incident the IR lead opens next. State what you saw, not a diagnosis." },
          ],
        },
        {
          id: "feedback", label: "IR-014 revision", maxWords: 40, placeholder: "One change for the playbook",
          checks: [
            { label: "Makes the source pivot (IP, ASN, user agent) an explicit, mandatory part of Step 3", anyOf: ["pivot", "source ip", "by source", "tenant-wide", "tenant wide", "asn", "user agent", "query"] },
            { label: "Says it is written into the playbook (mandatory, explicit, sub-step, query)", anyOf: ["mandatory", "explicit", "sub-step", "substep", "required", "add", "write", "written", "include"] },
          ],
        },
      ],
      solution: {
        slots: {
          have: "Three accounts signed in successfully from one source, 203.0.113.71.",
          evidence: "a.brennan, t.okafor, m.devlin: same IP, ASN 64506 and user agent, 02:47 to 03:06 (19 min), first-attempt correct password, zero failed sign-ins from that IP in 14 days. CA notApplied, single factor.",
          why: "IR-014 covers one compromised account; the Step 3 scope condition does not hold, so its Step 4 would not contain this.",
          done: "Steps 1 to 3 done, collection complete for a.brennan. No password reset, no session revoked, account owners not contacted.",
          unknown: "I searched only six hours and one address. There may be more accounts outside that window or from another address. How the passwords were obtained is unknown.",
          feedback: "Make the tenant-wide pivot on source IP, ASN and user agent a mandatory Step 3 sub-step, with the query written out.",
        },
      },
      hint: "Observation and scope, not diagnosis. Say which levers are still untouched.",
      where: "Your facts from the first step, the ticket activity, and Reading 3's four parts.",
      worked: "Have: three accounts signed in from 203.0.113.71.\nEvidence: same IP, ASN 64506 and user agent for a.brennan, t.okafor and m.devlin over 19 minutes, correct password first time, no failures in 14 days, no MFA.\nWhy: IR-014 is for one account; scope gate failed.\nDone: collection complete; no reset, no revoke, owners not contacted.\nUnknown: six-hour, one-address search; more accounts may exist; credential source unknown.\nIR-014: make the source pivot a mandatory Step 3 sub-step with the query written out.",
      debrief: "A good page lets the IR lead decide without asking a question back: what you have, the evidence, why the playbook does not fit, which levers are untouched, and where your search ends. The feedback line is how one night's stop becomes the next analyst's procedure.",
    },
  ],
};
