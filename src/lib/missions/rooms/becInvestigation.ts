/**
 * bec-investigation, rule-1 production task (room review wave 2): "The Summary the Bank Will Read".
 * The learner rebuilds the Meridian wire-fraud timeline from the raw records (Entra sign-ins, the
 * Unified Audit Log, message trace, the payment system and the vendor call), measures the recall
 * window, and writes the incident summary Reading 6 describes: timeline, indicators, exposure,
 * done versus pending (bank recall, IC3, vendor, hunt) and root cause. Replaces bec-q2 (pivot id as
 * MCQ), bec-m1 (term matching), bec-o1 (ordering copied from the reading), bec-q3 and bec-q4
 * (closure and next steps as MCQ) and bec-f1 (a parameter name read off a record).
 *
 * Sources: FBI IC3 Business Email Compromise guidance and the Financial Fraud Kill Chain (contact
 * the originating bank's fraud desk and file with IC3 promptly; recall chances fall with time);
 * Microsoft Learn, "Responding to a compromised email account" and Entra ID sign-in log schema
 * (sessionId, isInteractive, authenticationDetails); Unified Audit Log New-InboxRule and Send
 * records; NIST SP 800-61r3 (incident reporting contents).
 */
import type { MissionTask } from "../types";

export const BEC_SUMMARY: MissionTask = {
  type: "mission",
  id: "bec-sum1",
  heading: "The Summary the Bank Will Read",
  mentor: "Oluchi Svensson",
  story: "30 April 2026. Cascade Fabrication's controller phoned Meridian's finance team: the April invoice was never paid, and their bank details never changed. Containment on p.nair finished an hour ago. Oluchi has the bank's fraud desk, the CFO and outside counsel waiting for one document. \"Every time in UTC, every number exact. The bank will ask how long ago the money left before they ask anything else.\"",
  objective: "Rebuild the timeline from the records, measure the recall window, and write the incident summary.",
  artifacts: [
    {
      id: "bec-sum1-signin", title: "Entra ID sign-in logs, p.nair, 2026-04-14 (selected columns)", format: "mono",
      body: [
        "createdDateTime (UTC)   category                        ipAddress        city     ASN    sessionId                              authenticationDetails",
        "2026-04-14 14:13:02     SignInLogs                      198.51.100.22    Denver   64496  c15e7d02-4b89-4f3a-9d16-2e8c6a1f5b74   Password + Authenticator approval",
        "2026-04-14 14:22:07     NonInteractiveUserSignInLogs    203.0.113.163    Lagos    64505  c15e7d02-4b89-4f3a-9d16-2e8c6a1f5b74   Previously satisfied (claim in the token)",
      ].join("\n"),
    },
    {
      id: "bec-sum1-ual", title: "Unified Audit Log and message trace, p.nair's mailbox", format: "mono",
      body: [
        "2026-04-14T14:31:55  New-InboxRule  ClientIP 203.0.113.163  Name \".\"  MoveToFolder \"RSS Feeds\"  MarkAsRead True  StopProcessingRules True",
        "2026-04-14T15:06:40  Send           ClientIP 203.0.113.163  Subject \"RE: Cascade Fabrication invoice INV-20418 - updated remittance details\"  To d.okonkwo, ap-team",
        "2026-04-24T09:12:31  Message trace  Inbound from Cascade Fabrication Accounts  Subject \"Payment for INV-20418 not received\"  Delivered to folder: RSS Feeds (inbox rule)",
        "2026-04-28T13:40:05  Message trace  Inbound from Cascade Fabrication Accounts  Subject \"Second notice: INV-20418\"  Delivered to folder: RSS Feeds (inbox rule)",
      ].join("\n"),
    },
    {
      id: "bec-sum1-pay", title: "Payment system: PMT-77812", format: "text",
      body: [
        "Invoice: INV-20418 (Cascade Fabrication). Amount: USD 486,250.00 by domestic wire.",
        "Beneficiary changed 2026-04-15 15:41 UTC by p.nair, citing the 14 April email: First Harbor Bank, account ending 4471 (previous: Cascade's bank, account ending 0938).",
        "Approved 2026-04-15 16:20 UTC by d.okonkwo (CFO). Released 2026-04-15 17:02:18 UTC.",
        "Vendor call-back to the number in the signed contract: 2026-04-30 10:05 UTC. Cascade Fabrication confirms its details never changed.",
      ].join("\n"),
    },
    {
      id: "bec-sum1-done", title: "Actions log, as of 2026-04-30 11:30 UTC", format: "text",
      body: [
        "10:40 Sessions and refresh tokens revoked for p.nair; password reset; MFA re-registration required in person.",
        "10:52 Inbox rule \".\" removed; both hidden vendor messages restored to the inbox.",
        "Not yet: originating bank fraud desk, IC3 report, out-of-band notice to Cascade Fabrication, tenant-wide hunt on 203.0.113.163, ASN 64505 and the rule shape.",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "timeline", xp: 30,
      prompt: "1. Put the records in time order, all in UTC.\n2. Read the times the bank and the CFO will ask about: when the attacker got in, when the false bank details went out, and when the money left.\n3. Read the exact amount.\n4. Count the days between the money leaving and the fraud being confirmed.",
      artifactIds: ["bec-sum1-signin", "bec-sum1-ual", "bec-sum1-pay"],
      fields: [
        { id: "in", label: "Attacker's first sign-in with the stolen session (UTC)", format: "utc", placeholder: "YYYY-MM-DD hh:mm", accept: ["2026-04-14 14:22"], coach: "The non-interactive sign-in with the same sessionId as the Denver sign-in.", traps: [{ value: "2026-04-14 14:13", say: "That is p.nair's own sign-in from Denver with her Authenticator approval. The session was stolen from it and replayed later." }] },
        { id: "reply", label: "False bank details sent (UTC)", format: "utc", placeholder: "YYYY-MM-DD hh:mm", accept: ["2026-04-14 15:06"], coach: "The Send record from the attacker's IP, inside the real invoice thread." },
        { id: "wire", label: "Money left (UTC)", format: "utc", placeholder: "YYYY-MM-DD hh:mm", accept: ["2026-04-15 17:02"], coach: "Released, not approved: the clock starts when the funds leave.", traps: [{ value: "2026-04-15 16:20", say: "That is the CFO's approval. The wire was released 42 minutes later; the recall clock runs from the release." }] },
        { id: "amount", label: "Amount (USD)", format: "number", placeholder: "amount", accept: ["486250"], coach: "From PMT-77812." },
        { id: "days", label: "Whole days from the money leaving to the fraud being confirmed", format: "int", placeholder: "days", accept: ["14"], tolerance: 1, coach: "15 April 17:02 to 30 April 10:05." },
      ],
      hint: "Three sources, one clock. The sessionId links the two sign-ins; the IP links the sign-in to the rule and the email; the invoice number links the email to the payment.",
      where: "createdDateTime on the Lagos sign-in, the Send line in the audit log, and the Released line on PMT-77812.",
      worked: "14:13:02 p.nair signs in from Denver. 14:22:07 the same session is replayed from Lagos (203.0.113.163, ASN 64505). 14:31:55 the rule \".\" hides vendor mail in RSS Feeds. 15:06:40 the false remittance details go out in the real INV-20418 thread. 15 April 15:41 the beneficiary is changed; 16:20 the CFO approves; 17:02:18 USD 486,250.00 leaves for First Harbor Bank, account ending 4471. The vendor's 24 and 28 April chasers are hidden by the rule. 30 April 10:05 the call-back confirms the fraud: 14 days and 17 hours after the money left.",
      debrief: "The recall clock started on 15 April at 17:02, not today. Fourteen days is long past the window in which recalls usually succeed, which is why the summary must still go to the bank today: a late recall request and an IC3 report are the only remaining chance, and the bank will ask for the release time and the receiving account first.",
    },
    {
      kind: "report", id: "summary", xp: 40,
      prompt: "Write the incident summary for the bank's fraud desk, the CFO and counsel. Use the parts Reading 6 names. Keep each slot short.\n1. Timeline: the key events with UTC times.\n2. Indicators: what the hunt and the bank can use.\n3. Exposure: the money and the receiving account.\n4. Done and pending: what has been done, what is still open and who owns it.\n5. Root cause: how the session was stolen and which control fixes it.",
      slots: [
        {
          id: "timeline", label: "Timeline (UTC)", maxWords: 70, placeholder: "Sign-in, rule, email, wire, discovery",
          checks: [
            { label: "The session replay", anyOf: ["14:22"] },
            { label: "The false email", anyOf: ["15:06"] },
            { label: "The wire release", anyOf: ["17:02"] },
            { label: "Discovery or confirmation", anyOf: ["30 apr", "04-30", "4/30", "april 30", "30 april", "10:05"] },
          ],
        },
        {
          id: "indicators", label: "Indicators", maxWords: 50, placeholder: "IP, ASN, session, rule",
          checks: [
            { label: "The attacker IP", anyOf: ["203.0.113.163"] },
            { label: "The ASN, sessionId or the rule's shape", anyOf: ["64505", "c15e7d02", "sessionid", "rss feeds", "markasread", "stopprocessingrules", "rule named"] },
          ],
          forbidden: [
            { pattern: "re:198\\.51\\.100\\.22", say: "198.51.100.22 is Meridian's own Denver egress, where p.nair really signed in. It is not an attacker indicator." },
          ],
        },
        {
          id: "exposure", label: "Exposure", maxWords: 40, placeholder: "Amount and destination",
          checks: [
            { label: "The amount", anyOf: ["486,250", "486250", "486.25", "486k"] },
            { label: "The receiving bank or account", anyOf: ["first harbor", "4471"] },
          ],
        },
        {
          id: "status", label: "Done and pending", maxWords: 70, placeholder: "Done, pending, owner",
          checks: [
            { label: "Containment done (sessions revoked, reset, rule removed)", anyOf: ["revoked", "revoke", "reset", "rule removed", "removed the rule", "contained"] },
            { label: "Bank recall pending, now", anyOf: ["recall", "fraud desk", "bank"] },
            { label: "IC3 or law enforcement report pending", anyOf: ["ic3", "fbi", "law enforcement", "police"] },
            { label: "Out-of-band notice to the vendor or the tenant-wide hunt pending", anyOf: ["cascade", "vendor", "hunt", "other mailboxes", "tenant-wide", "tenant wide"] },
          ],
          forbidden: [
            { pattern: "re:\\b(case|incident|investigation)\\s+(is\\s+)?closed\\b", say: "The bank recall, the IC3 report, the vendor notice and the hunt are all still open. The case is not closed." },
          ],
        },
        {
          id: "root", label: "Root cause and fix", maxWords: 50, placeholder: "How, and which control",
          checks: [
            { label: "Stolen session token replayed (MFA claim reused)", anyOf: ["token", "session", "cookie", "replay"] },
            { label: "A control that fixes it (phishing-resistant MFA, token protection, compliant device, call-back on bank changes)", anyOf: ["phishing-resistant", "fido", "token protection", "compliant device", "conditional access", "call-back", "call back", "callback", "out-of-band", "out of band", "verify bank"] },
          ],
        },
      ],
      solution: {
        slots: {
          timeline: "2026-04-14 14:22 stolen session replayed from Lagos; 14:31 hiding rule created; 15:06 false remittance details sent in the INV-20418 thread. 2026-04-15 16:20 CFO approval, 17:02 wire released. 2026-04-30 10:05 vendor call-back confirms fraud.",
          indicators: "203.0.113.163 (ASN 64505), sessionId c15e7d02-4b89-4f3a-9d16-2e8c6a1f5b74, rule named \".\" moving to RSS Feeds with MarkAsRead and StopProcessingRules.",
          exposure: "USD 486,250.00 to First Harbor Bank, account ending 4471.",
          status: "Done: sessions revoked, password reset, MFA re-registered, rule removed. Pending now: bank fraud desk recall request, IC3 report, out-of-band notice to Cascade Fabrication, tenant-wide hunt on the IP, ASN and rule shape.",
          root: "A stolen session token was replayed, so the MFA claim in the token was reused. Fix: phishing-resistant MFA with token protection or compliant-device Conditional Access, and a call-back rule for any bank detail change.",
        },
      },
      hint: "Exact numbers, UTC times, and a clear line between what is done and what is still open.",
      where: "Your timeline from the first step and the actions log.",
      worked: "Timeline: 14 Apr 14:22 session replay, 14:31 rule, 15:06 false email; 15 Apr 16:20 approval, 17:02 wire; 30 Apr 10:05 confirmed.\nIndicators: 203.0.113.163, ASN 64505, the sessionId, rule \".\" to RSS Feeds.\nExposure: USD 486,250.00 to First Harbor Bank, account ending 4471.\nDone: revoke, reset, rule removed. Pending now: bank recall, IC3, vendor notice, hunt.\nRoot cause: stolen session token replayed; phishing-resistant MFA with token protection, and call-back on bank changes.",
      debrief: "The summary is the document every outside party works from. The bank needs the release time, amount and receiving account; counsel and the CFO need what is done and what is open; the next fix needs the root cause. A summary that stops at the password reset answers none of them.",
    },
  ],
};
