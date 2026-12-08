/**
 * ir-final-report-and-briefing (room review wave 2).
 *  - IRRPT_MX1 (signature): red-pen draft 0.2. Check each draft line against the record register,
 *    mark the lines that fail review, rewrite the ones that need it, and write the briefing's first
 *    two parts for the executive committee.
 */
import type { MissionTask } from "../types";

const DRAFT = [
  "RAM-IR-2026-031 final report, draft 0.2 (author l.saltash), findings section",
  "L1   On 16 November at 08:47:12Z the intruder replayed Torquil's session cookie from 203.0.113.57 to open Outlook on the web (E-05).",
  "L2   The intruder also browsed Torquil's OneDrive files.",
  "L3   The intruder created the hiding rule at 09:03Z (E-07).",
  "L4   Taking the cookie maps to T1539 (E-03); replaying it maps to T1550.004 (E-05).",
  "L5   The intruder's session accessed 212 mail items, 41 of them carrying onboarding documents for 37 clients (Q-11).",
  "L6   No client data was compromised.",
  "L7   All intruder access ended at 10:58:31Z when sessions were revoked (A-03).",
  "L8   The phishing email was recalled from 14 colleagues' mailboxes at 11:20Z (A-06).",
  "L9   The incident was caused by Torquil Ferreday clicking a link he should have reported.",
  "L10  IOC table: login.microsoftonline[.]com, domain, seen in the proxy log beside the phishing page (E-03).",
].join("\n");

const RECORDS = [
  "Record register (extract)",
  "E-03  Proxy log, 16 Nov 08:41:02Z to 08:41:20Z: t.ferreday to docs-share-review.example, which relays to login.microsoftonline[.]com",
  "E-05  Entra sign-in log: t.ferreday from 203.0.113.57, first 08:47:12Z, last 10:57:49Z, Outlook on the web",
  "E-07  Unified audit log: New-InboxRule, CreationTime 2026-11-16T08:55:47, ClientIP 203.0.113.57",
  "      (SIEM alert on E-07 created 09:03:10Z)",
  "A-03  Revoke sessions, t.ferreday, completed 10:58:31Z",
  "A-06  Recall of the phishing email, 14 mailboxes, completed 11:20Z",
  "Q-09  Entra sign-in log, IPAddress 203.0.113.57, after 10:58Z: 0 rows",
  "Q-11  MailItemsAccessed, intruder SessionId: 212 items; 41 with onboarding documents; 37 clients",
  "Q-16  OneDrive audit search, t.ferreday, 08:47Z to 10:58Z: 0 rows",
  "",
  "Decision prepared for the committee: phishing-resistant sign-in for operations staff, owner COO, by 30 November.",
].join("\n");

export const IRRPT_MX1: MissionTask = {
  type: "mission",
  id: "irrpt-mx1",
  heading: "Red Pen on Draft 0.2",
  story: "25 November. Lysander's draft 0.2 is on Ingeborg's desk, and she has handed you the red pen. Every line must pass the trace rule and the words rule before version 1.0 goes to counsel and the committee. Check each line against the record register, strike what fails, and rewrite what can be saved.",
  objective: "Mark every draft line that fails review, rewrite three of them so they hold up, and write the bottom line and decision for the committee briefing.",
  artifacts: [
    { id: "draft", title: "Draft 0.2, findings", format: "mono", body: DRAFT },
    { id: "records", title: "Record register", format: "mono", body: RECORDS },
  ],
  steps: [
    {
      kind: "fields",
      id: "pen",
      prompt: [
        "1. For each line L1 to L10, find the record it cites, or the record that should be behind it.",
        "2. A line fails if it states a fact with no record, takes a time from the wrong place, claims more than its record shows, names a person as the cause, or lists something that is not the intruder's.",
        "3. Type the line numbers that fail.",
      ].join("\n"),
      artifactIds: ["draft", "records"],
      fields: [
        { id: "fail", label: "Lines that fail review", format: "set", item: "text", accept: ["L2", "L3", "L6", "L7", "L9", "L10"],
          coach: "Six lines fail. Check each time against the record's own field, and each absolute word against what the record shows.",
          traps: [
            { value: "L1", item: true, say: "L1 holds: the time and address come from E-05, the sign-in record itself." },
            { value: "L4", item: true, say: "L4 holds: taking and using the cookie are two rows, each with its own evidence." },
            { value: "L5", item: true, say: "L5 holds: the counts come straight from Q-11." },
            { value: "L8", item: true, say: "L8 holds: A-06 records the recall and its completion time." },
          ] },
      ],
      xp: 35,
      hint: "Six fail: one with no record, one with the alert's time, two absolute claims, one blame line, and one row that is not the intruder's.",
      where: "Each draft line beside the record it cites: E-07 CreationTime, A-03 and Q-09, Q-11, Q-16, E-03.",
      worked: "L2 has no record; Q-16 searched and found nothing, so it becomes a stated limitation. L3 uses the SIEM alert time (09:03Z); E-07's CreationTime is 08:55:47Z. L6 overclaims: Q-11 shows 212 items accessed, 41 with client documents; the facts go to counsel. L7 overclaims: revocation ends refresh tokens, and an access token issued earlier could still work; the record supports no activity from 203.0.113.57 after 10:58Z (Q-09). L9 is blame; the cause is sign-in that an AiTM page can relay. L10 lists Microsoft's real sign-in host, which would block every employee.",
      debrief: "Each failed line would have cost the report its credibility with one reader: counsel (L6), auditors (L3, L7), the SOC (L10), the committee (L9). Four lines held because each carried its record.",
    },
    {
      kind: "report",
      id: "rewrite",
      prompt: "Rewrite three failed lines for version 1.0, then write the first two parts of the committee briefing. The checklist reads for facts, not length.",
      slots: [
        {
          id: "l2", label: "L2 rewritten", maxWords: 40, placeholder: "What was searched, and what it found.",
          checks: [
            { label: "cites the OneDrive search Q-16", anyOf: ["q-16", "q16"] },
            { label: "states that no access was found", anyOf: ["no access", "nothing found", "found nothing", "0 rows", "no rows", "no records", "no activity", "no evidence of access", "none found"] },
          ],
          forbidden: [{ pattern: "re:\\b(likely|probably|may have|might have)\\b[^.]{0,20}\\bbrowsed\\b", say: "The search found nothing; a likelihood word puts back a claim the record contradicts." }],
        },
        {
          id: "l7", label: "L7 rewritten", maxWords: 60, placeholder: "What the revocation did, what it does not cover, and what the log shows.",
          checks: [
            { label: "an access token issued before the revocation could still work until it expired", anyOf: ["access token", "token", "until it expired", "until expiry"] },
            { label: "what the record shows: no activity from 203.0.113.57 after 10:58Z (Q-09)", anyOf: ["q-09", "q09", "no activity", "no sign-in", "0 rows", "no rows"] },
          ],
          forbidden: [{ pattern: "re:\\ball (intruder |of the intruder's )?access (ended|stopped)", say: "Revocation ends refresh tokens; the line cannot claim all access ended." }],
        },
        {
          id: "l9", label: "L9 rewritten", maxWords: 50, placeholder: "The control gap, not the person.",
          checks: [
            { label: "names the control gap: sign-in that an AiTM page can relay (not phishing resistant)", anyOf: ["phishing-resistant", "phishing resistant", "passkey", "fido", "relay", "aitm", "adversary-in-the-middle", "not resistant"] },
          ],
          forbidden: [{ pattern: "re:\\b(torquil|ferreday)\\b[^.]{0,50}\\b(caused|fault|should have|failed to|blame)", say: "A person named as the cause is blame. Name the control gap." }],
        },
        {
          id: "bluf", label: "Briefing parts 1 and 2: bottom line, then the decision", maxWords: 90, placeholder: "What happened, where it stands, the worst confirmed effect; then the decision with owner and deadline.",
          checks: [
            { label: "what happened: someone used a phishing page to get into a mailbox", anyOf: ["mailbox", "email account", "mail account"] },
            { label: "where it stands: closed or contained", anyOf: ["closed", "contained", "stopped", "shut", "ended"] },
            { label: "worst confirmed effect: client documents in the mail accessed", anyOf: ["37 clients", "client documents", "onboarding", "clients'"] },
            { label: "the decision: approve phishing-resistant sign-in for operations staff", anyOf: ["phishing-resistant", "phishing resistant", "passkey", "approve"] },
            { label: "owner and deadline: the COO, by 30 November", anyOf: ["30 november", "coo", "malachy"] },
          ],
          forbidden: [{ pattern: "re:\\bt1\\d{3}", say: "No technique IDs in the briefing. The committee needs plain words." }],
        },
      ],
      hint: "Each rewrite either cites the record or states the limit of what the record shows. The briefing opens with what a committee member must know if they read one line.",
      where: "Q-16, A-03 and Q-09 in the register; the words rule and briefing order in the third reading.",
      worked: "- **L2:** Torquil's OneDrive was examined for the session window (08:47Z to 10:58Z); no access was found (Q-16).\n- **L7:** Sessions were revoked at 10:58:31Z (A-03). Revocation ends refresh tokens; an access token issued before then could still work until it expired. The sign-in log shows no activity from 203.0.113.57 after 10:58Z (Q-09).\n- **L9:** The intruder got in because staff sign-in can be relayed by an adversary-in-the-middle page; it is not phishing resistant.\n- **Briefing:** A phishing page let someone into a fund operations mailbox for about two hours on 16 November; it is closed. No service was lost; onboarding documents of 37 clients were in the mail accessed, and counsel has the facts. Decision: approve phishing-resistant sign-in for operations staff; owner the COO; by 30 November.",
      debrief: "Version 1.0 says only what its records support, says what was searched where nothing was found, and puts the gap, not Torquil, at the center. The briefing gives the committee the one decision that closes that gap, with an owner and a date.",
      solution: { slots: {
        l2: "OneDrive was examined for the session window; no access was found (Q-16).",
        l7: "Sessions were revoked at 10:58:31Z (A-03). An access token issued before then could still work until it expired; the sign-in log shows no activity from 203.0.113.57 after 10:58Z (Q-09).",
        l9: "The cause is a control gap: staff sign-in is not phishing resistant, so an AiTM page could relay it.",
        bluf: "A phishing page let someone into a fund operations mailbox for two hours; it is closed. Onboarding documents of 37 clients were in the mail accessed. Decision: approve phishing-resistant sign-in for operations staff, owner the COO, by 30 November.",
      } },
      xp: 45,
    },
  ],
};
