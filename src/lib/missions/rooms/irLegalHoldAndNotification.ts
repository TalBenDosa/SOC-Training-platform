/**
 * ir-legal-hold-and-notification (IR track): the room's practical missions.
 *
 *  - irlegal-mx2 "Which Ticket Covers It?": before the verdict on the hold change the learner
 *    matches the audit record to the change calendar (near misses) and checks approval came first.
 *  - irlegal-mx1 (SIGNATURE) "The Hold Re-check": the learner runs the runbook's scheduled hold
 *    re-check on Get-Mailbox output against the amended custodian list, finds the gaps and writes
 *    the hold verification note for the IR lead.
 */
import type { MissionTask } from "../types";

const MENTOR = "Dorit Shefer";

export const IRLEGAL_MX2: MissionTask = {
  type: "mission",
  id: "irlegal-mx2",
  heading: "Which Ticket Covers It?",
  mentor: MENTOR,
  story: "12:15 UTC on 23 November. The rule \"Mailbox hold setting changed\" fires on a Set-Mailbox record: o.nahariel set LitigationHoldEnabled to True on e.kasirer@arbel-dx.example at 12:14:30. Before anyone calls it, Dorit wants the paper behind it: \"Which change covers this exact record, and was it approved before the record?\"",
  objective: "Name the change ticket that covers the hold change and its approval time.",
  artifacts: [
    {
      id: "notice",
      title: "Hold notice LH-ARB-07 (extract), issued 11:05 UTC 23 Nov",
      format: "mono",
      body: "Custodians (9): I. Galil, D. Shefer, Y. Tzur, E. Kasirer, G. Harpaz, R. Benaroch, T. Avital, S. Mor, L. Dahan\nData stewards: O. Nahariel (messaging), K. Weiss (portal platform)\nSystems: Exchange Online mailboxes of custodians; portal API logs; Defender for Endpoint, portal servers",
    },
    {
      id: "cal",
      title: "Change calendar, Exchange Online (extract; times UTC)",
      format: "mono",
      body: [
        "Number     | Short description                                         | Assigned to | Approved          | Window            | State",
        "CHG0031462 | Mailbox retention policy update, all staff                | o.nahariel  | 20 Nov 15:10      | 28 Nov 18:00-20:00 | Scheduled",
        "CHG0031477 | Apply Litigation Hold to the 9 custodian mailboxes, LH-ARB-07 | o.nahariel | 23 Nov 11:40  | 23 Nov 11:45-13:00 | Implemented",
        "CHG0031481 | Remove Litigation Hold, closed matter LH-ARB-04            | o.nahariel  | 23 Nov 13:25      | 24 Nov 09:00-10:00 | Scheduled",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "cover", xp: 20,
      prompt: "1. Check that the mailbox in the record belongs to a custodian in the notice and that the account that ran it is a data steward.\n2. Find the change whose description, window and state cover a hold being turned on for that mailbox at 12:14:30.\n3. Enter its approval time.",
      artifactIds: ["notice", "cal"],
      fields: [
        {
          id: "chg", label: "Covering change number (or none)", format: "text",
          accept: ["CHG0031477"],
          coach: "Direction (on or off), matter, window and state must all fit the record.",
          traps: [
            { value: "CHG0031481", say: "That ticket removes holds for an older, closed matter, and its window is the next morning. The record turns a hold on at 12:14 today." },
            { value: "CHG0031462", say: "A retention policy update is a different setting and is scheduled for 28 November." },
            { value: "none", say: "One ticket matches the record on every column. Read the window and the state again." },
          ],
        },
        {
          id: "approved", label: "Approval time of that change (UTC)", format: "utc",
          accept: ["2026-11-23 11:40", "11:40"],
          coach: "Approval must come before the record, not after.",
          traps: [{ value: "11:45", say: "11:45 is when the window opens. The approval column has its own time." }],
        },
      ],
      hint: "Three tickets, one steward. The direction of the change and the window decide.",
      where: "Notice: custodians and stewards. Calendar: description, Approved, Window, State.",
      worked: "E. Kasirer is a custodian and O. Nahariel the messaging steward. CHG0031477 applies holds for LH-ARB-07, was approved at 11:40, has a window of 11:45 to 13:00 and is Implemented, so it covers a hold turned on at 12:14:30. CHG0031481 removes holds for another matter tomorrow; CHG0031462 is a retention change for 28 November.",
      debrief: "A firing is checked against the notice and the ticket, not against who ran it. With the ticket named and its approval before the record, the next task can classify the alert on paper, not on trust.",
    },
  ],
};

export const IRLEGAL_MX1: MissionTask = {
  type: "mission",
  id: "irlegal-mx1",
  heading: "The Hold Re-check",
  mentor: MENTOR,
  story: "Wednesday 25 November, 08:00 UTC. On 24 November counsel amended the notice to LH-ARB-07 rev 2, adding two custodians from the portal vendor team. Ofri says all holds are on. Step six of Arbel's runbook is the scheduled re-check, and Dorit gives it to Yarden: \"Run the check against rev 2, not against Ofri's word, and send me the note.\"",
  objective: "Verify every rev 2 custodian's mailbox hold from Get-Mailbox output, name the gaps and write the hold verification note.",
  artifacts: [
    {
      id: "rev2",
      title: "LH-ARB-07 rev 2, custodians (24 Nov 16:30 UTC)",
      format: "mono",
      body: "i.galil, d.shefer, y.tzur, e.kasirer, g.harpaz, r.benaroch, t.avital, s.mor, l.dahan (original 9)\nn.carmeli, a.oshri (added in rev 2, portal vendor team)\nAll mailboxes: @arbel-dx.example. Hold until released by counsel in writing.",
    },
    {
      id: "getmbx",
      title: "Exchange Online PowerShell, run by y.tzur 25 Nov 07:52 UTC",
      format: "mono",
      body: [
        "PS> Get-Mailbox -Identity <each custodian> | Format-Table Alias,LitigationHoldEnabled,LitigationHoldDuration,LitigationHoldDate,InPlaceHolds",
        "",
        "Alias      LitigationHoldEnabled LitigationHoldDuration LitigationHoldDate     InPlaceHolds",
        "-----      --------------------- ---------------------- ------------------     ------------",
        "i.galil    True                  Unlimited              11/23/2026 11:52:08 AM {}",
        "d.shefer   True                  Unlimited              11/23/2026 11:53:40 AM {}",
        "y.tzur     True                  Unlimited              11/23/2026 11:55:02 AM {}",
        "e.kasirer  True                  Unlimited              11/23/2026 12:14:30 PM {}",
        "g.harpaz   True                  Unlimited              11/24/2026 8:31:17 AM  {}",
        "r.benaroch True                  Unlimited              11/23/2026 12:02:51 PM {}",
        "t.avital   True                  Unlimited              11/23/2026 12:05:19 PM {}",
        "s.mor      True                  Unlimited              11/23/2026 12:07:44 PM {}",
        "l.dahan    True                  Unlimited              11/23/2026 12:09:12 PM {}",
        "n.carmeli  True                  90.00:00:00            11/24/2026 5:12:33 PM  {}",
        "a.oshri    False                 Unlimited                                     {}",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "check", xp: 30,
      prompt: "1. Compare each rev 2 custodian with the Get-Mailbox row.\n2. Name the custodian with no hold at all.\n3. Name the custodian whose hold is on but does not keep items until counsel releases it.\n4. Count the custodians whose hold fully meets the notice.",
      artifactIds: ["rev2", "getmbx"],
      fields: [
        {
          id: "nohold", label: "Custodian with no hold (alias)", format: "text",
          accept: ["a.oshri", "a.oshri@arbel-dx.example"],
          coach: "Read LitigationHoldEnabled and InPlaceHolds together. A mailbox is held if either one holds it.",
          traps: [{ value: "g.harpaz", say: "Her hold was lifted by the offboarding run on 24 November and put back at 08:31 that morning. It is on now, with an Unlimited duration." }],
        },
        {
          id: "short", label: "Custodian whose hold does not meet the notice (alias)", format: "text",
          accept: ["n.carmeli", "n.carmeli@arbel-dx.example"],
          coach: "The notice says hold until released in writing. Which duration setting lets items go before that?",
          traps: [{ value: "a.oshri", say: "That mailbox has no hold at all; you named it in the field before. Look for a hold that is on but time-limited." }],
        },
        {
          id: "ok", label: "Custodians fully held per the notice (count)", format: "int",
          accept: ["9"],
          coach: "Eleven custodians in rev 2, minus the two gaps.",
          traps: [
            { value: "10", say: "A hold with a 90-day duration lets older items be deleted 90 days after they arrived. That does not meet \"until released\"." },
            { value: "11", say: "Ofri's word is not the check. Two rows fail it." },
          ],
        },
      ],
      hint: "Three columns decide each row: whether the hold is on, how long it keeps items, and whether any other hold covers the mailbox.",
      where: "The rev 2 list for who must be held; the Get-Mailbox table for what is actually held.",
      worked: "The nine original custodians all show True and Unlimited, including g.harpaz after her hold was put back at 08:31 on 24 November. n.carmeli is True but with a 90-day duration, so items older than 90 days can still be removed. a.oshri is False with InPlaceHolds empty: no hold of any kind. Nine of eleven meet the notice.",
      debrief: "The gaps sit in the two custodians added after the first sweep. That is why the runbook re-checks on a schedule and against the current notice: an amendment creates work that the original change ticket never covered.",
    },
    {
      kind: "report", id: "note", xp: 35,
      prompt: "Write the hold verification note for Dorit. Name each gap with its mailbox and what is wrong, the fix and who runs it, and how the fix will be proven.",
      slots: [
        {
          id: "gaps", label: "Gaps found", maxWords: 60, placeholder: "Re-check of LH-ARB-07 rev 2 ... a.oshri ... n.carmeli ...",
          checks: [
            { label: "Names the notice version", anyOf: ["rev 2", "rev2", "revision 2"] },
            { label: "The mailbox with no hold", anyOf: ["a.oshri"] },
            { label: "The time-limited mailbox", anyOf: ["n.carmeli"] },
            { label: "What is wrong with the time-limited hold", anyOf: ["90", "duration"] },
          ],
          forbidden: [{ pattern: "re:\\ball (holds|mailboxes|custodians) (are |were )?(on|held|verified)\\b", say: "Two of eleven fail the check. The note must not say all are held." }],
        },
        {
          id: "fix", label: "Fix and proof", maxWords: 60, placeholder: "O. Nahariel ... Set-Mailbox ... re-run Get-Mailbox ...",
          checks: [
            { label: "Who runs the fix (the messaging steward)", anyOf: ["Nahariel", "Ofri", "o.nahariel", "steward"] },
            { label: "The cmdlet that sets the hold", anyOf: ["Set-Mailbox"] },
            { label: "Unlimited duration", anyOf: ["Unlimited"] },
            { label: "Proof by re-running the check", anyOf: ["Get-Mailbox"] },
          ],
        },
      ],
      solution: {
        slots: {
          gaps: "Re-check of LH-ARB-07 rev 2 on 25 Nov 07:52 UTC: 9 of 11 custodians held. a.oshri has no hold (LitigationHoldEnabled False, no InPlaceHolds). n.carmeli is on hold with a 90 day duration, so older items can still be deleted.",
          fix: "O. Nahariel, messaging steward, to run Set-Mailbox with LitigationHoldEnabled True and LitigationHoldDuration Unlimited on both, under a new change ticket for rev 2. Yarden re-runs Get-Mailbox after and pastes the output to the case.",
        },
      },
      hint: "A verification note is short: what was checked against which notice, each gap with its value, who fixes it, and the output that will prove it.",
      where: "Your field answers, the Get-Mailbox table and the runbook order in the first reading.",
      worked: "Gaps: re-check against LH-ARB-07 rev 2, 9 of 11 held; a.oshri no hold at all; n.carmeli on hold but 90 days, not Unlimited.\nFix and proof: O. Nahariel runs Set-Mailbox with LitigationHoldEnabled True and LitigationHoldDuration Unlimited for both, on a new ticket; Yarden re-runs Get-Mailbox and attaches the output.",
      debrief: "This note is what counsel relies on if preservation is ever challenged: what was checked, when, against which version of the notice, and the proof that the gaps were closed. A new ticket matters too, since the original change covered nine mailboxes, not eleven.",
    },
  ],
};
