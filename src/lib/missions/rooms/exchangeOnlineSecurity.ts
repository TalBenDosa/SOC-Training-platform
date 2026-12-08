/**
 * Room "exchange-online-security": scope a phishing campaign by NetworkMessageId.
 *
 *   exch-mx1  every copy and its fate (EmailEvents, EmailPostDeliveryEvents, UrlClickEvents,
 *             Unified Audit Log Set-Mailbox), then the cleanup note                  (fields, report)
 *
 * The tables are advanced hunting exports with their real column names. A KQL version over a
 * mission dataset needs a registry entry in src/lib/missions/datasets/index.ts (shared file).
 * Answers are server-side.
 */
import type { MissionTask } from "../types";

const NMID = "6f1c2a90-3b7e-4d15-a8c2-0e94b1d7f352";
const NMID_IT = "b20e7c41-9a55-4f0d-8e31-55c6a2f0d9b8";

const EMAIL_EVENTS = [
  "EmailEvents (2026-04-08)",
  "Timestamp            NetworkMessageId                       SenderFromAddress                       RecipientEmailAddress      Subject                              DeliveryAction  DeliveryLocation",
  `09:12:04  ${NMID}  it-helpdesk@thist1edown-support.example  a.reyes@thistledown.example  Your mailbox is 98% full: action needed  Delivered  Inbox/folder`,
  `09:12:04  ${NMID}  it-helpdesk@thist1edown-support.example  b.chen@thistledown.example   Your mailbox is 98% full: action needed  Delivered  Inbox/folder`,
  `09:12:04  ${NMID}  it-helpdesk@thist1edown-support.example  c.osei@thistledown.example   Your mailbox is 98% full: action needed  Delivered  Inbox/folder`,
  `09:12:04  ${NMID}  it-helpdesk@thist1edown-support.example  d.novak@thistledown.example  Your mailbox is 98% full: action needed  Delivered  Inbox/folder`,
  `09:12:04  ${NMID}  it-helpdesk@thist1edown-support.example  e.lund@thistledown.example   Your mailbox is 98% full: action needed  Delivered  Inbox/folder`,
  `09:12:05  ${NMID}  it-helpdesk@thist1edown-support.example  f.park@thistledown.example   Your mailbox is 98% full: action needed  Junked     Junk folder`,
  `10:30:41  ${NMID_IT}  it-helpdesk@thistledown.example          all-staff@thistledown.example  Mailbox storage: new limits from May  Delivered  Inbox/folder`,
].join("\n");

const POST = [
  "EmailPostDeliveryEvents",
  "Timestamp  NetworkMessageId  RecipientEmailAddress       Action                ActionType  ActionResult  DeliveryLocation",
  `09:41:17  ${NMID}  a.reyes@thistledown.example  Moved to quarantine   Phish ZAP   Success      Quarantine`,
  `09:41:17  ${NMID}  b.chen@thistledown.example   Moved to quarantine   Phish ZAP   Success      Quarantine`,
  `09:41:18  ${NMID}  c.osei@thistledown.example   Moved to quarantine   Phish ZAP   Error        Inbox/folder`,
  `09:41:18  ${NMID}  d.novak@thistledown.example  Moved to quarantine   Phish ZAP   Success      Quarantine`,
  `09:41:18  ${NMID}  e.lund@thistledown.example   Moved to quarantine   Phish ZAP   Success      Quarantine`,
  `09:41:18  ${NMID}  f.park@thistledown.example   Moved to quarantine   Phish ZAP   Success      Quarantine`,
].join("\n");

const CLICKS = [
  "UrlClickEvents",
  "Timestamp  Url                                                     AccountUpn                  ActionType     NetworkMessageId",
  `09:20:33  https://thist1edown-support.example/owa/storage?u=bchen   b.chen@thistledown.example   ClickAllowed   ${NMID}`,
  `09:26:02  https://thist1edown-support.example/owa/storage?u=dnovak  d.novak@thistledown.example  ClickBlocked   ${NMID}`,
  `10:34:15  https://intranet.thistledown.example/it/storage-limits     g.ito@thistledown.example    ClickAllowed   ${NMID_IT}`,
].join("\n");

const UAL = [
  "Unified Audit Log (Exchange admin operations), 2026-04-08",
  "CreationTime         Operation    UserId                        ObjectId (mailbox)           Parameters                                                      ClientIP",
  "11:02:49  Set-Mailbox  b.chen@thistledown.example     b.chen@thistledown.example    ForwardingSmtpAddress=smtp:b.chen.archive@mailvault-box.example; DeliverToMailboxAndForward=True  198.51.100.83",
  "15:20:10  Set-Mailbox  admin.k.ward@thistledown.example  e.lund@thistledown.example  LitigationHoldEnabled=True                                       10.20.1.15",
].join("\n");

export const EXCH_MX1: MissionTask = {
  type: "mission",
  id: "exch-mx1",
  heading: "Message Trace: Every Copy, Every Fate",
  mentor: "Sefa Mensah, Mail Security Engineer",
  story: "A user at Thistledown Seed Co-op reported a 'mailbox full' email. Defender has already zapped it, and the ticket says 'auto-remediated'. Sefa: \"One report is one copy. Scope the whole message: who got it, where each copy is now, who reached the page, and what changed in any mailbox afterwards. ZAP is not a promise.\"",
  objective: "List every recipient, the copy still in a mailbox, who reached the page, and the mailbox that started forwarding; then write the cleanup note.",
  artifacts: [
    { id: "events", title: "EmailEvents export", format: "mono", body: EMAIL_EVENTS },
    { id: "post", title: "EmailPostDeliveryEvents export", format: "mono", body: POST },
    { id: "clicks", title: "UrlClickEvents export", format: "mono", body: CLICKS },
    { id: "ual", title: "Unified Audit Log: Set-Mailbox", format: "mono", body: UAL },
  ],
  steps: [
    {
      kind: "fields", id: "scope", xp: 45,
      prompt: "1. Take the reported message's NetworkMessageId and list every recipient row with it.\n2. Follow each copy into the post-delivery actions.\n3. Find who reached the page (allowed clicks on this message).\n4. Look for a forwarding change in any recipient's mailbox the same day.",
      artifactIds: ["events", "post", "clicks", "ual"],
      fields: [
        {
          id: "recipients", label: "Every recipient of the campaign (comma separated)", format: "set", item: "email",
          accept: ["a.reyes@thistledown.example", "b.chen@thistledown.example", "c.osei@thistledown.example", "d.novak@thistledown.example", "e.lund@thistledown.example", "f.park@thistledown.example"],
          coach: "Every row with the same NetworkMessageId is a copy of the same message, including the one that went to Junk.",
          traps: [
            { value: "all-staff@thistledown.example", item: true, say: "That is IT's real storage notice: another NetworkMessageId, from the real thistledown.example sender." },
            { value: "g.ito@thistledown.example", item: true, say: "g.ito clicked IT's real notice, a different message. g.ito never received the phish." },
          ],
        },
        {
          id: "remaining", label: "Mailbox where a copy is still deliverable after ZAP", format: "email", accept: ["c.osei@thistledown.example"],
          coach: "Read ActionResult and DeliveryLocation for each copy.",
        },
        {
          id: "clicked", label: "Who reached the page (comma separated)", format: "set", item: "email", accept: ["b.chen@thistledown.example"],
          coach: "Only clicks on this NetworkMessageId that were allowed.",
          traps: [{ value: "d.novak@thistledown.example", item: true, say: "Safe Links blocked d.novak's click (ClickBlocked). The page never loaded." }],
        },
        {
          id: "forwarding", label: "Mailbox that started forwarding outside", format: "email", accept: ["b.chen@thistledown.example"],
          coach: "Set-Mailbox with ForwardingSmtpAddress, on a recipient's mailbox, after the click.",
          traps: [{ value: "e.lund@thistledown.example", say: "That Set-Mailbox turned on litigation hold, by an admin from the internal network. It forwards nothing." }],
        },
      ],
      hint: "Pivot on the NetworkMessageId, not on the subject: two messages that day talk about mailbox storage.",
      where: `NetworkMessageId ${NMID} in all three Defender tables; then Set-Mailbox rows whose mailbox is a recipient.`,
      worked: "Six recipients: **a.reyes, b.chen, c.osei, d.novak, e.lund and f.park** (f.park's copy went to Junk, but it is still a copy). ZAP succeeded on five copies; **c.osei**'s failed (ActionResult Error), so it is still in a mailbox folder. **b.chen** reached the page at 09:20 (ClickAllowed); d.novak's click was blocked. At 11:02 **b.chen**'s mailbox got ForwardingSmtpAddress to b.chen.archive@mailvault-box.example from 198.51.100.83, an outside address: the phish worked.",
      debrief: "Scoping by NetworkMessageId finds every copy in one pivot; scoping by subject would have swept in IT's real notice and its reader. 'Auto-remediated' covered five of six copies and said nothing about what happened after the one allowed click.",
    },
    {
      kind: "report", id: "cleanup", xp: 35,
      prompt: "Write the cleanup note for the ticket: what to remove, what to undo, and for whom. One slot at a time.",
      slots: [
        {
          id: "purge", label: "Purge", maxWords: 40, placeholder: "Which copy, how",
          checks: [
            { label: "Purges the copy ZAP missed (c.osei)", anyOf: ["c.osei"] },
            { label: "Says purge / hard delete / soft delete / remove", anyOf: ["purge", "delete", "remove"] },
          ],
        },
        {
          id: "account", label: "The account that fell", maxWords: 50, placeholder: "What to undo and reset",
          checks: [
            { label: "Names b.chen", anyOf: ["b.chen"] },
            { label: "Removes the forwarding", anyOf: ["forwarding", "forwardingsmtpaddress"] },
            { label: "Resets the password or revokes sessions", anyOf: ["reset", "revoke", "sign-out", "sign out", "sessions"] },
          ],
          forbidden: [{ pattern: "d.novak", say: "d.novak's click was blocked; there is nothing to reset for d.novak." }],
        },
        {
          id: "block", label: "Block", maxWords: 30, placeholder: "Sender and site",
          checks: [
            { label: "Blocks the lookalike domain or URL", anyOf: ["thist1edown-support.example", "thist1edown"] },
          ],
          forbidden: [{ pattern: "re:\\bblock(ing)?\\b[^.]*\\bthistledown\\.example", say: "thistledown.example is your own domain; the lookalike swaps the l for a 1: thist1edown-support.example." }],
        },
      ],
      solution: {
        slots: {
          purge: "Purge c.osei's copy (ZAP Error, still in a folder) by NetworkMessageId; the other five are in quarantine.",
          account: "b.chen reached the page: remove the ForwardingSmtpAddress, reset the password and revoke sessions, review sign-ins from 198.51.100.83.",
          block: "Block the sender domain and URLs of thist1edown-support.example.",
        },
      },
      hint: "One copy, one account, one domain.",
      where: "Your answers from the step before.",
      worked: "Purge: c.osei's copy, by NetworkMessageId (ZAP Error); the other five are quarantined.\nAccount: b.chen: remove ForwardingSmtpAddress, reset the password, revoke sessions, review sign-ins from 198.51.100.83 and what was forwarded since 11:02.\nBlock: thist1edown-support.example as sender domain and URL.",
      debrief: "Cleanup has three parts that are easy to merge into one 'done': the message, the identity, the infrastructure. Writing them separately is how the missed copy and the forwarding rule get fixed instead of assumed.",
    },
  ],
};
