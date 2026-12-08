/**
 * Room "threat-intelligence", signature exercise (room review wave 2): turn a
 * partner report into a note the CISO can act on. A TLP:AMBER report on a phishing
 * kit aimed at credit unions, and the bank's own Defender for Office 365 email and
 * click records. The learner checks the report against our logs (who received it,
 * who clicked), then writes the five-part intelligence note: bottom line, relevance,
 * our evidence, actions, handling under TLP:AMBER.
 *
 * The room-review proposal grades the first part as a KQL step on a mission dataset;
 * that needs a new entry in the shared dataset registry, so this version reads the
 * same rows as an export.
 */
import type { MissionTask } from "../types";

const REPORT = [
  "TLP:AMBER",
  "Partner report PR-2026-031, from the regional financial CERT to member institutions, 2026-03-23",
  "",
  "Subject: 'LedgerHook' phishing kit targeting credit unions and savings banks",
  "",
  "Summary: Since 9 March a crew has sent 'statement ready' and 'invoice dispute' lures to finance staff at at least",
  "nine institutions in the region. Links lead to an adversary-in-the-middle proxy that relays the real Microsoft",
  "sign-in page and steals the session cookie, so MFA is passed. Within hours the crew adds an inbox rule that hides",
  "replies from the bank's payment processor, then requests changes to supplier bank details.",
  "",
  "Indicators (confidence high unless noted):",
  "  sending domains   statements-ledgerline.example, ledgerline-billing.example, member-notices.example (medium)",
  "  proxy hosts       login.ledgerline-portal.example  198.51.100.181  198.51.100.182",
  "Detection idea: sign-ins whose session was first seen from a hosting address within minutes of a click on one of",
  "the proxy hosts; new inbox rules that move mail from the payment processor's domain.",
  "",
  "Handling: TLP:AMBER. Recipients may share with their own organization and with its clients on a need-to-know",
  "basis to protect them. Do not post publicly. Do not forward to other institutions.",
].join("\n");

const EMAIL = [
  "Fenwick Savings, Defender for Office 365, EmailEvents export, 2026-03-16 to 2026-03-23 (selected columns)",
  "",
  "Timestamp            SenderFromDomain                RecipientEmailAddress            Subject                         DeliveryAction  DeliveryLocation",
  "2026-03-17 08:12:40  statements-ledgerline.example   c.whitlock@fenwicksavings.example  Your March statement is ready   Delivered       Inbox",
  "2026-03-17 08:12:41  statements-ledgerline.example   r.duarte@fenwicksavings.example    Your March statement is ready   Blocked         Quarantine",
  "2026-03-18 09:30:05  vendorportal.example            ap@fenwicksavings.example          Remittance advice 4471          Delivered       Inbox",
  "2026-03-19 14:02:17  ledgerline-billing.example      j.okafor@fenwicksavings.example    Invoice dispute: action needed  Delivered       Inbox",
  "2026-03-19 14:02:18  ledgerline-billing.example      s.brandt@fenwicksavings.example    Invoice dispute: action needed  Delivered       Junk",
  "2026-03-20 11:45:51  newsletters.example             all-staff@fenwicksavings.example   Weekly digest                   Delivered       Inbox",
  "",
  "UrlClickEvents export, same period",
  "",
  "Timestamp            AccountUpn                          Url                                                  ActionType",
  "2026-03-17 08:31:09  c.whitlock@fenwicksavings.example   https://login.ledgerline-portal.example/oauth/s?id=8813  ClickBlocked",
  "2026-03-19 14:20:44  j.okafor@fenwicksavings.example     https://login.ledgerline-portal.example/oauth/s?id=9021  ClickAllowed",
  "",
  "No mail from member-notices.example in the period. No inbox rule changes for j.okafor yet (audit search 2026-03-23 09:00).",
].join("\n");

export const THREAT_INTEL_NOTE: MissionTask = {
  type: "mission",
  id: "threat-intel-note",
  heading: "Turn the Partner Report Into a Note the CISO Can Act On",
  mentor: "Callista Nwosu, Threat Intel Lead",
  story: "A TLP:AMBER report from the regional CERT lands on Monday morning. Callista: \"A report is information. It becomes intelligence when we say what it means for us: is it aimed at us, has it already touched us, and what do we do. The CISO reads the first two lines and decides, so put the decision there. And read the label before you decide who else may see it.\"",
  objective: "Check the report against Fenwick's own email and click records, then write the five-part intelligence note for the CISO.",
  artifacts: [
    { id: "report", title: "Partner report PR-2026-031 (TLP:AMBER)", format: "mono", body: REPORT },
    { id: "email", title: "Fenwick email and click records", format: "mono", body: EMAIL },
  ],
  steps: [
    {
      kind: "fields", id: "evidence", xp: 35,
      prompt: "1. Match the report's **sending domains** against the EmailEvents export.\n2. List the recipients whose copy was **delivered** (Inbox or Junk), one per line.\n3. Name the user whose click on the proxy host was **allowed**.",
      artifactIds: ["report", "email"],
      fields: [
        {
          id: "delivered", label: "Recipients with a delivered copy", format: "set", item: "email",
          accept: ["c.whitlock@fenwicksavings.example", "j.okafor@fenwicksavings.example", "s.brandt@fenwicksavings.example"],
          coach: "Three rows come from the kit's domains and were delivered; one more was blocked. Junk is still delivered: the user can open it.",
          traps: [
            { value: "r.duarte@fenwicksavings.example", item: true, say: "r.duarte's copy was Blocked and sits in quarantine: it never reached the mailbox." },
            { value: "ap@fenwicksavings.example", item: true, say: "vendorportal.example is not in the report's indicators. Do not stretch a report past what it says." },
          ],
        },
        {
          id: "clicked", label: "User whose click was allowed", format: "email", accept: ["j.okafor@fenwicksavings.example"],
          coach: "UrlClickEvents: ActionType says whether Safe Links let the click through.",
          traps: [{ value: "c.whitlock@fenwicksavings.example", say: "c.whitlock clicked, but Safe Links blocked it (ClickBlocked)." }],
        },
      ],
      hint: "Filter the email rows by SenderFromDomain first, then read DeliveryAction.",
      where: "Two of the report's three sending domains appear in the export, on four rows. Then match AccountUpn and ActionType in the click rows.",
      worked: "Delivered: **c.whitlock** (Inbox), **j.okafor** (Inbox) and **s.brandt** (Junk); r.duarte's was blocked. **j.okafor** clicked through to the proxy host at 14:20:44 on 19 March (ClickAllowed); c.whitlock's click was blocked.",
      debrief: "The report says the kit exists; our records say it reached us and that one person went through the proxy. That one row turns a sector warning into a probable incident: with an adversary-in-the-middle kit, a click that reached the page may mean a stolen session even with MFA.",
    },
    {
      kind: "report", id: "note", xp: 55,
      prompt: "Write the intelligence note for the CISO. Lead with the decision. Every claim from the report or our records.",
      slots: [
        {
          id: "bottom", label: "1. Bottom line", maxWords: 40, placeholder: "What it is and what you want decided",
          checks: [
            { label: "Names the kit or the threat", anyOf: ["LedgerHook", "phishing kit", "adversary-in-the-middle", "aitm"] },
            { label: "Says it reached us or that one user went through", anyOf: ["j.okafor", "clicked", "reached", "delivered", "one user"] },
          ],
        },
        {
          id: "relevance", label: "2. Why it is relevant to us", maxWords: 40, placeholder: "Who it targets, and how we match",
          checks: [
            { label: "Says it targets our sector (credit unions, savings banks, finance staff)", anyOf: ["credit union", "savings bank", "sector", "finance staff", "institutions like"] },
          ],
        },
        {
          id: "evidence", label: "3. What our logs show", maxWords: 60, placeholder: "Mail delivered, clicks, what was not seen",
          checks: [
            { label: "Counts or names the delivered recipients", anyOf: ["three", "3 ", "c.whitlock", "s.brandt"] },
            { label: "Names the allowed click", anyOf: ["j.okafor"] },
            { label: "Says no inbox rule change seen yet", anyOf: ["inbox rule", "no rule"] },
          ],
          forbidden: [{ pattern: "re:\\br\\.duarte\\b[^.]{0,40}\\b(delivered|clicked|received)\\b", say: "r.duarte's copy was blocked in quarantine." }],
        },
        {
          id: "actions", label: "4. Recommended actions", maxWords: 60, placeholder: "What to do now, and who",
          checks: [
            { label: "Revokes j.okafor's sessions or resets the account", anyOf: ["revoke", "reset", "sign out", "session"] },
            { label: "Purges or removes the delivered mail", anyOf: ["purge", "remove", "delete", "soft delete", "zap"] },
            { label: "Blocks the indicators", anyOf: ["block"] },
            { label: "Watches for the next step: inbox rules or bank-detail changes", anyOf: ["inbox rule", "bank detail", "supplier", "payment"] },
          ],
        },
        {
          id: "handling", label: "5. Handling (TLP:AMBER)", maxWords: 40, placeholder: "Who may see this note",
          checks: [
            { label: "Keeps it within the organization and its clients, need to know", anyOf: ["within", "internal", "need to know", "need-to-know", "our organization", "clients"] },
          ],
          forbidden: [
            { pattern: "re:(?<!not |never |no )\\b(publish|public|post)\\b", say: "TLP:AMBER never goes public." },
            { pattern: "re:(?<!not |never |no |do not )\\b(share|forward|send)\\b[^.]{0,30}\\b(other (banks|institutions|credit unions)|sector peers|isac|peers)\\b", say: "Plain AMBER allows your organization and its clients. Sharing with other institutions needs the source's permission or a GREEN version." },
          ],
        },
      ],
      solution: {
        slots: {
          bottom: "The LedgerHook adversary-in-the-middle phishing kit reached us: one user, j.okafor, went through to its proxy on 19 March. Treat as a probable account compromise now.",
          relevance: "The kit targets finance staff at credit unions and savings banks in our region: our sector and our finance team.",
          evidence: "Three of our users got the lures delivered (c.whitlock, j.okafor, s.brandt in Junk); one was blocked. j.okafor's click on the proxy was allowed; c.whitlock's was blocked. No inbox rule change seen yet.",
          actions: "SOC now: revoke j.okafor's sessions and reset the password, purge the delivered messages, block the domains and proxy IPs, and alert on inbox rules hiding the payment processor's mail and on supplier bank-detail changes.",
          handling: "TLP:AMBER: internal to Fenwick and, need to know, to our clients. Not to other institutions, not public.",
        },
      },
      hint: "The reader decides in two lines. Then relevance, our evidence, what to do, and who may see it.",
      where: "Bottom line from step 1's finding; relevance from the report's summary; evidence from the export; actions from the report's attack chain; handling from the report's last paragraph and the reading's TLP list.",
      worked: "1. LedgerHook AiTM kit reached us; j.okafor clicked through on 19 March: treat as probable compromise.\n2. It targets finance staff at institutions like ours.\n3. Three delivered (one in Junk), one blocked; j.okafor's click allowed; no inbox rule yet.\n4. Revoke j.okafor's sessions, reset, purge, block indicators, watch for inbox rules and bank-detail changes.\n5. TLP:AMBER: internal and clients on need to know; not to peers, not public.",
      debrief: "That is an intelligence product: the report's facts, checked against our own logs, turned into a decision for a named reader, and handled within its label. The checking matters most: without step 1 the note would have been a forwarded warning.",
    },
  ],
};
