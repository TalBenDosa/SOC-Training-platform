# Accounts Payable mailbox takeover and vendor bank change: story brief

Family `bec-ap-vendor-bank-change` (category: BEC & OAuth abuse, `bec`, mapped in `src/lib/team/storyCategory.ts`).
Code: `src/app/(app)/dashboard/team-round9/bec-ap-vendor-bank-change.ts`.

| Variant | Story id | Mode | Complexity | Companies |
|---|---|---|---|---|
| Team Training | `bec-ap-vendor-bank-change` | team (`teamOnly`) | foundation | nexacorp, medcore, globallogis |

Team only, no single-player twin: the solo pool already covers BEC ("Password Spray -> BEC Mailbox Rule", "CEO Account
Takeover - Business Email Compromise", "SWIFT Wire-Fraud - Vendor Payment Redirect", the deepfaked executive call, the
guided "Urgent wire request to Accounts Payable" scenario). Source ids (S1 ...) refer to `evidence.json`.

## 0. One-family plan (round 9, author mode with no batch plan)

- **Coverage in the TEAM pool.** Partly covered. Team has "Help Desk Voice-Clone MFA Reset -> Mailbox Forwarding Rule"
  (`ai-helpdesk-voice-reset`: the help desk is fooled, the mailbox forwards out), "Supplier Thread Hijack with an
  HTML-Smuggled ZIP" (`core-thread-hijack-smuggling`: a supplier's mailbox delivers malware to the endpoint), the
  device-code and QR phishing stories (identity takeover, no payment fraud). None of them ends in a payment change, and
  none hides mail with a move rule.
- **What differs here.** Who is compromised: the company's own Accounts Payable clerk (not an executive, not the help
  desk, not the supplier). Entry: an adversary-in-the-middle (AiTM) link that relays the clerk's real MFA, then the
  session is replayed from a second address. Hiding technique: a rule that moves the *real supplier's* mail to
  `RSS Subscriptions` and marks it read (no forwarding, no keywords). Payment channel: an internal forward from the
  clerk's own mailbox to the Vendor Master Data team, which raises a ServiceNow bank-detail change request. The
  attacker never writes to Vendor Master from outside: the trusted internal sender is the lever.
- **Complexity.** Foundation: one mailbox, 17 rows, every pivot visible in two rows or more, one alert.
- **Companies.** The Microsoft mail shops with Entra ID and Defender for Office 365: nexacorp, medcore, globallogis
  (`COMPANY_STACKS`: idp `entra`, collab `m365`, email_security `defender_o365`, itsm `servicenow`). QuantumBank is left
  out (Okta and Proofpoint: the sign-in and mail rows would be a different product's record), RocketStack too (Google
  Workspace: no inbox-rule audit equivalent, card collab-m365 section 6).
- **Seat.** `finance`: the victim is drawn from the company's finance seats (nexacorp j.chen or r.avraham, medcore
  j.vandijk, globallogis p.brandt) with their own workstation.
- **Data sources.** Entra ID sign-in log (native `entra`), Microsoft 365 Unified Audit Log (native `m365`),
  Defender for Office 365 Advanced Hunting EmailEvents and UrlClickEvents (native `defender_o365`), ServiceNow Table API
  `sc_req_item` (native `servicenow`), Microsoft Sentinel SecurityAlert (native `sentinel_alert`). Every source has an
  emitter, a native module and a schema card; no module had to be built.
- **How the team reaches it.** A named organisation's Environment includes Azure by default (`src/lib/team/environment.ts`):
  the story is offered at easy and medium difficulty with no extra platform. On the built-in companies it is dealt on
  nexacorp, medcore and globallogis.

## 1. Research: the real attack

Real cases the story is modelled on:

- **Microsoft Threat Intelligence, July 2022 (S1)**: AiTM phishing (Evilginx2 proxying the Entra sign-in page) stole the
  session cookie; the first sign-in through the phishing site was to the **OfficeHome** application, and the
  **SessionId** of that phishing sign-in was the SessionId seen when the cookie was **replayed** to Outlook on the web
  from Chrome. About five minutes after the theft the attacker searched for payment and invoice threads, created an
  inbox rule that **moved mail whose sender contained the fraud target's domain to Archive and marked it read**, and
  replied in the threads from the compromised mailbox. Detections: Defender for Cloud Apps "Suspicious inbox
  manipulation rule", Entra ID Protection "Unfamiliar sign-in properties", "Anomalous Token".
- **Microsoft Threat Intelligence, June 2023 (S2)**: multi-stage AiTM and BEC (Storm-1167). Phish from a trusted vendor,
  AiTM sign-in page, cookie replay hours later from another country, an inbox rule that moved incoming mail to Archive
  and marked it read, internal and external follow-on mail from the compromised mailbox. Sentinel hunting content named
  "Office Mail Rule Creation with suspicious archive mail move activity", "Malicious Inbox Rule", "Sign-ins From VPS
  providers".
- **Proofpoint, mailbox rules after cloud account takeover (S17)**: about 10% of taken-over accounts got a malicious rule,
  some within seconds; the most common names are `.` (16%), `...`, `..`, `;`; target folders Archive, RSS Subscriptions,
  Conversation History; one case moved mail whose From address contained a provider name to RSS Subscriptions; replies
  and clarification requests were hidden from the victim.
- **Microsoft Defender XDR alert-grading playbook, inbox manipulation rules (S5)**: attackers move mail "into another less
  noticeable folder (like RSS)" and mark it read; triage the keywords, the destination folder, the IP and the sign-ins
  before the rule.
- **Elastic prebuilt rule "M365 Exchange Inbox Phishing Evasion Rule Created" (S6)**: matches `New-InboxRule` /
  `Set-InboxRule` with `MoveToFolder` containing Deleted, Junk, RSS or Calendar; false positives: users moving newsletters.
- **FBI IC3 (S9, S10)**: BEC, "The $55 Billion Scam" (PSA I-091124-PSA, 11 Sept 2024): 305,033 incidents and
  $55,499,915,582 exposed losses, Oct 2013 to Dec 2023; advice "use secondary channels ... to verify requests for changes
  in account information" and, once a transfer is found, "time is of the essence": contact the bank for a recall.
  2024 IC3 annual report: 21,442 BEC complaints, $2,770,151,146 adjusted losses; the Recovery Asset Team's Financial
  Fraud Kill Chain froze funds in 66% of 3,020 requests ($848.4M attempted).
- **Abnormal 2026 Attack Landscape (S12)**: billing-account-update pretexts are 23.6% of high-risk vendor email compromise
  campaigns, 73.2% by impersonation (look-alike or display-name) and 26.5% from a compromised account; the fix is
  out-of-band confirmation "that cannot be satisfied by email alone".
- **MITRE ATT&CK**: T1564.008 Email Hiding Rules (S11), T1114.002 Remote Email Collection (S20), T1534 Internal
  Spearphishing (S18, a trusted internal account used to deceive colleagues), T1657 Financial Theft (S19), T1557
  Adversary-in-the-Middle (S21, evilginx2 relays credentials and session cookies), T1550.004 Web Session Cookie (S22).

What the logs record (and what they do not) is in section 3; each row's field check is in `evidence.json`.

## 2. Premise (team)

The company's Accounts Payable clerk (the finance seat) handles the freight supplier Kestrel Freight; invoice KF-20931
is due in today's payment run. A shared-document notification from an unknown file-sharing domain reaches the clerk and
an operations colleague. The clerk clicks; the link is an AiTM page that relays the real Microsoft sign-in, so the clerk
types the password and approves the Authenticator push. Entra records that sign-in to OfficeHome from the proxy's hosting
address, with the clerk's own browser string but no device id, and flags unfamiliar sign-in properties. Forty minutes
later the stolen session is replayed from a second address in another country with another browser: same Entra session
id. In Outlook on the web the attacker reads the Kestrel thread, then creates a rule named `.` that moves every message
from Kestrel's real accounts address to RSS Subscriptions and marks it read. A Sentinel analytic fires on the rule. An
hour later a "RE: Invoice KF-20931 - updated remittance details" mail arrives from the look-alike domain
`kestrel-freight.example` (first contact, SPF/DKIM/DMARC pass: the attacker owns that domain). From the same replayed
session the clerk's mailbox forwards it to Vendor Master Data. The real supplier's next mail ("payment confirmation")
is delivered normally and matches the rule's sender. Vendor Master raises a ServiceNow bank-detail change for Kestrel,
on the strength of the internal forward, with no callback, queued for today's run.

The attacker wants Kestrel's invoice paid into their account. They get in with one click and one approved push.

## 3. Kill chain

| # | Attacker step | ATT&CK | Source | Operation / record | Actor as printed | Source address | What this row alone tells |
|---|---|---|---|---|---|---|---|
| 1 | Lure delivered to two mailboxes | T1566.002 | Defender for Office 365 | EmailEvents, Inbound, Delivered, Inbox/folder, UrlCount 1, IsFirstContact 1 | SenderFromAddress notifications@docvault-share.example | SenderIPv4 203.0.113.60 | A first-contact sender with one link reached the clerk and a colleague; clean at delivery |
| 2 | Clerk clicks the link | T1204.001 | Defender for Office 365 | UrlClickEvents, ActionType ClickAllowed | AccountUpn clerk | IPAddress office egress | The clerk opened that URL from the office |
| 3 | AiTM relays the sign-in | T1557 | Entra sign-in log | Sign-in activity, OfficeHome, interactive, MFA by Authenticator, riskEventTypes_v2 unfamiliarFeatures, medium | userPrincipalName clerk | 198.51.100.73 (hosting, US) | The clerk's account signed in from a new place 40 s after the click, same browser string, no device id |
| 4 | Session cookie replayed | T1550.004 | Entra sign-in log | Sign-in activity, Office 365 Exchange Online, non-interactive, MFA "Previously satisfied" | clerk | 203.0.113.142 (Sweden) | Same sessionId as row 3 from a second address with a Chrome browser |
| 5 | Reads the supplier thread | T1114.002 | Unified Audit Log | MailItemsAccessed (RT 50) Bind, OperationCount 2, Client=OWA | UserId clerk, LogonType 0 | ClientIPAddress 203.0.113.142 | Two Inbox items bound from the replay address, AADSessionId = row 3/4 sessionId |
| 6 | Hides the real supplier's mail | T1564.008 | Unified Audit Log | New-InboxRule (RT 1): Name `.`, From accounts@kestrelfreight.example, MoveToFolder RSS Subscriptions, MarkAsRead True, StopProcessingRules True | clerk | ClientIP 203.0.113.142 | A one-character rule hides one sender's mail, created from the replay address |
| 7 | (detection) | T1564.008 | Microsoft Sentinel | SecurityAlert, scheduled analytic, Medium | CompromisedEntity clerk | 203.0.113.142 | The SOC's own rule fired on row 6 |
| 8 | Look-alike "bank change" mail | T1684.001 | Defender for Office 365 | EmailEvents, Inbound, Delivered, IsFirstContact 1, SPF/DKIM/DMARC pass | accounts@kestrel-freight.example | SenderIPv4 198.51.100.188 | A first-contact domain one hyphen away from the supplier writes in the KF-20931 thread |
| 9 | Forwarded from the clerk's mailbox | T1534 | Unified Audit Log | Send (RT 2), Item.Subject "FW: RE: Invoice KF-20931 - updated remittance details" | clerk | ClientIPAddress 203.0.113.142, AADSessionId as row 3 | The forward was sent from the replayed session, not from the clerk's desk |
| 10 | Same message, recipient side | T1534 | Defender for Office 365 | EmailEvents, Intra-org, Delivered | SenderFromAddress clerk, RecipientEmailAddress Vendor Master analyst | Exchange Online relay | Who received the forward; InternetMessageId = row 9 |
| 11 | Payment change raised | T1657 | ServiceNow | sc_req_item "Vendor bank details change - Kestrel Freight", Work in Progress, approval requested | opened_by Vendor Master analyst, requested_for clerk | (none) | Change requested by internal email, callback not performed, in today's run |

Row 12 (not an attacker step, scope evidence): the real supplier's "RE: Invoice KF-20931 - payment confirmation" from
accounts@kestrelfreight.example is delivered (EmailEvents, IsFirstContact 0). Its sender is the rule's From condition.

## 4. What is deliberately not logged

- **The AiTM proxy page and the cookie theft itself**: happen on attacker infrastructure. The company sees only the
  sign-in the proxy relayed (row 3) and the replay (row 4). No proxy or firewall row is added: the click (row 2) comes
  from Safe Links, which records the click, not the page content (S16).
- **The rule moving the supplier's reply.** Inbox rule actions are not audited: `Move` is not a default-audited owner
  action (S3). Row 12 shows the reply was delivered (`DeliveryLocation` Inbox/folder covers "Inbox or a folder", S15);
  that it went to RSS Subscriptions is an inference from row 6, and the story states it only as "its sender matches the
  rule".
- **Recipients of the Send record.** The UAL Send record identifies the item (Subject, InternetMessageId) and the
  session; the recipient is proven by the Defender EmailEvents Intra-org row of the same InternetMessageId (row 10).
- **Searches in OWA** (`SearchQueryInitiated` is not default-audited, S3) and the attacker's reading beyond the two bound
  items: MailItemsAccessed Bind aggregates per two minutes; one record is shown.
- **The payment itself**: the ERP / bank file is not a log source on this platform. The ticket (row 11) is the last
  evidence and the Manager's decision point.
- **Entra ID Protection offline detections** ("Attacker in the Middle", "Anomalous Token", "Suspicious inbox manipulation
  rules"): calculated offline, later than the shift (S8); not shown. The real-time `unfamiliarFeatures` on row 3 is.

## 5. The benign look-alikes

- **A real supplier's bank change, done right (same operation, same field shape).** Alder Packaging, a known supplier
  (IsFirstContact 0), mails the clerk a "change of remittance bank account" notice from its usual domain; Vendor Master
  raises the same `sc_req_item` catalog item for the same clerk, and its work notes record the callback to the number on
  the vendor master file and a treasury second approval; Closed Complete. Same table, same field set as row 11. The
  difference is in the content: who confirmed the change and how, and the sender's history.
- **A user's own inbox rule (same operation, same parameters).** A sales employee creates a rule from the office egress
  that moves a trade-show newsletter sender's mail to a "Newsletters" folder, marks it read and stops processing. Same
  `New-InboxRule` parameters (Name, From, MoveToFolder, MarkAsRead, StopProcessingRules), same severity. The difference:
  the folder is one the user made and named, the sender is a newsletter, the address is the office, the name is words.
- **The supplier's genuine reply (row 12)** and **the clerk's own morning sign-in** from the office on the compliant
  workstation are benign rows of the same shape as rows 8 and 3/4.

## 6. Pivots

| Value | Rows |
|---|---|
| Entra sessionId S1 = UAL `AppAccessContext.AADSessionId` | 3, 4, 5, 9 |
| Replay address 203.0.113.142 | 4, 5, 6, 7, 9 |
| Lure InternetMessageId (one NetworkMessageId for two recipients) and the clicked URL | 1 (x2), 2 |
| Forward InternetMessageId | 9, 10 |
| Supplier address accounts@kestrelfreight.example | 6 (rule From), 12 (delivered reply) |
| Look-alike domain kestrel-freight.example | 8, 11 (work notes) |
| Invoice KF-20931 | 8, 9, 10, 11, 12 |
| Clerk UPN | 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 (sender), 11 (requested_for) |

## 7. Roles in the team

- **Tier-1** sees the risky sign-in (medium, `unfamiliarFeatures`, OfficeHome, hosting address, no device id) and the
  Sentinel alert on the inbox rule. The trap: a second `New-InboxRule` in the same shift, from the office, moving a
  newsletter to "Newsletters" with Mark as read. Shape is identical; the folder, sender, address and name are not.
- **Tier-2** links the rule to the sign-ins (same address as the replay, same session id as the OfficeHome sign-in),
  finds the look-alike mail and the forward sent from the same session, and the recipient of the forward.
- **Tier-3** scopes: which items were read (two InternetMessageIds) and sent (one forward), whether the lure's second
  recipient clicked (no click, no sign-in), whether any other mailbox has a rule or sign-in from either address, and
  that the real supplier's reply was hidden.
- **SOC Manager** is asked to approve: hold the Kestrel bank change and the KF-20931 payment with Finance, revoke the
  clerk's sessions and reset the password, remove the rule, block the look-alike domain. The hard call: the invoice is due
  in today's run; holding it delays a real supplier's payment (and the real supplier is already asking about it, row 12),
  while releasing it pays the attacker. IC3's advice (S9) is a recall request through the bank at once if money has
  moved; the Kill Chain froze funds in 66% of 2024 requests (S10), so speed matters either way.

## 8. Variety and re-homing

Attacker addresses (203.0.113.60, 198.51.100.73, 203.0.113.142, 198.51.100.188) and the attacker domains
(`docvault-share.example`, `kestrel-freight.example`) are re-drawn per render by `variation.ts`; the real supplier
domains appear in benign rows and are never re-drawn. The office egress is the authored `OFFICE_EGRESS`, re-homed with
`officeEgress`. People: the clerk is the seat; the Vendor Master analyst (s.patel), the colleague (m.levi) and the sales
employee (a.kaplan) are mapped onto the company's own roster on medcore and globallogis.
