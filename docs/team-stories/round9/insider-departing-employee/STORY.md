# Departing employee takes supplier files: story brief

Family `insider-departing-employee` (category: insider, mapped in `src/lib/team/storyCategory.ts`).
Code: `src/app/(app)/dashboard/team-round9/insider-leaver.ts`, test next to it. Sources S1 ... S20 are in `evidence.json`.

| Variant | Story id | Mode | Complexity | Companies | Seat |
|---|---|---|---|---|---|
| Team Training | `insider-leaver-supplier-contracts` | team (`teamOnly`) | foundation | nexacorp, medcore, globallogis | finance |

No single-player twin (owner brief): the single-player catalog already holds five insider stories.

## 0. One-family plan (author mode, round 9)

**Coverage.** The Team Training pool had no classic departing-employee data theft story. Every insider story in the
catalog is single-player: "Insider: Bulk Finance Downloads and Removable Media", "Insider Data Theft - Deal Models to
Personal Email" (nexacorp chain c), "Insider Data Theft - Patient Records via USB" (medcore chain b), "Disgruntled
Employee - Bulk Customer Database Theft" (globallogis chain c) and "Departing Employee - Sales Files Consolidated in
Claude Enterprise" (`ai-claude-enterprise-departure`). Status: missing in the team pool.

**How this one differs.** Department and data: procurement (supplier rate cards, a tender bid evaluation, a pricing
schedule, a negotiation playbook), not finance models, patients, customers or sales accounts. Collection: the OneDrive
sync client pulling a whole SharePoint library (`FileSyncDownloadedFull`), not browser downloads, a database or an AI
workspace. Exfiltration: a personal Google Drive upload plus two attachments mailed to a personal Gmail address; no
USB. Analyst's task: tie a DLP alert back to a resignation record and a library sync, and tell it apart from an
auditor's approved sync and a colleague's legitimate DLP match to a supplier.

**Data sources.** All have native modules: Microsoft 365 Unified Audit Log (`m365`: SharePoint file operations,
Exchange mailbox `Send`, Purview DLP `DlpRuleMatch`), Workday activity log (`workday`, no card yet, see the module),
the company's EDR (`mde`, `sentinelone`, Sophos rendered as `sysmon`), the company's firewall (`paloalto`,
`checkpoint`, `cisco_ftd`). Emitters: `m365Operation`, `csFile` (re-vendored), `panConnection` (re-vendored); the DLP
record is built in the story file because `m365Dlp` writes keys the native DLP converter does not read.

**How the team reaches it.** Workplace telemetry only (Microsoft 365, endpoint, firewall, HR): no Environment platform
is needed (`platformsOfEvent`). Live-SOC companies: nexacorp, medcore, globallogis (the Microsoft 365 companies that
have a finance seat; rocketstack is Google Workspace, quantumbank's stack has no `o365` source). A named organization
is offered it on its default environment at the easy and medium shifts (foundation), as the test checks.

## 1. Real cases and figures this story is built on

| Case or source | What happened | What the story takes from it |
|---|---|---|
| US v. Linwei Ding (Google, 2024 to 2026; S18) | More than 500 files of confidential AI material copied into notes on a company laptop, converted to PDF and uploaded from Google's own network to personal cloud accounts over about a year; more uploads to a personal Google Drive weeks before he resigned; the company's DLP did not flag the method. | The upload to a personal cloud store from the office network, close to the resignation; the firewall sees a session, not file names. |
| Waymo v. Uber and US v. Levandowski (S17) | About 9.7 GB of confidential project files downloaded to a laptop in the months before the engineer left to found a competitor; civil settlement, guilty plea to one count, 18-month sentence. | Bulk pull of a whole repository to the laptop shortly before leaving; scope is measured by what was synced. |
| Proofpoint, departing employee at a law firm (S16) | An employee who had accepted a job at a competitor mailed a large volume of sensitive documents as attachments to a personal account on the last day; caught by email DLP that knew the normal pattern. | The mail channel and the DLP alert as the first visible signal; recipient domain is the deciding fact. |
| Proofpoint v. former employee (S19) | A departing sales employee carried sales-enablement documents on a USB device to a competitor; the company learned months later and sued. | The legal path (civil action) the Manager must keep open: preserve evidence before acting. Channel deliberately not reused (no USB here). |
| Proofpoint Data Loss Landscape 2024 (S15) | 87% of anomalous file exfiltration in cloud tenants over nine months was caused by departing employees; 1% of users caused 88% of data loss events. | Why the resignation is the context a SOC must pull in. |
| Microsoft Purview Insider Risk, "Data theft by departing users" (S4, S5) | Scores SharePoint downloads and copying to personal cloud storage and messaging near the resignation and end dates, triggered by the HR connector's ResignationDate / LastWorkingDate. | The detection logic Tier-2 reproduces by hand: resignation + bulk SharePoint + personal destinations. |
| CISA, detecting insider threats (S20) | Insider acts are rarely spontaneous; detection needs human and technical elements and a multidisciplinary response. | The HR and legal side of the Manager's decision. |

## 2. Premise

A financial analyst on the procurement team (the company's finance seat) resigned two days ago in Workday; the last
working day is less than two weeks after the notice, and until then the person keeps full access. On a weekday evening at the
office, after colleagues have left, the OneDrive sync client on the analyst's desk pulls six files of the Procurement
site's Supplier Contracts library down to the laptop: the 2027 supplier rate cards, an IT services tender bid
evaluation, the preferred-supplier pricing schedule, the facilities contract renewals tracker, the FY27 negotiation
playbook and the Q3 supplier scorecards. The files are zipped on the desktop with Windows' built-in compression; a
96-second HTTPS session to Google Drive (the company runs Microsoft 365 and has no Google tenant) carries about the
zip's size out; and a message from Outlook with two of the files goes to a personal Gmail address. Purview DLP matches
that message. The person wants a head start at a new employer (undisclosed); nothing is hacked, every action uses the
person's own legitimate access.

## 3. Kill chain

Times are authored offsets from the evening start (T0); the team feed re-times every row.

| Step | What happens | ATT&CK | Source (native) | Operation | Actor as the log prints it | Address | What this row alone tells |
|---|---|---|---|---|---|---|---|
| r9lv01 (context, T0 - 2 days) | The analyst submits a voluntary resignation | none | Workday activity log | task `Resign` (`activityAction` WRITE) | `systemAccount` j.chen | none | The person is leaving; end date in the descriptor |
| r9lv06 to r9lv11 (T0 to T0+1 min) | Sync client downloads 6 files of the library | T1213.002 Collection | M365 UAL, RecordType 6 | `FileSyncDownloadedFull` | `UserId` j.chen@... | `ClientIP` office egress | A sync client (`Microsoft SkyDriveSync`) pulled this file of Procurement/Supplier Contracts to a managed device |
| r9lv12 (T0+8) | Zip written on the desktop by explorer.exe | T1560 Collection | EDR file event (`DeviceFileEvents` FileCreated / S1 File Creation / Sysmon 11) | FileCreated | j.chen on the finance desk | desk's address | An 18.6 MB archive named after the library appeared on the desktop |
| r9lv13 (T0+13) | Session to drive.google.com, 18,977,402 bytes sent | T1567.002 Exfiltration | Firewall (PAN TRAFFIC end / Check Point / FTD 430003) | session end, app Google Drive | `srcuser` j.chen | desk -> Google | About the zip's size left to a storage service the company does not use |
| r9lv14 (T0+21) | Outlook sends a message with 2 attachments | T1048 Exfiltration | M365 UAL, RecordType 2 | `Send` | `UserId` / `MailboxOwnerUPN` j.chen | `ClientIP` office egress | Which files were attached and the Message-ID; not the recipient |
| r9lv15 (T0+21) | DLP rule matches that message | T1048 Exfiltration | M365 UAL DLP, RecordType 13 | `DlpRuleMatch` | `UserId` j.chen, `UserKey` DlpAgent | none | Recipient `jchen.home@gmail.com` (re-homed per company), 37 supplier contract references, notify only |

ATT&CK: T1213.002 (Data from Information Repositories: Sharepoint), T1560 (Archive Collected Data: the built-in
Windows compression is not a separate utility, so the parent is used), T1567.002 (Exfiltration to Cloud Storage),
T1048 (Exfiltration Over Alternative Protocol: S8 names SMTP and Exchange; Splunk's O365 DLP detection maps DLP rule
matches to T1048 and T1567, S7). All four are in the library.

## 4. What is deliberately not logged

| Not in the feed | Why | How the story stays investigable |
|---|---|---|
| The files inside the zip, and what was uploaded to Google Drive | The firewall decrypts no TLS here; it records host, application and byte counts only. The Drive upload API (S12) is `www.googleapis.com/upload/drive/v3/...` but no product in this stack logs URL paths of an encrypted session. Endpoint DLP (cloud upload audit) is not deployed in the story's stack. | The zip's name (the library), its size (18,604,233 bytes) against 18,977,402 bytes sent in one session minutes later, from the same desk and user. Tier-3 states the upload as "an archive of about that size", not as a file list. |
| The mail's recipient on the `Send` record | The Exchange mailbox audit `Item` has subject, attachments, Message-ID and folder, not recipients (S2, S6 real record). | The DLP record carries `ExchangeMetaData.To` and the same Message-ID. |
| Message body, file contents | No audit source records content; `SensitiveInfoDetectionIsIncluded` is false. | The sensitive information type and its count in the DLP record. |
| Opening the files locally after sync | File reads are not in the stack's endpoint telemetry. | Not needed for the story. |
| The resignation's reason or new employer | HR data, not a log. | Verify with IT on the Workday row returns HR's statement (genuine resignation, no destination disclosed). |

## 5. The benign look-alikes

1. **Approved audit sync (r9lv02, r9lv03).** s.patel (Internal Audit) syncs two files of the same library with the same
   sync client, same `FileSyncDownloadedFull` shape and level (low), from the office, in the afternoon. Verify with IT
   returns request RITM0081734 (annual supplier-contract review, approved by the head of Procurement, offline copy for
   the audit file). The leaver's sync rows return "no request on file; site member, no ticket needed for access".
2. **Legitimate DLP match (r9lv04, r9lv05).** m.levi sends a countersigned facilities agreement to the supplier it
   belongs to. Same policy, same rule, same High severity, same `Send` and `DlpRuleMatch` shape. The trap is real: two
   High DLP alerts from the same rule in one shift. They differ only by context: a supplier domain on the Procurement
   register versus a personal Gmail address, 4 versus 37 matches, and a resignation behind one of them.

## 6. The pivots

| Value | Rows |
|---|---|
| Leaver's UPN (re-homed to the company's finance seat) | r9lv01 (worker), r9lv06 to r9lv11, r9lv12 (account), r9lv13 (srcuser), r9lv14, r9lv15 |
| Finance desk host and its address | r9lv12, r9lv13 |
| Library URL `.../sites/Procurement/Shared Documents/Supplier Contracts` and the sync client string | r9lv02, r9lv03 (look-alike), r9lv06 to r9lv11 |
| Attachment names = synced file names (`Supplier_Rate_Cards_2027.xlsx`, `Negotiation_Playbook_FY27.docx`) | r9lv06, r9lv10, r9lv14 |
| Message-ID of the leaver's mail | r9lv14 (`Item.InternetMessageId`), r9lv15 (`ExchangeMetaData.MessageID`, `ObjectId`) |
| Message-ID of the colleague's mail | r9lv04, r9lv05 |
| Archive size 18,604,233 bytes vs 18,977,402 bytes sent | r9lv12, r9lv13 |
| Office egress address (M365 records) | every M365 row |

## 7. Roles in the team

- **Tier-1** sees two High "data policy" alerts from the same rule. The first sign is the one to a gmail.com recipient
  with 37 matches; the supplier one is closed as a false positive after checking the domain (Verify with IT confirms
  the supplier and the PO). Escalate the Gmail one.
- **Tier-2** pivots on the sender: the Workday resignation (Verify with IT: genuine, still employed, last day less than two weeks
  away), six `FileSyncDownloadedFull` records of the Procurement library from the same account minutes before, with no
  request on file, and the attachments being two of those files. Establishes: departing employee, bulk sync, personal
  destination. Separates the auditor's sync (approved, two files, afternoon).
- **Tier-3** scopes what left: two named files by mail (to the personal address, message not blocked); an archive named
  after the library, 18.6 MB, written at the desk, then 18.98 MB sent to Google Drive from the same desk and user in one
  session. Scope statement: the six synced files are all on the laptop; two certainly left by mail; an archive of the
  library's size very likely left to a personal Google Drive (content not logged).
- **SOC Manager** is asked to approve containment on the account and the desk: disable the account or revoke sessions,
  isolate or collect the laptop, place the mailbox and OneDrive on hold, block Google Drive uploads. The hard call: the
  person is still an employee with a legitimate role and full access for up to two more weeks; nothing was hacked;
  disabling the account or confronting them is an HR and legal action (employment law, a possible civil claim, evidence
  preservation first) and tips them off; doing nothing lets more leave. The Google Drive account is personal: the
  company cannot delete what is there; recovery goes through legal (a demand letter or a court order). The defensible
  answer is preserve first (hold, forensic copy of the laptop), coordinate with HR and Legal, then cut access in a
  controlled step (early garden leave), not a silent unilateral disable.

## 8. Variety

The leaver is drawn from the company's finance seats (nexacorp j.chen or r.avraham, medcore j.vandijk, globallogis
p.brandt) with their own desk; the personal address follows the person (`<name>.home@gmail.com`); the company's own
SharePoint tenant, office egress, EDR and firewall render the rows. The only public addresses are the office egress
(documentation range) and a Google address (a real service used for that service, allowed by R5).
