# Departing employee takes supplier files: verification

Story: `insider-leaver-supplier-contracts` (team only, foundation). Sources S1 ... S20 are in `evidence.json`; every row
has a ledger entry there. Appendix A is the team variant as a trainee reads it: `buildTeamTimeline("nexacorp", "easy",
"verify-insider-leaver-supplier-contracts", <id>)`, each story row passed through `nativeView` (throwaway test, deleted
before the commit). The same rows were rendered for medcore (SentinelOne, Check Point) and globallogis (Sophos shown as
Sysmon, Cisco FTD): 15 of 15 native, 0 `validateNative` violations on each company.

## Level 1: each log on its own

| Record | Operation real and spelled as the product spells it | Would the source record it | Fields and values |
|---|---|---|---|
| Workday activity (r9lv01) | task `Resign` (Workday's own task name, module `taskOf`) | yes: a worker's task run is a user activity record | module fields only (`requestTime`, `systemAccount`, `taskId`, `taskDisplayName`, `activityAction`, `deviceType`, `sessionId`, `target.*`); no new field |
| UAL RecordType 6 (r9lv02, r9lv03, r9lv06 to r9lv11) | `FileSyncDownloadedFull`: "User downloaded a file to their computer from a SharePoint document library or OneDrive using OneDrive sync app (OneDrive.exe)" (S1) | yes, SharePoint file activities are audited | SharePoint base and file-operation fields (S2, card S7, S6 real `FileUploaded` record): `ObjectId` full URL, `SiteUrl`, `SourceRelativeUrl`, `SourceFileName`, `SourceFileExtension`, `ItemType` File, `UserKey` `i:0h.f|membership|...@live.com`, `GeoLocation` data-residency code, `IsManagedDevice` true, sync-client `UserAgent`. No `ResultStatus` (SharePoint file ops omit it, card) |
| UAL RecordType 2 (r9lv04, r9lv14) | `Send` (S1, S3) | yes: `Send` is audited by default for owner sign-ins (S3 table, Owner column) | mailbox schema (S2): `MailboxOwnerUPN`, `LogonType` 0, `ClientInfoString` `Client=MSExchangeRPC` (card value list), `Item.Subject`, `Item.Attachments` in the real `name (Nb)` form (S6), `Item.InternetMessageId`, `ParentFolder.Path` `\Sent Items`. No recipient field: the real record has none (S6) |
| UAL DLP RecordType 13 (r9lv05, r9lv15) | `DlpRuleMatch` (S2) | yes, Exchange DLP with a unified DLP policy (S2: RecordType 13 ComplianceDLPExchange) | DLP schema (S2): `IncidentId`, `PolicyDetails[].PolicyId/PolicyName/Rules[]`, `Rules[].RuleId/RuleName/Actions/Severity/RuleMode/ConditionsMatched.SensitiveInformation[]`, `SensitiveInfoDetectionIsIncluded` false, `ExchangeMetaData.MessageID/From/To/CC/BCC/Subject/Sent/RecipientCount`. Values from the real record (S6): `RuleMode` `Enable`, `Actions` subset of `BlockAccess, NotifyUser, GenerateIncidentReport` (this rule notifies and reports, no block), `ObjectId` = the Message-ID, `Sent` the send time |
| EDR file event (r9lv12) | Defender `DeviceFileEvents` `FileCreated`; SentinelOne `File Creation`; Sysmon EID 11 for the Sophos estate (engine mapping) | yes: file creation by explorer.exe in a user folder | repo cards edr-defender-endpoint.md, edr-sentinelone.md, host-sysmon.md; column semantics S14 |
| Firewall session (r9lv13) | PAN-OS `TRAFFIC` subtype `end` (S13); Check Point Application Control; FTD 430003 connection end | yes: an allowed session end record | `bytes_sent` client-to-server (S13), `srcuser` (S13), `app`, `category` `online-storage-and-backup`, `elapsed`, `session_end_reason`; Check Point and FTD fields from the repo cards via the shared firewall table |

Nothing the product never emits: no Wazuh envelope, no verdict field, no geolocation in UAL records, no recipient on
the `Send` record, no URL path on an undecrypted session.

## Level 2: the logs as a story

**Can Tier-1 find the first sign without knowing the answer, and is the look-alike a real trap?** Yes. The feed has two
High "data policy" alerts from the same policy and rule, minutes apart. Severity, rule and record shape are identical;
the reader must open the record: one recipient is `contracts@corvane-facilities.co.uk` with 4 matches, the other a
personal `@gmail.com` address with 37. Verify with IT closes the supplier one (current supplier, PO-44187). A beginner
can make this call from one field, which is right for a foundation story.

**Can every kill-chain step be proven from the rows, and do the pivots match?** Yes (the round test checks each):
resignation (r9lv01) -> six `FileSyncDownloadedFull` records by the same UPN on one library with the sync client ->
an archive named after the library on that person's desk -> one session from that desk and user to Google Drive
carrying 18,977,402 bytes (the archive is 18,604,233; overhead under 5%) -> a `Send` whose two attachments are two of
the synced file names -> the DLP record with the same Message-ID (`ExchangeMetaData.MessageID` and `ObjectId`) naming
the Gmail recipient. The look-alike pairs carry their own Message-ID pair.

**Is the order physically possible?** Yes: files are synced before they are zipped, zipped before the upload, synced
before they are attached; the DLP match comes after the `Send` and its `Sent` time equals the `Send` record's
`CreationTime` even after the feed re-spaces the rows (the DLP converter now reads an authored `ExchangeMetaData.Sent`,
which the story's time map carries; asserted in the test). Six files in about a minute is the sync client's pace, not a
person clicking. The resignation precedes everything.

**Does any row contradict another?** No. One UPN per person, one desk and address for the endpoint and firewall rows,
the office egress on every Microsoft 365 record (the converter maps a private address to the company egress), one
SharePoint tenant per company. On medcore and globallogis the person, desk, domain, tenant and personal address all
re-home together (checked in the renders: j.vandijk / WS-MED-FIN-03, p.brandt / WS-GL-ACC-07, `<name>.home@gmail.com`).

**Is there a claim no row shows?** Descriptions state only row contents. The brief's statement that the upload
"very likely" carried the archive is labelled as an inference (size and timing), because no row shows file names in
the upload; STORY.md section 4 says so.

**Would the real product raise this alert with this wording?** The alert is the DLP rule match itself, as the audit log
records it; the rule name and policy are customer-defined text. The team feed shows it as "Data policy alert for
<user>" (the engine's neutral title). No vendor alert title is invented.

## Gates

Run on branch feat/r9-leaver (base origin/main 1f8f9f7a), `--maxWorkers=3`, on a heavily loaded machine.

| Gate | Result |
|---|---|
| `tsc --noEmit` | exit 0 |
| round test `team-round9/insider-leaver.test.ts` | 9 / 9 passed |
| vitest `src/lib/team` | 83 files, 1570 passed, 1 skipped (pre-existing skip) |
| vitest `src/lib/qa` without technicalIntegrity | 3 files, 65 passed |
| vitest `src/lib/qa/technicalIntegrity.test.ts` alone | 11 / 11 passed (an earlier run timed out under load and was re-run on its own) |
| vitest `src/lib/logs/native` | 69 files, 558 passed (an earlier run had six 20 s timeouts under load; clean on re-run) |
| vitest `src/lib/logs/realism` | 2 files, 5 passed |
| vitest `src/lib/mitre` | 1 file, 5 passed |
| vitest `src/app/(app)/dashboard` | 37 files, 374 passed |
| `npm run validate:logs` | PASS, no new field violations |
| `npm run validate:feed` | PASS |
| `npm run validate:feed:integrity` | 2245 violations (D-01 9, D-02 2236), identical to the base branch measured with `git stash -u`: not raised |
| `npx next build` | exit 0 |
| `npm run check:client-answers` | PASS (427 files, no answer key or solo story in client chunks) |

Fixes the gates forced: the Workday resignation row was added to the Verify-with-IT test's list of authorised incident steps
(a genuine HR record, as `aicld1`); the two `Send` rows now carry the office egress that Exchange Online records; the two
DLP rows carry no address, because a DLP rule match has none.

## Appendix A: team variant as rendered (nexacorp, easy, compact native fields)

```
--- r9lv01__10 2026-01-01T08:02:38.992Z Workday sev=informational :: r.avraham changed account settings
    {"requestTime": "2026-01-01T08:02:38.992Z", "taskDisplayName": "Resign", "systemAccount": "r.avraham", "target.descriptor": "Resignation: R. Avraham (WD-0071164) on 01/11/2026"}
--- r9lv02__12 2026-01-01T08:03:09.598Z Microsoft 365 sev=low :: s.patel called FileSyncDownloadedFull (SharePoint)
    {"CreationTime": "2026-01-01T08:03:09", "Operation": "FileSyncDownloadedFull", "UserId": "s.patel@nexacorp.com", "ClientIP": "192.0.2.150", "SourceFileName": "Supplier_Scorecards_Q3.xlsx", "UserAgent": "Microsoft SkyDriveSync 25.180.0914.0001 ship; Windows NT 10.0 (26100)"}
--- r9lv03__14 2026-01-01T08:03:41.832Z Microsoft 365 sev=low :: s.patel called FileSyncDownloadedFull (SharePoint)
    {"CreationTime": "2026-01-01T08:03:41", "Operation": "FileSyncDownloadedFull", "UserId": "s.patel@nexacorp.com", "ClientIP": "192.0.2.150", "SourceFileName": "Facilities_Contract_Renewals_Tracker.xlsx", "UserAgent": "Microsoft SkyDriveSync 25.180.0914.0001 ship; Windows NT 10.0 (26100)"}
--- r9lv04__16 2026-01-01T08:04:12.015Z Microsoft 365 sev=low :: m.levi sent an email
    {"CreationTime": "2026-01-01T08:04:12", "Operation": "Send", "UserId": "m.levi@nexacorp.com", "ClientIP": "192.0.2.150", "ClientInfoString": "Client=MSExchangeRPC", "Item.Subject": "Countersigned FM services agreement", "Item.Attachments": "Corvane_FM_Services_Agreement_countersigned.pdf (499958b)", "Item.InternetMessageId": "<AM6PR04MB52117B0D4E2A61C98F35D0A4B7E2@AM6PR04MB5211.eurprd04.prod.outlook.com>"}
--- r9lv05__17 2026-01-01T08:04:26.164Z Microsoft 365 sev=high :: Data policy alert for m.levi
    {"CreationTime": "2026-01-01T08:04:26", "Operation": "DlpRuleMatch", "UserId": "m.levi@nexacorp.com", "ExchangeMetaData": {"MessageID": "<AM6PR04MB52117B0D4E2A61C98F35D0A4B7E2@AM6PR04MB5211.eurprd04.prod.outlook.com>", "To": ["contracts@corvane-facilities.co.uk"], "Sent": "2026-01-01T08:04:12"}, "Rule": "Supplier contract references sent outside the organization", "Severity": "High", "Count": 4}
--- r9lv06__19 2026-01-01T08:04:58.056Z Microsoft 365 sev=low :: r.avraham called FileSyncDownloadedFull (SharePoint)
    {"CreationTime": "2026-01-01T08:04:58", "Operation": "FileSyncDownloadedFull", "UserId": "r.avraham@nexacorp.com", "ClientIP": "192.0.2.150", "SourceFileName": "Supplier_Rate_Cards_2027.xlsx", "UserAgent": "Microsoft SkyDriveSync 25.180.0914.0001 ship; Windows NT 10.0 (26100)"}
--- r9lv07__21 2026-01-01T08:05:30.276Z Microsoft 365 sev=low :: r.avraham called FileSyncDownloadedFull (SharePoint)
    {"CreationTime": "2026-01-01T08:05:30", "Operation": "FileSyncDownloadedFull", "UserId": "r.avraham@nexacorp.com", "ClientIP": "192.0.2.150", "SourceFileName": "IT_Services_Tender_2026_Bid_Evaluation.xlsx", "UserAgent": "Microsoft SkyDriveSync 25.180.0914.0001 ship; Windows NT 10.0 (26100)"}
--- r9lv08__23 2026-01-01T08:06:02.049Z Microsoft 365 sev=low :: r.avraham called FileSyncDownloadedFull (SharePoint)
    {"CreationTime": "2026-01-01T08:06:02", "Operation": "FileSyncDownloadedFull", "UserId": "r.avraham@nexacorp.com", "ClientIP": "192.0.2.150", "SourceFileName": "Preferred_Supplier_Pricing_Schedule.xlsx", "UserAgent": "Microsoft SkyDriveSync 25.180.0914.0001 ship; Windows NT 10.0 (26100)"}
--- r9lv09__25 2026-01-01T08:06:35.354Z Microsoft 365 sev=low :: r.avraham called FileSyncDownloadedFull (SharePoint)
    {"CreationTime": "2026-01-01T08:06:35", "Operation": "FileSyncDownloadedFull", "UserId": "r.avraham@nexacorp.com", "ClientIP": "192.0.2.150", "SourceFileName": "Facilities_Contract_Renewals_Tracker.xlsx", "UserAgent": "Microsoft SkyDriveSync 25.180.0914.0001 ship; Windows NT 10.0 (26100)"}
--- r9lv10__27 2026-01-01T08:07:07.644Z Microsoft 365 sev=low :: r.avraham called FileSyncDownloadedFull (SharePoint)
    {"CreationTime": "2026-01-01T08:07:07", "Operation": "FileSyncDownloadedFull", "UserId": "r.avraham@nexacorp.com", "ClientIP": "192.0.2.150", "SourceFileName": "Negotiation_Playbook_FY27.docx", "UserAgent": "Microsoft SkyDriveSync 25.180.0914.0001 ship; Windows NT 10.0 (26100)"}
--- r9lv11__29 2026-01-01T08:07:38.724Z Microsoft 365 sev=low :: r.avraham called FileSyncDownloadedFull (SharePoint)
    {"CreationTime": "2026-01-01T08:07:38", "Operation": "FileSyncDownloadedFull", "UserId": "r.avraham@nexacorp.com", "ClientIP": "192.0.2.150", "SourceFileName": "Supplier_Scorecards_Q3.xlsx", "UserAgent": "Microsoft SkyDriveSync 25.180.0914.0001 ship; Windows NT 10.0 (26100)"}
--- r9lv12__30 2026-01-01T08:07:56.069Z Microsoft Defender for Endpoint sev=low :: explorer.exe created Procurement - Supplier Contracts.zip on WS-FIN-1193
    {"category": "AdvancedHunting-DeviceFileEvents", "Timestamp": "2026-01-01T08:07:56.0699146Z", "DeviceName": "WS-FIN-1193", "ActionType": "FileCreated", "FolderPath": "C:\\Users\\r.avraham\\Desktop\\Procurement - Supplier Contracts.zip", "FileSize": 18604233, "InitiatingProcessFileName": "explorer.exe", "InitiatingProcessAccountName": "r.avraham"}
--- r9lv13__32 2026-01-01T08:08:26.385Z Palo Alto Networks sev=low :: WS-FIN-1193 connected to drive.google.com
    {"time_generated": "2026/01/01 08:08:26", "src": "10.10.20.123", "srcuser": "nexacorp\\r.avraham", "dst": "142.250.187.206", "app": "google-drive-web", "bytes_sent": "18977402", "elapsed": "96", "category": "online-storage-and-backup"}
--- r9lv14__34 2026-01-01T08:08:58.862Z Microsoft 365 sev=low :: r.avraham sent an email
    {"CreationTime": "2026-01-01T08:08:58", "Operation": "Send", "UserId": "r.avraham@nexacorp.com", "ClientIP": "192.0.2.150", "ClientInfoString": "Client=MSExchangeRPC", "Item.Subject": "files", "Item.Attachments": "Supplier_Rate_Cards_2027.xlsx (345152b); Negotiation_Playbook_FY27.docx (47169b)", "Item.InternetMessageId": "<DB9PR04MB8462F3A71C0E94B2D65A18E7C3D9@DB9PR04MB8462.eurprd04.prod.outlook.com>"}
--- r9lv15__36 2026-01-01T08:09:30.976Z Microsoft 365 sev=high :: Data policy alert for r.avraham
    {"CreationTime": "2026-01-01T08:09:30", "Operation": "DlpRuleMatch", "UserId": "r.avraham@nexacorp.com", "ExchangeMetaData": {"MessageID": "<DB9PR04MB8462F3A71C0E94B2D65A18E7C3D9@DB9PR04MB8462.eurprd04.prod.outlook.com>", "To": ["ravraham.home@gmail.com"], "Sent": "2026-01-01T08:08:58"}, "Rule": "Supplier contract references sent outside the organization", "Severity": "High", "Count": 37}
```
