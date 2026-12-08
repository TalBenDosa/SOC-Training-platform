/**
 * Team Training round 9, insider family `insider-departing-employee` (TEAM ONLY, no single-player twin: the
 * single-player catalog already holds five insider stories). Brief, kill chain, sources and verification:
 * docs/team-stories/round9/insider-departing-employee/.
 *
 *   team  insider-leaver-supplier-contracts  (foundation)
 *     A finance analyst who works on the procurement team has resigned (Workday). One evening at the office the
 *     OneDrive sync client pulls the Procurement site's Supplier Contracts library down to the laptop, the files are
 *     zipped on the desktop, a session to Google Drive (a service the company does not use) carries about the zip's
 *     size out, and an Outlook message with two of the files goes to a personal Gmail address. Purview DLP matches the
 *     message (the trigger Tier-1 sees).
 *
 * Look-alikes, same operation and same shape: an internal auditor syncs files of the same library under an approved
 * request, and a colleague mails a signed contract to the supplier it belongs to, which matches the same DLP rule.
 *
 * Modelled on public departing-employee cases (STORY.md section 0): files moved to personal cloud storage before
 * resigning (US v. Linwei Ding, 2024 to 2026), files taken onto a personal device before leaving for a competitor
 * (Waymo and US v. Levandowski), sensitive attachments mailed to a personal account on the last day (Proofpoint's
 * law-firm case), and Proofpoint's 2024 finding that departing employees caused 87% of anomalous file exfiltration
 * in cloud tenants. Microsoft's own "Data theft by departing users" Insider Risk template scores exactly these
 * activities from the HR resignation date (SharePoint downloads, personal cloud storage, email).
 *
 * Field sources: Office 365 Management Activity API schema (SharePoint file operation, Exchange mailbox and DLP
 * schemas; RecordType 6, 2, 13), Purview audit activities (FileSyncDownloadedFull, Send), Purview mailbox auditing
 * (Send audited by default for owners), Elastic o365 pipeline fixtures (real DlpRuleMatch, FileUploaded and Exchange
 * item records), PAN-OS traffic log fields, Defender for Endpoint DeviceFileEvents (card), Workday activity log
 * (native module).
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import type { AiStoryDef } from "../ai-stories/wave2";
import { m365Operation } from "@/lib/sim/emitters/m365";
import { benign, conn, CX, fileRow, OFFICE_EGRESS, withIncident } from "../ai-stories/wave4-shared";

const at = (base: string) => { const b = Date.parse(base); return (min: number) => new Date(b + min * 60_000).toISOString(); };
const T = at("2026-11-17T18:00:00Z");

/** The leaver: a finance seat (instantiateStory draws the person and the desk from the company's finance seats). */
const LEAVER = { user: "j.chen@nexacorp.com", host: "WS-FIN-2847", ip: "10.10.20.14" };
/** Internal Audit, syncing the same library under an approved request. */
const AUDITOR = { user: "s.patel@nexacorp.com", ip: "10.10.20.61" };
/** Operations colleague who sends a countersigned contract to the supplier it belongs to. */
const COLLEAGUE = { user: "m.levi@nexacorp.com" };
/** Exchange Online sees a desk in the office through the company NAT egress, so the mail rows carry that address. */

const SITE = "https://nexacorp.sharepoint.com/sites/Procurement/";
const LIB = "Shared Documents/Supplier Contracts";
/** The OneDrive sync client of a Windows 11 desk, as both sync sessions show it. */
const SYNC_UA = "Microsoft SkyDriveSync 25.180.0914.0001 ship; Windows NT 10.0 (26100)";
const PERSONAL = "jchen.home@gmail.com";
const SUPPLIER = "contracts@corvane-facilities.co.uk";
const ZIP = "C:\\Users\\j.chen\\Desktop\\Procurement - Supplier Contracts.zip";
const ZIP_SIZE = 18_604_233;
const DLP_POLICY = "Procurement Confidential - External Email";
const DLP_RULE = "Supplier contract references sent outside the organization";
const SIT = "Supplier Contract Reference";

/** One file the OneDrive sync client downloaded from the library (RecordType 6, FileSyncDownloadedFull). */
function synced(o: { id: string; ts: string; user: string; ip: string; file: string; severity: TelemetryEvent["severity"]; attack: boolean; description: string }): TelemetryEvent {
  return m365Operation({
    companyId: CX, id: o.id, ts: o.ts, user: o.user, srcIp: o.ip, operation: "FileSyncDownloadedFull", workload: "SharePoint",
    objectId: `${SITE}${LIB}/${o.file}`, fileName: o.file, siteUrl: SITE, userAgent: SYNC_UA,
    extra: { SourceRelativeUrl: LIB, ItemType: "File", IsManagedDevice: "true" },
    severity: o.severity, ...(o.attack ? { mitre: "T1213.002", tactic: "Collection" } : {}), description: o.description,
  });
}

/** A message sent from the owner's Outlook (Exchange mailbox audit, RecordType 2, Send: audited by default for owners). */
function sent(o: { id: string; ts: string; user: string; ip: string; subject: string; attachments: string[]; messageId: string; attack: boolean; description: string }): TelemetryEvent {
  const e = m365Operation({
    companyId: CX, id: o.id, ts: o.ts, user: o.user, srcIp: o.ip, operation: "Send", workload: "Exchange", eventType: "email_sent",
    extra: { ClientInfoString: "Client=MSExchangeRPC" },
    severity: "low", ...(o.attack ? { mitre: "T1048", tactic: "Exfiltration" } : {}), description: o.description,
  });
  return { ...e, raw: { ...e.raw, "email.subject": o.subject, "email.attachment.name": o.attachments.join(", "), "email.message_id": o.messageId } };
}

/**
 * The Purview DLP rule match for that message (DLP schema, RecordType 13): the policy and rule, the rule's
 * severity and actions (vocabulary of a real record: BlockAccess, NotifyUser, GenerateIncidentReport), the
 * sensitive information type and its count, and ExchangeMetaData with the recipient and the same Message-ID as
 * the Send record. The rule notifies and reports; it does not block.
 */
function dlpMatch(o: { id: string; ts: string; sentTs: string; user: string; to: string; subject: string; messageId: string; count: number; attack: boolean; description: string }): TelemetryEvent {
  return {
    id: o.id, ts: o.ts, source: "o365", vendor: "Microsoft 365 Unified Audit Log", event_type: "dlp_alert", severity: "high",
    // A DLP rule match carries no client address (DLP schema): the row has none either.
    user_email: o.user, is_detection: true,
    ...(o.attack ? { mitre_technique: "T1048", mitre_tactic: "Exfiltration" } : {}),
    description: o.description,
    raw: {
      "data.office365.Operation": "DlpRuleMatch",
      "data.office365.Workload": "Exchange",
      "data.office365.UserId": o.user,
      "data.office365.CreationTime": o.ts,
      // A real Exchange DlpRuleMatch record names the message by its Message-ID in ObjectId (Elastic o365 fixture).
      "data.office365.ObjectId": o.messageId,
      "data.office365.PolicyDetails.PolicyName": DLP_POLICY,
      "data.office365.PolicyDetails.Rules.RuleName": DLP_RULE,
      "data.office365.PolicyDetails.Rules.Severity": "High",
      "data.office365.PolicyDetails.Rules.RuleMode": "Enable",
      "data.office365.PolicyDetails.Rules.Actions": ["NotifyUser", "GenerateIncidentReport"],
      "data.office365.PolicyDetails.Rules.ConditionsMatched.SensitiveInformation.SensitiveInformationTypeName": SIT,
      "data.office365.PolicyDetails.Rules.ConditionsMatched.SensitiveInformation.Count": String(o.count),
      "data.office365.PolicyDetails.Rules.ConditionsMatched.SensitiveInformation.Confidence": "85",
      "data.office365.ExchangeMetaData.To": [o.to],
      "data.office365.ExchangeMetaData.Sent": o.sentTs,
      "email.subject": o.subject,
      "email.message_id": o.messageId,
    },
  };
}

const LEAVER_FILES = [
  "Supplier_Rate_Cards_2027.xlsx",
  "IT_Services_Tender_2026_Bid_Evaluation.xlsx",
  "Preferred_Supplier_Pricing_Schedule.xlsx",
  "Facilities_Contract_Renewals_Tracker.xlsx",
  "Negotiation_Playbook_FY27.docx",
  "Supplier_Scorecards_Q3.xlsx",
];
const MSG_LEAVER = "<DB9PR04MB8462F3A71C0E94B2D65A18E7C3D9@DB9PR04MB8462.eurprd04.prod.outlook.com>";
const MSG_COLLEAGUE = "<AM6PR04MB52117B0D4E2A61C98F35D0A4B7E2@AM6PR04MB5211.eurprd04.prod.outlook.com>";

function buildLeaver(): TelemetryEvent[] {
  const desk = { host: LEAVER.host, ip: LEAVER.ip, user: LEAVER.user };
  return withIncident([
    // HR context: the resignation, recorded by the worker in Workday. A business record, no technique.
    {
      id: "r9lv01", ts: T(-2880), source: "hr", vendor: "Workday", event_type: "account_modify", severity: "informational", user_email: LEAVER.user,
      it_context: { result: "confirmed", message: "HR confirms the resignation is genuine. The last working day is less than two weeks away; until then j.chen is employed, keeps full access and works normally. HR has not been told where j.chen is going next and no garden leave was agreed." },
      description: "Workday activity log: j.chen ran the Resign task (voluntary resignation) with an employment end date less than two weeks later and access removal scheduled for that evening.",
      raw: {
        "workday.event_type": "Worker_Resignation_Submitted",
        "workday.worker_id": "WD-0071164",
        "workday.worker_email": LEAVER.user,
        "workday.initiated_by": LEAVER.user,
        "workday.termination_date": T(14400 - 60),
        "workday.termination_reason_category": "Voluntary",
        "workday.notice_period_active": "true",
        "event.action": "Worker_Resignation_Submitted",
        "event.outcome": "success",
        "event.provider": "Workday",
        "event.module": "workday",
      },
    },

    // Look-alike 1: Internal Audit syncs two files of the same library under an approved request (same operation, same client).
    ...["Supplier_Scorecards_Q3.xlsx", "Facilities_Contract_Renewals_Tracker.xlsx"].map((file, i) => ({
      ...benign(synced({
        id: `r9lv0${2 + i}`, ts: T(-180 + i * 0.3), user: AUDITOR.user, ip: AUDITOR.ip, file, severity: "low", attack: false,
        description: `Office 365 audit: the OneDrive sync client of s.patel downloaded ${file} from the Supplier Contracts library of the Procurement site, from the office network.`,
      }), "Internal Audit's annual supplier-contract review: request RITM0081734 gave s.patel read access to the Supplier Contracts library for two weeks, approved by the head of Procurement, and asked for an offline copy for the audit workpapers. Two files, the ones the audit plan names."),
      it_verify_result: "confirmed" as const,
      it_verify_message: "Approved: RITM0081734, Internal Audit's annual supplier-contract review. The head of Procurement granted s.patel read access to the Supplier Contracts library for two weeks and agreed to an offline copy of the scorecards and the renewals tracker for the audit file.",
    })),

    // Look-alike 2: a colleague mails a countersigned agreement to the supplier it belongs to; the same DLP rule matches.
    benign(sent({
      id: "r9lv04", ts: T(-95), user: COLLEAGUE.user, ip: OFFICE_EGRESS, subject: "Countersigned FM services agreement", attachments: ["Corvane_FM_Services_Agreement_countersigned.pdf"],
      messageId: MSG_COLLEAGUE, attack: false,
      description: "Exchange mailbox audit: m.levi sent a message from Outlook with one attachment, Corvane_FM_Services_Agreement_countersigned.pdf.",
    }), "m.levi returns the countersigned facilities-management agreement to the supplier it was negotiated with, as Procurement's process requires."),
    {
      ...benign(dlpMatch({
        id: "r9lv05", ts: T(-95 + 1 / 60), sentTs: T(-95), user: COLLEAGUE.user, to: SUPPLIER, subject: "Countersigned FM services agreement", messageId: MSG_COLLEAGUE, count: 4, attack: false,
        description: `Purview DLP: the rule "${DLP_RULE}" matched a message from m.levi to ${SUPPLIER} with 4 ${SIT} matches. The user was notified; the message was not blocked.`,
      }), "The recipient is the supplier named in the agreement (corvane-facilities.co.uk is an active supplier on the Procurement register). Sending a supplier its own countersigned contract is the expected business flow; the rule matches every external message that carries contract references."),
      it_verify_result: "confirmed" as const,
      it_verify_message: "Expected: Procurement confirms Corvane Facilities is a current supplier and the countersigned agreement was due back to them this week (purchase order PO-44187).",
    },

    // The leaver's evening: the sync client pulls the library down (six files, seconds apart).
    ...LEAVER_FILES.map((file, i) => ({
      ...synced({
        id: `r9lv${String(6 + i).padStart(2, "0")}`, ts: T(i * 0.2), user: LEAVER.user, ip: LEAVER.ip, file, severity: "low", attack: true,
        description: `Office 365 audit: the OneDrive sync client of j.chen downloaded ${file} from the Supplier Contracts library of the Procurement site, from the office network.`,
      }),
      it_verify_result: "unverified" as const,
      it_verify_message: "No request on file. j.chen is a member of the Procurement site and needs no ticket to open these files, but IT has no request for an offline copy of the library.",
    })),

    // The files are zipped on the desktop with Windows' built-in compression (explorer.exe writes the archive).
    fileRow(desk, {
      id: "r9lv12", ts: T(8), path: ZIP, size: ZIP_SIZE, action: "file_create", actorProcess: "explorer.exe", actorPath: "C:\\Windows\\explorer.exe",
      actorSigned: "trusted", actorIntegrity: "medium", severity: "low", mitre: "T1560", tactic: "Collection",
      description: `Endpoint file event on ${LEAVER.host}: explorer.exe created "Procurement - Supplier Contracts.zip" (18.6 MB) on the desktop of j.chen.`,
    }),

    // A session to Google Drive carries about the zip's size out. The company works in Microsoft 365; it has no Google tenant.
    conn(desk, {
      id: "r9lv13", ts: T(13), domain: "drive.google.com", dstIp: "142.250.187.206", remotePort: 443, app: "google-drive", category: "online-storage-and-backup",
      end: true, action: "allow", bytesOut: 18_977_402, bytesIn: 412_870, elapsedSec: 96, direction: "outbound",
      severity: "low", mitre: "T1567.002", tactic: "Exfiltration",
      description: `Firewall session end: ${LEAVER.host} (user j.chen) to drive.google.com over HTTPS, application Google Drive, 18,977,402 bytes sent and 412,870 received in 96 seconds.`,
    }),

    // Two of the files go to a personal Gmail address from Outlook; Purview DLP matches the message.
    sent({
      id: "r9lv14", ts: T(21), user: LEAVER.user, ip: OFFICE_EGRESS, subject: "files", attachments: ["Supplier_Rate_Cards_2027.xlsx", "Negotiation_Playbook_FY27.docx"],
      messageId: MSG_LEAVER, attack: true,
      description: "Exchange mailbox audit: j.chen sent a message from Outlook with two attachments, Supplier_Rate_Cards_2027.xlsx and Negotiation_Playbook_FY27.docx.",
    }),
    dlpMatch({
      id: "r9lv15", ts: T(21 + 1 / 60), sentTs: T(21), user: LEAVER.user, to: PERSONAL, subject: "files", messageId: MSG_LEAVER, count: 37, attack: true,
      description: `Purview DLP: the rule "${DLP_RULE}" matched a message from j.chen to ${PERSONAL} with 37 ${SIT} matches. The user was notified; the message was not blocked.`,
    }),
  ], "inc:r9lv");
}

export const TEAM_R9_INSIDER_LEAVER: AiStoryDef[] = [
  {
    id: "insider-leaver-supplier-contracts",
    title: "Resigned Analyst Syncs the Supplier Contracts Library, Then Files Leave by Personal Cloud and Personal Email",
    complexity: "foundation", companies: ["nexacorp", "medcore", "globallogis"], family: "insider-departing-employee", mode: "team", seat: "finance", officeEgress: OFFICE_EGRESS,
    events: buildLeaver(),
  },
];
