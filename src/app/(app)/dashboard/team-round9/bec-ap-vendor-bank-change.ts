/**
 * Round 9, Team Training: an Accounts Payable mailbox taken over through an adversary-in-the-middle link, the real
 * supplier's mail hidden by a move rule, and a look-alike "bank details changed" mail forwarded from the clerk's own
 * mailbox to Vendor Master Data, which raises the payment change. Team only (the solo pool already covers BEC),
 * foundation level: one mailbox, every pivot in two rows or more.
 *
 * Told from the defender's side: the records Entra ID, the Microsoft 365 Unified Audit Log, Defender for Office 365,
 * ServiceNow and Sentinel write. No phishing page, no kit, no message body. Research, kill chain and evidence:
 * docs/team-stories/round9/bec-ap-vendor-bank-change/ (STORY.md, VERIFY.md, evidence.json).
 *
 * Authored on the NexaCorp identity and re-homed by instantiateStory: the clerk is drawn from the company's finance
 * seats, the other people from its roster, the office egress is the company's own.
 */
import type { TelemetryEvent, Severity } from "@/lib/sim/types";
import { entraSignIn } from "@/lib/sim/emitters/entra";
import { m365Operation } from "@/lib/sim/emitters/m365";
import type { AiStoryDef } from "../ai-stories/wave2";
import { CX, OFFICE_EGRESS, benign, sentinel, ticket, withIncident } from "../ai-stories/wave4-shared";

const at = (iso: string) => (min: number) => new Date(Date.parse(iso) + min * 60_000).toISOString();

// ── People and places (authored on NexaCorp) ──────────────────────────────────
const CLERK = "j.chen@nexacorp.com";          // the finance seat: Accounts Payable
const CLERK_HOST = "WS-FIN-2847";
const VENDOR_MASTER = "s.patel@nexacorp.com";  // Vendor Master Data analyst
const COLLEAGUE = "m.levi@nexacorp.com";       // the lure's second recipient
const SALES = "a.kaplan@nexacorp.com";         // the look-alike inbox rule

// Attacker infrastructure (documentation ranges; re-drawn per render by variation.ts).
const LURE_MTA = "203.0.113.60";
const AITM = "198.51.100.73";                  // the proxy that relayed the clerk's sign-in
const REPLAY = "203.0.113.142";                // where the stolen session was used
const LOOKALIKE_MTA = "198.51.100.188";
const AITM_GEO = { country: "United States", city: "Ashburn", latitude: 39.04, longitude: -77.49 };
// Graph signInLocation.state: authored so the record does not fall back to the city name.
const withState = (e: TelemetryEvent, state: string): TelemetryEvent => ({ ...e, raw: { ...(e.raw ?? {}), "azure.signinlogs.properties.location.state": state } });
const REPLAY_GEO = { country: "Sweden", city: "Stockholm", latitude: 59.33, longitude: 18.07 };

// Supplier mail servers (the real suppliers: benign rows, never re-drawn).
const KESTREL_MTA = "198.51.100.36";
const ALDER_MTA = "198.51.100.41";

const LURE_DOMAIN = "docvault-share.example";
const LURE_FROM = `notifications@${LURE_DOMAIN}`;
const LURE_URL = `https://${LURE_DOMAIN}/v/7Q2mK9/remittance-query`;
const LURE_SUBJECT = "A secure document has been shared with you: Remittance query";
const LURE_MSGID = "<20261117084012.4F1A9C@mail.docvault-share.example>";

const KESTREL = "accounts@kestrelfreight.example";        // the supplier's real accounts address
const LOOKALIKE = "accounts@kestrel-freight.example";     // one hyphen away
const ALDER = "remittance@alderpackaging.example";
const INVOICE = "KF-20931";
const THREAD = `RE: Invoice ${INVOICE} - updated remittance details`;
const FWD_SUBJECT = `FW: ${THREAD}`;
const FWD_MSGID = "<DB9PR04MB84620C7E91A3F2B5D4E6A1C0B27F9@DB9PR04MB8462.eurprd04.prod.outlook.com>";
// Two earlier messages of the Kestrel thread the replayed session bound (MailItemsAccessed FolderItems).
const THREAD_MSGIDS = ["<KF20931.inv.5521@mail.kestrelfreight.example>", "<KF20931.due.5640@mail.kestrelfreight.example>"];

// One Entra session: the OfficeHome sign-in the proxy relayed, the replay, and what the replayed session did in M365.
const SESSION = "6b0e3f7a-91c4-4d28-a5e2-3c8f1d04b7e9";
const CLERK_SESSION = "f2a84c19-5d3e-4b70-9e16-b07c3a5d8e21";   // the clerk's own morning session
const OFFICEHOME = "4765445b-32c6-49b0-83e6-1d93765276ca";

const EDGE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36 Edg/141.0.0.0";
const CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36";

const auth = (spf: string, dkim: string, dmarc: string, comp: string) => JSON.stringify({ SPF: spf, DKIM: dkim, DMARC: dmarc, CompAuth: comp });

/**
 * One Defender for Office 365 EmailEvents row for an inbound message to one recipient. Every inbound row of the story,
 * attack or not, carries the same columns; only the lure carries a URL (UrlCount 1, its EmailUrlInfo companion).
 */
function inbound(o: {
  id: string; ts: string; to: string; from: string; display: string; subject: string; msgId: string; senderIp: string;
  firstContact: boolean; url?: string; severity: Severity; description: string; mitre?: string; tactic?: string;
}): TelemetryEvent {
  return {
    id: o.id, ts: o.ts, source: "email_gateway", vendor: "Microsoft Defender for Office 365", event_type: "email_received",
    severity: o.severity, user_email: o.to, src_ip: o.senderIp, description: o.description,
    ...(o.mitre ? { mitre_technique: o.mitre } : {}), ...(o.tactic ? { mitre_tactic: o.tactic } : {}),
    raw: {
      SenderFromAddress: o.from, SenderMailFromAddress: o.from, SenderDisplayName: o.display, RecipientEmailAddress: o.to,
      Subject: o.subject, InternetMessageId: o.msgId, SenderIPv4: o.senderIp, EmailDirection: "Inbound",
      DeliveryAction: "Delivered", DeliveryLocation: "Inbox/folder", AuthenticationDetails: auth("pass", "pass", "pass", "pass"),
      AttachmentCount: "0", UrlCount: o.url ? "1" : "0", EmailLanguage: "en", IsFirstContact: o.firstContact ? "1" : "0",
      SenderFromDomain: o.from.split("@")[1], SenderMailFromDomain: o.from.split("@")[1], RecipientDomain: o.to.split("@")[1],
      BulkComplaintLevel: "0", EmailSize: String(14_000 + o.subject.length * 211 + (o.url ? 1_900 : 0)),
      LatestDeliveryLocation: "Inbox/folder", LatestDeliveryAction: "Delivered",
      ...(o.url ? { "email.url": o.url } : {}),
    },
  };
}

/** A New-InboxRule record (Exchange admin audit, RecordType 1) as Outlook on the web writes it. */
function inboxRule(o: { id: string; ts: string; user: string; ip: string; name: string; from: string; folder: string; severity: Severity; description: string; mitre?: string; tactic?: string }): TelemetryEvent {
  return m365Operation({
    companyId: CX, id: o.id, ts: o.ts, user: o.user, operation: "New-InboxRule", workload: "Exchange", srcIp: o.ip,
    parameters: `Name=${o.name};From=${o.from};MoveToFolder=${o.folder};MarkAsRead=True;StopProcessingRules=True`,
    severity: o.severity, mitre: o.mitre, tactic: o.tactic, description: o.description,
  });
}

/** A Vendor Master Data catalog request (ServiceNow sc_req_item). Both bank changes of the shift use this one shape. */
function bankChange(o: {
  id: string; ts: string; number: string; state: string; vendor: string; approval: string; openedMinAgo: number;
  body: string; notes: string; severity: Severity; description: string; mitre?: string; tactic?: string;
}): TelemetryEvent {
  const opened = new Date(Date.parse(o.ts) - o.openedMinAgo * 60_000).toISOString().replace(/\.\d{3}Z$/, "Z");
  return ticket({
    id: o.id, ts: o.ts, table: "sc_req_item", number: o.number, state: o.state, caller: CLERK, severity: o.severity,
    shortDescription: `Vendor bank details change - ${o.vendor}`, eventType: "policy_modification", mitre: o.mitre, tactic: o.tactic,
    extra: {
      "servicenow.catalog_item": "Vendor bank details change", "servicenow.requested_for": CLERK, "servicenow.opened_by": VENDOR_MASTER,
      "servicenow.assignment_group": "Vendor Master Data", "servicenow.assigned_to": VENDOR_MASTER, "servicenow.approval": o.approval,
      "servicenow.opened_at": opened, "servicenow.sys_created_on": opened, "servicenow.description": o.body, "servicenow.work_notes": o.notes,
      "servicenow.impact": "2 - Medium", "servicenow.urgency": "2 - Medium",
    },
    description: o.description,
  });
}

function apMailboxTakeover(): TelemetryEvent[] {
  const T = at("2026-11-17T07:50:00Z");
  return withIncident([
    // ── The clerk's own morning: office sign-in on the compliant workstation ──
    { ...benign(entraSignIn({
      companyId: CX, id: "bvb01", ts: T(0), user: CLERK, srcIp: OFFICE_EGRESS, app: "Office 365 Exchange Online", isInteractive: true, mfa: true,
      managed: true, compliant: true, deviceName: CLERK_HOST, os: "Windows 11", browser: "Edge 141.0.0", trustType: "Azure AD joined", userAgent: EDGE,
      sessionId: CLERK_SESSION, riskLevel: "none", severity: "informational",
      description: "Entra sign-in for the clerk to Office 365 Exchange Online from the office egress on the Entra-joined, compliant workstation, password and Authenticator.",
    }), "The clerk's normal start of day: office address, the compliant workstation, the usual browser."), hostname: CLERK_HOST },

    // ── Look-alike: a known supplier's bank change, verified by callback ──
    benign(inbound({
      id: "bvb02", ts: T(18), to: CLERK, from: ALDER, display: "Alder Packaging Accounts", subject: "Notice: change of remittance bank account - Alder Packaging",
      msgId: "<AP-REM-20261117-0412@mail.alderpackaging.example>", senderIp: ALDER_MTA, firstContact: false, severity: "low",
      description: "Defender for Office 365: inbound mail from remittance@alderpackaging.example to the clerk, subject about a change of remittance bank account, delivered to the inbox. Not a first contact; SPF, DKIM and DMARC pass.",
    }), "A long-standing supplier announcing a real bank change from its usual domain; Vendor Master verifies it by callback before anything changes."),
    benign(bankChange({
      id: "bvb03", ts: T(35), number: "RITM0071402", state: "Closed Complete", vendor: "Alder Packaging", approval: "Approved", openedMinAgo: 12,
      body: "Update the remittance bank account of supplier Alder Packaging as announced in the supplier's notice forwarded by Accounts Payable.",
      notes: "Callback to Alder Packaging on the phone number held on the vendor master file (not the number in the notice): the supplier's finance controller confirmed the new account. Second approval by Treasury. Vendor record updated.",
      severity: "low",
      description: "ServiceNow request RITM0071402 (Closed Complete): Vendor Master Data changed Alder Packaging's bank details after a callback to the number on the vendor master file and a Treasury approval.",
    }), "A supplier bank change done by the book: callback to the number already on file, second approver, then the change."),

    // ── Entry: a shared-document lure to two mailboxes, one click ──
    inbound({
      id: "bva04", ts: T(50), to: CLERK, from: LURE_FROM, display: "DocVault Share", subject: LURE_SUBJECT, msgId: LURE_MSGID, senderIp: LURE_MTA,
      firstContact: true, url: LURE_URL, severity: "low", mitre: "T1566.002", tactic: "Initial Access",
      description: `Defender for Office 365: inbound mail from ${LURE_FROM} to the clerk with one link to ${LURE_DOMAIN}, delivered to the inbox with no threat verdict. First contact.`,
    }),
    inbound({
      id: "bva05", ts: T(50.02), to: COLLEAGUE, from: LURE_FROM, display: "DocVault Share", subject: LURE_SUBJECT, msgId: LURE_MSGID, senderIp: LURE_MTA,
      firstContact: true, url: LURE_URL, severity: "low", mitre: "T1566.002", tactic: "Initial Access",
      description: `Defender for Office 365: the same message from ${LURE_FROM} delivered to ${COLLEAGUE}, a second recipient.`,
    }),
    {
      id: "bva06", ts: T(62), source: "email_gateway", vendor: "Microsoft Defender for Office 365", event_type: "email_clicked", severity: "low",
      user_email: CLERK, src_ip: OFFICE_EGRESS, hostname: CLERK_HOST, network: { url: LURE_URL }, mitre_technique: "T1204.001", mitre_tactic: "Execution",
      description: `Defender for Office 365 Safe Links: the clerk opened the ${LURE_DOMAIN} link from the shared-document mail; the click was allowed.`,
      raw: { InternetMessageId: LURE_MSGID, Subject: LURE_SUBJECT, SenderFromAddress: LURE_FROM, "email.url": LURE_URL, action_result: "permitted" },
    },

    // ── The relayed sign-in, then the replay ──
    withState(entraSignIn({
      companyId: CX, id: "bva07", ts: T(62.7), user: CLERK, srcIp: AITM, app: "OfficeHome", appId: OFFICEHOME, resource: "OfficeHome", isInteractive: true, mfa: true,
      managed: false, compliant: false, os: "Windows 10", browser: "Edge 141.0.0", userAgent: EDGE, sessionId: SESSION, geo: AITM_GEO,
      riskLevel: "medium", riskEventTypes: ["unfamiliarFeatures"], severity: "medium", mitre: "T1557", tactic: "Credential Access",
      description: `Entra sign-in for the clerk to OfficeHome from ${AITM} in Ashburn, United States: password and Authenticator, the clerk's own browser string, no device id, risk medium (unfamiliarFeatures).`,
    }), "Virginia"),
    withState(entraSignIn({
      companyId: CX, id: "bva08", ts: T(101), user: CLERK, srcIp: REPLAY, app: "Office 365 Exchange Online", isInteractive: false, mfa: true,
      managed: false, compliant: false, os: "Windows 10", browser: "Chrome 140.0.0", userAgent: CHROME, sessionId: SESSION, geo: REPLAY_GEO,
      riskLevel: "none", severity: "low", mitre: "T1550.004", tactic: "Lateral Movement",
      description: `Entra non-interactive sign-in for the clerk to Office 365 Exchange Online from ${REPLAY} in Stockholm, Sweden, Chrome, MFA previously satisfied, under the same session id as the OfficeHome sign-in from ${AITM}.`,
    }), "Stockholm County"),

    // ── In the mailbox: read the supplier thread, hide the supplier's mail ──
    m365Operation({
      companyId: CX, id: "bva09", ts: T(104), user: CLERK, operation: "MailItemsAccessed", workload: "Exchange", srcIp: REPLAY,
      extra: {
        MailAccessType: "Bind", OperationCount: "2", "Folders[0].Path": "Inbox", "AppAccessContext.AADSessionId": SESSION,
        "Folders[0].FolderItems[0].InternetMessageId": THREAD_MSGIDS[0], "Folders[0].FolderItems[1].InternetMessageId": THREAD_MSGIDS[1],
      },
      severity: "low", mitre: "T1114.002", tactic: "Collection",
      description: `Exchange audit: MailItemsAccessed (Bind), two Inbox items of the clerk's mailbox opened in Outlook on the web from ${REPLAY}, both from the ${INVOICE} thread with kestrelfreight.example.`,
    }),
    inboxRule({
      id: "bva10", ts: T(108), user: CLERK, ip: REPLAY, name: ".", from: KESTREL, folder: "RSS Subscriptions", severity: "medium", mitre: "T1564.008", tactic: "Stealth",
      description: `Exchange audit: New-InboxRule named "." on the clerk's mailbox from ${REPLAY}: mail from ${KESTREL} is moved to RSS Subscriptions and marked as read, and rule processing stops.`,
    }),
    sentinel({
      id: "bva11", ts: T(122), user: CLERK, srcIp: REPLAY, severity: "medium", subject: "mail", mitre: "T1564.008", tactic: "Stealth",
      alertName: "Inbox rule moves a sender's mail to RSS Subscriptions and marks it read",
      detail: "A New-InboxRule or Set-InboxRule record whose MoveToFolder is an RSS folder and whose MarkAsRead is True, from an address the mailbox owner has not used in the last 14 days.",
      startTime: T(108), endTime: T(108),
      extendedProperties: { Mailbox: CLERK, RuleName: ".", MoveToFolder: "RSS Subscriptions", From: KESTREL, ClientIP: REPLAY },
      description: `Microsoft Sentinel: the clerk's mailbox got a rule from ${REPLAY} that moves ${KESTREL}'s mail to RSS Subscriptions and marks it read.`,
    }),

    // ── Look-alike: a user's own newsletter rule from the office ──
    benign(inboxRule({
      id: "bvb12", ts: T(135), user: SALES, ip: OFFICE_EGRESS, name: "Trade show updates", from: "updates@tradeshowdaily.example", folder: "Newsletters", severity: "medium",
      description: `Exchange audit: New-InboxRule "Trade show updates" on ${SALES}'s mailbox from the office egress: mail from updates@tradeshowdaily.example is moved to Newsletters and marked as read.`,
    }), "A salesperson filing a trade-show newsletter into a folder they made, from the office: the everyday use of the same rule actions."),

    // ── The payment change: look-alike mail in, internal forward out ──
    inbound({
      id: "bva13", ts: T(176), to: CLERK, from: LOOKALIKE, display: "Kestrel Freight Accounts", subject: THREAD, msgId: "<1d7c4e09a2b35f61@kestrel-freight.example>",
      senderIp: LOOKALIKE_MTA, firstContact: true, severity: "low", mitre: "T1684.001", tactic: "Stealth",
      description: `Defender for Office 365: inbound mail from ${LOOKALIKE} to the clerk, subject "${THREAD}", delivered to the inbox. First contact; SPF, DKIM and DMARC pass for kestrel-freight.example.`,
    }),
    m365Operation({
      companyId: CX, id: "bva14", ts: T(185), user: CLERK, operation: "Send", workload: "Exchange", srcIp: REPLAY, eventType: "email_sent",
      extra: { "Item.Subject": FWD_SUBJECT, "Item.InternetMessageId": FWD_MSGID, "AppAccessContext.AADSessionId": SESSION },
      severity: "low", mitre: "T1534", tactic: "Lateral Movement",
      description: `Exchange audit: Send from the clerk's mailbox in Outlook on the web from ${REPLAY}, subject "${FWD_SUBJECT}".`,
    }),
    {
      id: "bva15", ts: T(185.03), source: "email_gateway", vendor: "Microsoft Defender for Office 365", event_type: "email_sent", severity: "low",
      user_email: CLERK, mitre_technique: "T1534", mitre_tactic: "Lateral Movement",
      description: `Defender for Office 365: intra-org mail from the clerk to ${VENDOR_MASTER} (Vendor Master Data), subject "${FWD_SUBJECT}", delivered.`,
      raw: {
        SenderFromAddress: CLERK, "email.to.address": VENDOR_MASTER, RecipientEmailAddress: VENDOR_MASTER, Subject: FWD_SUBJECT, InternetMessageId: FWD_MSGID,
        EmailDirection: "Intra-org", DeliveryAction: "Delivered", DeliveryLocation: "Inbox/folder", AttachmentCount: "0", UrlCount: "0", EmailLanguage: "en",
      },
    },

    // ── The real supplier writes again; the sender is the rule's From ──
    benign(inbound({
      id: "bvb16", ts: T(210), to: CLERK, from: KESTREL, display: "Kestrel Freight Accounts", subject: `RE: Invoice ${INVOICE} - payment confirmation`,
      msgId: "<KF20931.pay.5712@mail.kestrelfreight.example>", senderIp: KESTREL_MTA, firstContact: false, severity: "low",
      description: `Defender for Office 365: inbound mail from ${KESTREL} to the clerk, subject "RE: Invoice ${INVOICE} - payment confirmation", delivered. Not a first contact.`,
    }), "The supplier's genuine mail from its usual address: legitimate, and the sender the clerk's new rule names."),

    // ── Vendor Master raises the change on the strength of the internal forward ──
    bankChange({
      id: "bva17", ts: T(231), number: "RITM0071436", state: "Work in Progress", vendor: "Kestrel Freight", approval: "Requested", openedMinAgo: 9,
      body: `Update the remittance bank account of supplier Kestrel Freight as in the supplier's notice forwarded by Accounts Payable. Invoice ${INVOICE} is in today's payment run.`,
      notes: `Request received by email from Accounts Payable (${CLERK}), forwarding the notice from ${LOOKALIKE}. Callback not performed: Accounts Payable confirmed the change in the email thread. Pending Treasury approval for today's run.`,
      severity: "low", mitre: "T1657", tactic: "Impact",
      description: `ServiceNow request RITM0071436 (Work in Progress): Vendor Master Data is changing Kestrel Freight's bank details on the clerk's forwarded email, no callback recorded, invoice ${INVOICE} in today's payment run.`,
    }),
  ], "inc:r9:bec-ap-vendor-bank-change");
}

export const BEC_AP_VENDOR_BANK_CHANGE: AiStoryDef[] = [
  {
    id: "bec-ap-vendor-bank-change",
    title: "Accounts Payable Mailbox Taken Over Through an AiTM Link: Supplier Mail Hidden, Bank Change Forwarded to Vendor Master",
    complexity: "foundation", family: "bec-ap-vendor-bank-change", mode: "team", seat: "finance", officeEgress: OFFICE_EGRESS,
    companies: ["nexacorp", "medcore", "globallogis"],
    events: apMailboxTakeover(),
  },
];
