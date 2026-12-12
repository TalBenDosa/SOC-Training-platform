/**
 * Solo pools round (2026-12-12), hard stories for the thin quantumbank/hard pool (and the other shops that run
 * the same products). Told from the records the company's own products wrote. No tooling, no commands.
 *
 *  1. okta-aitm-client-payment-redirect (advanced, Okta and Microsoft 365 shops)
 *     A relationship manager follows an e-signature lure to a page that relays the Okta sign-in: the password,
 *     the push and the session start all come from one proxy address. Minutes later the same Okta session id
 *     signs in to Microsoft 365 from a second address, creates an inbox rule that hides replies about transfers,
 *     and mails a corporate client new settlement instructions; the client calls back to check.
 *     Look-alike: the manager's own mail to another client from the office. Reference: Microsoft Security blog,
 *     "Detecting and mitigating a multi-stage AiTM phishing and BEC campaign" (2023-06-08); MITRE ATT&CK T1557,
 *     T1564.008, T1534.
 *
 *  2. web-card-testing-checkout (advanced, nginx web shops)
 *     The checkout API's authorize endpoint is called from a handful of addresses with one browser string, no
 *     page visit before it and no referrer: most calls are declined (402), a few are approved, and a WAF rate
 *     rule ends it; the payment processor writes to finance. Look-alike: a real customer whose card is declined
 *     twice before it goes through, after loading the checkout page. Reference: OWASP Automated Threats to Web
 *     Applications, OAT-001 Carding.
 *
 *  3. qb-departing-rm-client-list-upload (advanced, quantumbank)
 *     A private banker who has resigned exports the client book from the CRM through Okta single sign-on and
 *     uploads the file to a personal file-sharing site, all logged by the web proxy. Look-alike: a colleague
 *     uploading a client document to the bank's own client portal. Reference: MITRE ATT&CK T1213 and T1567.002;
 *     CISA, Insider Threat Mitigation Guide.
 *
 *  4. qb-deal-room-anyone-link (advanced, quantumbank)
 *     An investment banker's Okta password is used from a hosting address abroad; one push arrives and is approved.
 *     The new session opens Microsoft 365, downloads files from the deal-room SharePoint site and creates an
 *     "Anyone" link on the deal model. The deal lead asks why a public link exists that nobody on the team made.
 *     Look-alike: Marketing's "Anyone" link on the published rates brochure, from the office. Reference: Microsoft
 *     Learn, "Use sharing auditing in the audit log" (AnonymousLinkCreated); MITRE ATT&CK T1078, T1213.002.
 *
 *  5. qb-exchange-admin-cfo-mailbox (advanced, quantumbank)
 *     The bank's Exchange administrator, from a home address in the evening, grants their own account Full Access
 *     to the CFO's mailbox with auto-mapping off and reads it: two MailItemsAccessed records as a delegate. The
 *     next morning's mailbox-permission review finds a grant with no request behind it. Look-alike: the same
 *     administrator granting the CEO's assistant Full Access to the CEO's mailbox under an approved request, from
 *     the office. Reference: Microsoft Learn, Add-MailboxPermission (AutoMapping) and "Manage mailbox auditing"
 *     (Full Access is the Delegate sign-in type; MailItemsAccessed is audited for delegates by default); MITRE
 *     ATT&CK T1098.002, T1114.002.
 *
 *  6. web-ebanking-credential-stuffing (advanced, quantumbank)
 *     The e-banking login API is called from four addresses with one browser string, no login page loaded and no
 *     referrer: most attempts fail (401), two pass. One address that passed then reads the account summary, adds a
 *     payee and submits a transfer; a WAF rate rule blocks another address, and the customer calls the bank.
 *     Look-alike: a customer who loads the login page, mistypes the password twice and gets in. Reference: OWASP
 *     Automated Threats to Web Applications, OAT-008 Credential Stuffing; MITRE ATT&CK T1110.004, T1657.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import { m365Operation } from "@/lib/sim/emitters/m365";
import { oktaMfa, oktaPolicyChallenge, oktaSignIn } from "@/lib/sim/emitters/okta";
import { zscalerWeb } from "@/lib/sim/emitters/zscaler";
import { wafRequest, webAccess, type WebSite } from "@/lib/sim/emitters/web";
import { mailClick, mailDelivered } from "@/lib/sim/scenario-packs/corroboratingTelemetry.events";
import type { AiStoryDef } from "../ai-stories/wave2";
import { CX, OFFICE_EGRESS, authoredFor, benign, sentinel, ticket, withIncident } from "../ai-stories/wave4-shared";
import { oktaAppSso } from "./shared";

/** Rows in time order: an alert authored next to the case it opens still lands at its own minute. */
const byTime = (rows: TelemetryEvent[]) => [...rows].sort((a, b) => Date.parse(a.ts) - Date.parse(b.ts));
const at = (iso: string) => (min: number) => new Date(Date.parse(iso) + min * 60_000).toISOString();
const CHROME_WIN = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36";
const EDGE_WIN = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36 Edg/141.0.3537.71";

// ══════════════════════════════════════════════════════════════════════════════
// 1. okta-aitm-client-payment-redirect
// ══════════════════════════════════════════════════════════════════════════════
function aitmPaymentRedirect(): TelemetryEvent[] {
  const T = at("2026-11-30T09:10:00Z");
  const rm = "c.lambert@nexacorp.com";
  const proxy = "203.0.113.248", replay = "198.51.100.244";
  const session = "102rmZ5kQ9vWx3Lp7Tn2cR8yH";
  const lureDomain = "signflow-documents.example";
  const lure = `https://${lureDomain}/envelope/7Q4K2`;
  const client = "treasury@alderbrook-holdings.example", otherClient = "finance@marlow-estates.example";
  const INC = "inc:solo-pools:okta-aitm-client-payment-redirect";
  const okta = { companyId: CX, user: rm, srcIp: proxy, sessionId: session, userAgent: CHROME_WIN, os: "Windows", browser: "CHROME", geo: { country: "United States", city: "New York" } };
  return withIncident(byTime([
    // Look-alike: the manager's own mail to another client, from the office.
    benign(m365Operation({ companyId: CX, id: "apr00", ts: T(-95), user: rm, operation: "Send", workload: "Exchange", srcIp: OFFICE_EGRESS, eventType: "email_sent",
      extra: { "Item.Subject": "Quarterly portfolio statement and meeting notes" }, severity: "low",
      description: `Exchange audit: Send from ${rm}'s mailbox from the office egress to ${otherClient}, subject "Quarterly portfolio statement and meeting notes".` }),
      "The manager's own quarterly statement mail to a client, from the office, in the manager's normal session."),
    mailDelivered({ id: "apr01", ts: T(0), incidentId: INC, user: rm, sender: "envelopes@signflow-documents.example", headerFrom: "\"SignFlow\" <envelopes@signflow-documents.example>",
      subject: "Mandate amendment ready for your signature", messageId: "<e93a17c40b2d@signflow-documents.example>", senderIp: "192.0.2.170", qid: "9Cd32E5F81",
      url: lure, urlRewritten: lure, domain: lureDomain, spf: "pass", dkim: "pass", dmarc: "none", phishScore: 38, spamScore: 9, severity: "medium", mitre: "T1566.002", tactic: "Initial Access",
      description: `An e-signature notice was delivered to ${rm} from envelopes@signflow-documents.example, linking to ${lureDomain}.` }),
    { ...mailClick({ id: "apr02", ts: T(4), incidentId: INC, user: rm, sender: "envelopes@signflow-documents.example", messageId: "<e93a17c40b2d@signflow-documents.example>", qid: "9Cd32E5F81",
      url: lure, domain: lureDomain, clickIp: OFFICE_EGRESS, userAgent: EDGE_WIN,
      description: `${rm} followed the e-signature link to ${lureDomain} from the office.` }), mitre_technique: "T1204.001", mitre_tactic: "Execution" },
    // The relayed sign-in: everything Okta sees comes from the proxy address.
    oktaPolicyChallenge({ ...okta, id: "apr03", ts: T(5), severity: "medium", mitre: "T1557", tactic: "Credential Access",
      description: `Okta sign-on policy CHALLENGE for ${rm} from ${proxy}: password accepted, second factor required.` }),
    oktaMfa({ ...okta, id: "apr04", ts: T(5.2), mitre: "T1621", tactic: "Credential Access", result: "sent", severity: "low",
      description: `Okta Verify push sent to ${rm} for the sign-in from ${proxy}.` }),
    oktaMfa({ ...okta, id: "apr05", ts: T(5.5), result: "approved", severity: "medium", mitre: "T1557", tactic: "Credential Access",
      description: `${rm} approved the Okta Verify push for the sign-in from ${proxy}.` }),
    oktaSignIn({ ...okta, id: "apr06", ts: T(5.6), mfaUsed: true, severity: "medium", mitre: "T1557", tactic: "Credential Access",
      description: `Okta session started for ${rm} from ${proxy} with an approved push.` }),
    // The same session id, from a second address.
    oktaAppSso({ ...okta, srcIp: replay, geo: { country: "Netherlands", city: "Amsterdam" }, id: "apr07", ts: T(19), mitre: "T1550.004", tactic: "Lateral Movement", app: "Microsoft Office 365", severity: "high",
      description: `${rm}'s Okta session signed in to Microsoft Office 365 from ${replay}, a different address from the one the session started on.` }),
    m365Operation({ companyId: CX, id: "apr08", ts: T(23), user: rm, operation: "New-InboxRule", workload: "Exchange", srcIp: replay, severity: "high",
      mitre: "T1564.008", tactic: "Stealth",
      extra: { "Parameters.Name": "..", "Parameters.SubjectOrBodyContainsWords": "transfer;IBAN;settlement;confirm", "Parameters.MoveToFolder": "Conversation History", "Parameters.MarkAsRead": "True" },
      description: `Unified audit log: New-InboxRule for ${rm} from ${replay}, rule named '..', moves mail mentioning transfer, IBAN, settlement or confirm to Conversation History and marks it read.` }),
    m365Operation({ companyId: CX, id: "apr09", ts: T(31), user: rm, operation: "Send", workload: "Exchange", srcIp: replay, eventType: "email_sent",
      extra: { "Item.Subject": "Updated settlement instructions for your account" }, severity: "high", mitre: "T1534", tactic: "Lateral Movement",
      description: `Exchange audit: Send from ${rm}'s mailbox from ${replay} to ${client}, subject "Updated settlement instructions for your account".` }),
    ticket({ id: "apr10", ts: T(74), mitre: "T1657", tactic: "Impact", number: "INC0093518", state: "New", caller: "client.services@nexacorp.com", severity: "high",
      shortDescription: "Client asks to confirm new settlement details received by email", eventType: "policy_modification",
      description: `ServiceNow incident INC0093518: the treasurer of Alderbrook Holdings called Client Services to confirm an email from ${rm} with new settlement instructions; the manager says no such email was sent.` }),
    sentinel({ id: "apr11", ts: T(28), user: rm, srcIp: replay, alertName: "Suspicious inbox manipulation rule", severity: "medium", alertKind: "mcas",
      mitre: "T1564.008", tactic: "Stealth",
      detail: "The user created an inbox rule that hides messages from a client, from an address not seen for this user.",
      extendedProperties: { UserPrincipalName: rm, IPAddress: replay },
      description: `Defender for Cloud Apps alert in Sentinel: suspicious inbox manipulation rule by ${rm} from ${replay}, an address not seen for this user.` }),
  ]), INC);
}

// ══════════════════════════════════════════════════════════════════════════════
// 2. web-card-testing-checkout
// ══════════════════════════════════════════════════════════════════════════════
function cardTesting(): TelemetryEvent[] {
  const T = at("2026-12-01T02:30:00Z");
  const site: WebSite = { site: "pay.nexacorp.com", host: "web-pay-01.nexacorp.com", ip: "10.20.45.12", server: "nginx" };
  const UA_BOT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/118.0.0.0 Safari/537.36";
  const UA_CUSTOMER = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Mobile/15E148 Safari/604.1";
  const customer = "192.0.2.165";
  const bots = ["192.0.2.166", "192.0.2.167", "192.0.2.168", "192.0.2.169"];
  const authorize = "/api/v2/checkout/authorize";
  const CARD_BODY = [604, 611, 598, 607, 615, 601, 609, 596, 613, 605, 600, 612, 597, 608];
  // [address index, status]: declines with a few approvals, as a card list is tried.
  const plan: [number, number][] = [[0, 402], [1, 402], [2, 402], [0, 200], [3, 402], [1, 402], [2, 200], [0, 402], [3, 402], [1, 402], [2, 402], [0, 200], [3, 402], [0, 402]];
  const rows: TelemetryEvent[] = [
    // Look-alike: a customer loads the checkout, is declined twice, then pays.
    benign(webAccess(site, { id: "cct00", ts: T(-40), srcIp: customer, path: "/checkout", status: 200, bytes: 18_442, ua: UA_CUSTOMER, severity: "low",
      description: `Web access log: GET /checkout on ${site.site} from ${customer}, status 200.` }), "A customer opening the checkout page on a phone before paying."),
    ...[402, 402, 200].map((status, i) => benign(webAccess(site, { id: `cct0${1 + i}`, ts: T(-39 + i * 0.9), srcIp: customer, method: "POST", path: authorize, status, bytes: status === 200 ? 412 : 236, sent: 618,
      ua: UA_CUSTOMER, referer: `https://${site.site}/checkout`, severity: "low",
      description: `Web access log: POST ${authorize} on ${site.site} from ${customer}, status ${status}, referrer the checkout page.` }),
      status === 200 ? "The same customer's third try going through: one person, one phone, after the checkout page." : "A customer's card declined at checkout, retried from the same phone after loading the checkout page.")),
  ];
  plan.forEach(([b, status], i) => rows.push(webAccess(site, {
    // Each try posts another card and cardholder name, so the request body size differs request to request.
    id: `cct${String(10 + i)}`, ts: T(i * 0.45), srcIp: bots[b], method: "POST", path: authorize, status, bytes: status === 200 ? 412 : 236, sent: CARD_BODY[i], ua: UA_BOT,
    severity: status === 200 ? "medium" : "low", mitre: "T1657", tactic: "Impact",
    description: `Web access log: POST ${authorize} on ${site.site} from ${bots[b]}, status ${status}, ${CARD_BODY[i]}-byte request, no referrer.`,
  })));
  rows.push(wafRequest(site, { id: "cct30", ts: T(6.6), mitre: "T1657", tactic: "Impact", srcIp: bots[0], method: "POST", path: authorize, action: "block", rule: "rate", ruleName: "checkout-authorize-rate", rateLimit: 10, rateWindowSec: 300,
    ua: UA_BOT, severity: "medium",
    description: `WAF: the rate rule checkout-authorize-rate blocked POST ${authorize} from ${bots[0]}.` }));
  rows.push(ticket({ id: "cct31", ts: T(95), mitre: "T1657", tactic: "Impact", number: "INC0093644", state: "New", caller: "finance.ops@nexacorp.com", severity: "medium",
    shortDescription: "Payment processor reports a run of declined small authorizations from our checkout", eventType: "policy_modification",
    description: "ServiceNow incident INC0093644 from Finance Operations: the payment processor wrote that the checkout sent a run of declined small authorizations overnight, with a few approvals in between, and asked for bot protection on the authorize endpoint." }));
  return withIncident(rows, "inc:solo-pools:web-card-testing-checkout");
}

// ══════════════════════════════════════════════════════════════════════════════
// 3. qb-departing-rm-client-list-upload
// ══════════════════════════════════════════════════════════════════════════════
function departingUpload(): TelemetryEvent[] {
  const T = at("2026-12-02T18:20:00Z");
  const rm = "e.weber@nexacorp.com", peer = "h.roth@nexacorp.com";
  const home = "192.0.2.154";
  const crm = "crm.nexacorp-clients.example", personal = "dropvault-share.example", portal = "secure.nexacorp-clients.example";
  const okta = { companyId: CX, user: rm, srcIp: home, userAgent: CHROME_WIN, os: "Windows", browser: "CHROME", sessionId: "102wbrN6pR2tXk8Lm4Vq9cZ1s", geo: { country: "Switzerland", city: "Zurich" } };
  return withIncident([
    benign(ticket({ id: "dru00", ts: T(-4320), number: "RITM0042190", table: "sc_req_item", state: "Work in Progress", caller: "hr.operations@nexacorp.com", severity: "informational",
      shortDescription: "Leaver: e.weber, Private Banking", eventType: "account_modify",
      extra: { "servicenow.description": "Resignation received from e.weber (Private Banking). Last working day 2026-12-11. Client book to be handed over to the desk head before the last day.", "servicenow.requested_for": rm },
      description: "ServiceNow request RITM0042190 (Work in Progress): leaver request for e.weber of Private Banking, last working day 2026-12-11, client book to be handed over." }),
      "HR's leaver request, opened when the resignation came in; it is the context for what follows, not an action by the banker."),
    // Look-alike: a colleague uploads a client document to the bank's own client portal.
    benign(zscalerWeb({ companyId: CX, id: "dru01", ts: T(-50), user: peer, srcIp: OFFICE_EGRESS, url: `https://${portal}/upload/documents`, domain: portal, method: "POST", status: 200,
      bytesSent: 4_812_330, bytesReceived: 1_904, userAgent: EDGE_WIN, category: "Professional Services", severity: "low",
      description: `Zscaler: ${peer} uploaded 4,812,330 bytes to ${portal}, the bank's client portal, from the office.` }),
      "A banker uploading a signed mandate to the bank's own client portal, from the office, in working hours."),
    oktaSignIn({ ...okta, id: "dru02", ts: T(0), mitre: "T1078", tactic: "Initial Access", mfaUsed: true, severity: "low",
      description: `Okta session started for ${rm} from ${home} with Okta Verify.` }),
    oktaAppSso({ ...okta, id: "dru03", ts: T(1), app: "Client CRM", severity: "low", mitre: "T1078", tactic: "Initial Access",
      description: `${rm}'s Okta session signed in to the Client CRM app from ${home}.` }),
    zscalerWeb({ companyId: CX, id: "dru04", ts: T(6), user: rm, srcIp: home, url: `https://${crm}/reports/export?report=client-book-full&format=csv`, domain: crm, method: "GET", status: 200,
      bytesSent: 2_214, bytesReceived: 18_906_455, userAgent: CHROME_WIN, category: "Professional Services", location: "Road Warrior", severity: "medium", mitre: "T1213", tactic: "Collection",
      description: `Zscaler: ${rm} downloaded the full client book report from ${crm}, 18,906,455 bytes, from ${home}.` }),
    zscalerWeb({ companyId: CX, id: "dru05", ts: T(11), user: rm, srcIp: home, url: `https://${personal}/api/upload`, domain: personal, method: "POST", status: 200,
      bytesSent: 18_911_020, bytesReceived: 1_612, userAgent: CHROME_WIN, category: "Miscellaneous or Unknown", location: "Road Warrior", severity: "high", mitre: "T1567.002", tactic: "Exfiltration",
      description: `Zscaler: ${rm} uploaded 18,911,020 bytes to ${personal} from ${home}.` }),
    zscalerWeb({ companyId: CX, id: "dru06", ts: T(12), user: rm, srcIp: home, url: `https://${personal}/share/create`, domain: personal, method: "POST", status: 200,
      bytesSent: 1_480, bytesReceived: 2_210, userAgent: CHROME_WIN, category: "Miscellaneous or Unknown", location: "Road Warrior", severity: "medium", mitre: "T1567.002", tactic: "Exfiltration",
      description: `Zscaler: ${rm} created a share link on ${personal} from ${home}, a minute after the upload.` }),
    sentinel({ id: "dru07", ts: T(15), user: rm, srcIp: home, alertName: "Upload to a personal file-sharing site by a user on the leavers watchlist", severity: "medium",
      mitre: "T1567.002", tactic: "Exfiltration", subject: "network",
      detail: "A user on the HR leavers watchlist uploaded data to a file-sharing site not sanctioned by the bank, minutes after exporting a report from the client CRM.",
      extendedProperties: { UserPrincipalName: rm, Destination: personal, Watchlist: "Leavers" },
      description: `Sentinel analytic: ${rm}, on the leavers watchlist, uploaded to ${personal} minutes after an export from the client CRM.` }),
  ], "inc:solo-pools:qb-departing-rm-client-list-upload");
}

// ══════════════════════════════════════════════════════════════════════════════
// 4. qb-deal-room-anyone-link
// ══════════════════════════════════════════════════════════════════════════════
function dealRoomAnyoneLink(): TelemetryEvent[] {
  const T = at("2026-12-02T07:40:00Z");
  const banker = "f.navarro@nexacorp.com", marketing = "l.brandt@nexacorp.com", lead = "k.osei@nexacorp.com";
  const outside = "198.51.100.247";
  const room = "https://nexacorp.sharepoint.com/sites/DealRoom-Orion/";
  const brochureSite = "https://nexacorp.sharepoint.com/sites/Marketing/";
  const file = (name: string) => `${room}Shared Documents/Orion/${name}`;
  const model = "Orion_Valuation_Model_v7.xlsx";
  const INC = "inc:solo-pools:qb-deal-room-anyone-link";
  const okta = { companyId: CX, user: banker, srcIp: outside, sessionId: "102dlrM4tQ8wZk2Vn6Xp3cB7j", userAgent: CHROME_WIN, os: "Windows", browser: "CHROME", geo: { country: "Romania", city: "Bucharest" } };
  const sp = (id: string, ts: string, operation: string, name: string, extra: Record<string, string>, d: string, mitre?: string) =>
    m365Operation({ companyId: CX, id, ts, user: banker, operation, workload: "SharePoint", srcIp: outside, userAgent: CHROME_WIN, objectId: file(name), siteUrl: room,
      fileName: name, fileExtension: name.split(".").pop(), severity: mitre === "T1567" || !mitre ? "high" : "medium", ...(mitre ? { mitre, tactic: mitre === "T1567" ? "Exfiltration" : "Collection" } : {}),
      extra: { SourceRelativeUrl: "Shared Documents/Orion", ...extra }, description: d });
  return withIncident(byTime([
    // Look-alike: an "Anyone" link on a published brochure, made by Marketing from the office.
    benign(m365Operation({ companyId: CX, id: "dlr00", ts: T(-140), user: marketing, operation: "AnonymousLinkCreated", workload: "SharePoint", srcIp: OFFICE_EGRESS, userAgent: EDGE_WIN,
      objectId: `${brochureSite}Shared Documents/Published/Retail_Savings_Rates_December.pdf`, siteUrl: brochureSite, fileName: "Retail_Savings_Rates_December.pdf", fileExtension: "pdf", extra: { SourceRelativeUrl: "Shared Documents/Published" },
      severity: "low", description: `SharePoint audit: AnonymousLinkCreated by ${marketing} from the office egress on Retail_Savings_Rates_December.pdf in the Marketing site's Published folder.` }),
      "Marketing's public link on the published rates brochure: a public document, from the office, by its owner."),
    oktaPolicyChallenge({ ...okta, id: "dlr01", ts: T(0), severity: "medium", mitre: "T1078", tactic: "Initial Access",
      description: `Okta sign-on policy CHALLENGE for ${banker} from ${outside}: password accepted, second factor required.` }),
    oktaMfa({ ...okta, id: "dlr02", ts: T(0.2), mitre: "T1621", tactic: "Credential Access", result: "sent", severity: "low",
      description: `Okta Verify push sent to ${banker} for the sign-in from ${outside}.` }),
    oktaMfa({ ...okta, id: "dlr03", ts: T(0.9), result: "approved", severity: "medium", mitre: "T1078", tactic: "Initial Access",
      description: `${banker} approved the single Okta Verify push for the sign-in from ${outside}.` }),
    oktaSignIn({ ...okta, id: "dlr04", ts: T(1), mfaUsed: true, severity: "medium", mitre: "T1078", tactic: "Initial Access",
      description: `Okta session started for ${banker} from ${outside}.` }),
    oktaAppSso({ ...okta, id: "dlr05", ts: T(2), mitre: "T1078", tactic: "Initial Access", app: "Microsoft Office 365", severity: "medium",
      description: `${banker}'s new Okta session signed in to Microsoft Office 365 from ${outside}.` }),
    sp("dlr06", T(6), "FileDownloaded", "Orion_Management_Presentation.pdf", {}, `SharePoint audit: FileDownloaded by ${banker} from ${outside}: Orion_Management_Presentation.pdf in the DealRoom-Orion site.`, "T1213.002"),
    sp("dlr07", T(6.6), "FileDownloaded", model, {}, `SharePoint audit: FileDownloaded by ${banker} from ${outside}: ${model} in the DealRoom-Orion site.`, "T1213.002"),
    sp("dlr08", T(7.1), "FileDownloaded", "Orion_Customer_Contracts_Summary.xlsx", {}, `SharePoint audit: FileDownloaded by ${banker} from ${outside}: Orion_Customer_Contracts_Summary.xlsx in the DealRoom-Orion site.`, "T1213.002"),
    sp("dlr09", T(9), "AnonymousLinkCreated", model, {}, `SharePoint audit: AnonymousLinkCreated by ${banker} from ${outside} on ${model} in the DealRoom-Orion site.`, "T1567"),
    ticket({ id: "dlr10", ts: T(95), mitre: "T1567", tactic: "Exfiltration", number: "INC0093771", state: "New", caller: lead, severity: "high",
      shortDescription: "Anyone link on the Orion valuation model that no one on the deal team created",
      description: `ServiceNow incident INC0093771 from ${lead}: the sharing panel of ${model} in DealRoom-Orion shows an Anyone link created this morning under ${banker}'s name; ${banker} says they made no link and were not working at that hour.` }),
    sentinel({ id: "dlr11", ts: T(10), user: banker, srcIp: outside, alertName: "Activity from infrequent country", severity: "medium", alertKind: "mcas",
      mitre: "T1078", tactic: "Initial Access",
      detail: "SharePoint downloads and an Anyone link by the user from a country none of the organization's users signed in from recently.",
      extendedProperties: { UserPrincipalName: banker, IPAddress: outside },
      description: `Defender for Cloud Apps alert in Sentinel: activity from an infrequent country for ${banker} from ${outside}, SharePoint downloads and an Anyone link.` }),
  ]), INC);
}

// ══════════════════════════════════════════════════════════════════════════════
// 5. qb-exchange-admin-cfo-mailbox
// ══════════════════════════════════════════════════════════════════════════════
function adminCfoMailbox(): TelemetryEvent[] {
  const T = at("2026-12-03T19:20:00Z");
  const admin = "a.fischer@nexacorp.com", ceo = "r.hartmann@nexacorp.com", assistant = "n.kaya@nexacorp.com", cfo = "m.vogel@nexacorp.com";
  const home = "198.51.100.75";
  const INC = "inc:solo-pools:qb-exchange-admin-cfo-mailbox";
  const grant = (id: string, ts: string, ip: string, mailbox: string, to: string, autoMap: "True" | "False", more: Partial<Parameters<typeof m365Operation>[0]>) =>
    m365Operation({ companyId: CX, id, ts, user: admin, operation: "Add-MailboxPermission", workload: "Exchange", srcIp: ip,
      extra: { "Parameters.Identity": mailbox, "Parameters.User": to, "Parameters.AccessRights": "FullAccess", "Parameters.InheritanceType": "All", "Parameters.AutoMapping": autoMap },
      severity: "medium", description: "", ...more });
  // The token behind a mailbox read (AppAccessContext.IssuedAtTime) was issued when the session signed in, before the grant.
  const issued = (ts: string) => ts.replace(/\.\d+Z$/, "");
  const read = (id: string, ts: string, who: string, ip: string, mailbox: string, access: "Bind" | "Sync", count: string, issuedAt: string, more: Partial<Parameters<typeof m365Operation>[0]>) =>
    m365Operation({ companyId: CX, id, ts, user: who, operation: "MailItemsAccessed", workload: "Exchange", srcIp: ip,
      extra: { MailboxOwnerUPN: mailbox, LogonType: "2", MailAccessType: access, OperationCount: count, "AppAccessContext.IssuedAtTime": issued(issuedAt) }, severity: "medium", description: "", ...more });
  return withIncident(byTime([
    benign(ticket({ id: "dxa00", ts: T(-1500), number: "RITM0042377", table: "sc_req_item", state: "Closed Complete", caller: ceo, severity: "informational",
      shortDescription: "Full Access to my mailbox for my assistant",
      description: `ServiceNow request RITM0042377 from ${ceo}: give ${assistant} Full Access to the CEO mailbox for diary and correspondence; approved by ${ceo}, fulfilled by ${admin}.` }),
      "The CEO's own request for the assistant's access, approved and fulfilled."),
    benign(grant("dxa01", T(-1460), OFFICE_EGRESS, ceo, assistant, "True", { severity: "low",
      description: `Exchange admin audit: Add-MailboxPermission by ${admin} from the office egress, ${assistant} gets FullAccess to ${ceo}'s mailbox, InheritanceType All, AutoMapping True.` }),
      "The grant RITM0042377 asked for, run from the office by the Exchange administrator."),
    benign(read("dxa02", T(-1400), assistant, OFFICE_EGRESS, ceo, "Bind", "2", T(-1430), { severity: "low",
      description: `Exchange mailbox audit: MailItemsAccessed by ${assistant} on ${ceo}'s mailbox as a delegate (LogonType 2), Bind, 2 items, from the office egress.` }),
      "The assistant opening the CEO's mailbox after the approved grant."),
    grant("dxa05", T(7), home, cfo, admin, "False", { severity: "high", mitre: "T1098.002", tactic: "Persistence",
      description: `Exchange admin audit: Add-MailboxPermission by ${admin} from ${home}, ${admin} gets FullAccess to ${cfo}'s mailbox, InheritanceType All, AutoMapping False.` }),
    read("dxa06", T(12), admin, home, cfo, "Bind", "3", T(-4), { severity: "high", mitre: "T1114.002", tactic: "Collection",
      description: `Exchange mailbox audit: MailItemsAccessed by ${admin} on ${cfo}'s mailbox as a delegate (LogonType 2), Bind, 3 items, from ${home}.` }),
    read("dxa07", T(21), admin, home, cfo, "Sync", "1", T(-4), { severity: "high", mitre: "T1114.002", tactic: "Collection",
      description: `Exchange mailbox audit: MailItemsAccessed by ${admin} on ${cfo}'s mailbox as a delegate (LogonType 2), Sync of a folder, from ${home}.` }),
    ticket({ id: "dxa08", ts: T(800), mitre: "T1098.002", tactic: "Persistence", number: "INC0093802", state: "New", caller: "iam.review@nexacorp.com", systemCaller: true, severity: "high",
      shortDescription: "Mailbox Full Access grant on the CFO mailbox with no request",
      description: `ServiceNow incident INC0093802 from the daily mailbox-permission review: FullAccess on ${cfo}'s mailbox for ${admin}, AutoMapping False, matches no approved request.` }),
    sentinel({ id: "dxa09", ts: T(8), user: admin, srcIp: home, alertName: "FullAccess granted on an executive mailbox outside a change", severity: "medium",
      mitre: "T1098.002", tactic: "Persistence", subject: "identity",
      detail: "Add-MailboxPermission FullAccess on a mailbox in the executive watchlist, by an admin from an address not seen for that admin, with no open change.",
      extendedProperties: { Actor: admin, Mailbox: cfo, IPAddress: home, AccessRights: "FullAccess" },
      description: `Sentinel analytic: ${admin} granted FullAccess on ${cfo}'s mailbox from ${home}, an address not seen for this admin, with no open change.` }),
  ]), INC);
}

// ══════════════════════════════════════════════════════════════════════════════
// 6. web-ebanking-credential-stuffing
// ══════════════════════════════════════════════════════════════════════════════
function ebankingStuffing(): TelemetryEvent[] {
  const T = at("2026-12-04T01:10:00Z");
  const site: WebSite = { site: "ebanking.nexacorp.com", host: "web-ebank-01.nexacorp.com", ip: "10.20.46.21", server: "nginx" };
  const UA_BOT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
  const UA_CUSTOMER = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15";
  const customer = "192.0.2.172";
  const bots = ["192.0.2.173", "192.0.2.174", "192.0.2.175", "192.0.2.176"];
  const login = "/api/v1/auth/login";
  // [address index, status]: stolen pairs tried, most rejected, two accepted.
  const plan: [number, number][] = [[0, 401], [1, 401], [2, 401], [3, 401], [0, 401], [1, 200], [2, 401], [3, 401], [0, 401], [1, 401], [2, 401], [3, 200], [0, 401], [1, 401], [2, 401], [0, 401]];
  const rows: TelemetryEvent[] = [
    // Look-alike: a customer opens the login page, mistypes twice, gets in and reads the summary.
    benign(webAccess(site, { id: "ebs00", ts: T(-55), srcIp: customer, path: "/login", status: 200, bytes: 9_812, ua: UA_CUSTOMER, severity: "low",
      description: `Web access log: GET /login on ${site.site} from ${customer}, status 200.` }), "A customer opening the e-banking login page before signing in."),
    ...[401, 401, 200].map((status, i) => benign(webAccess(site, { id: `ebs0${1 + i}`, ts: T(-54 + i * 0.7), srcIp: customer, method: "POST", path: login, status, bytes: status === 200 ? 1_284 : 188, sent: 412,
      ua: UA_CUSTOMER, referer: `https://${site.site}/login`, severity: "low",
      description: `Web access log: POST ${login} on ${site.site} from ${customer}, status ${status}, referrer the login page.` }),
      status === 200 ? "The same customer's third try going through, after the login page, from one browser." : "A customer mistyping the password on the login page and trying again.")),
    benign(webAccess(site, { id: "ebs04", ts: T(-52), srcIp: customer, path: "/api/v1/accounts/summary", status: 200, bytes: 6_220, ua: UA_CUSTOMER, referer: `https://${site.site}/home`, severity: "low",
      description: `Web access log: GET /api/v1/accounts/summary on ${site.site} from ${customer}, status 200.` }), "The customer's account summary after signing in."),
  ];
  plan.forEach(([b, status], i) => rows.push(webAccess(site, {
    id: `ebs${String(10 + i)}`, ts: T(i * 0.4), srcIp: bots[b], method: "POST", path: login, status, bytes: status === 200 ? 1_284 : 188, sent: 384 + ((i * 7) % 23), ua: UA_BOT,
    severity: status === 200 ? "medium" : "low", mitre: "T1110.004", tactic: "Credential Access",
    // Each try posts another username and password from the list, so the body size differs request to request.
    description: `Web access log: POST ${login} on ${site.site} from ${bots[b]}, status ${status}, ${384 + ((i * 7) % 23)}-byte request, no referrer.`,
  })));
  rows.push(
    webAccess(site, { id: "ebs30", ts: T(5), mitre: "T1078", tactic: "Initial Access", srcIp: bots[1], path: "/api/v1/accounts/summary", status: 200, bytes: 6_104, ua: UA_BOT, severity: "medium",
      description: `Web access log: GET /api/v1/accounts/summary on ${site.site} from ${bots[1]}, status 200, no referrer.` }),
    webAccess(site, { id: "ebs31", ts: T(6.2), srcIp: bots[1], method: "POST", path: "/api/v1/payees", status: 201, bytes: 402, sent: 566, ua: UA_BOT, severity: "high", mitre: "T1657", tactic: "Impact",
      description: `Web access log: POST /api/v1/payees on ${site.site} from ${bots[1]}, status 201.` }),
    webAccess(site, { id: "ebs32", ts: T(7.4), srcIp: bots[1], method: "POST", path: "/api/v1/transfers", status: 202, bytes: 518, sent: 744, ua: UA_BOT, severity: "high", mitre: "T1657", tactic: "Impact",
      description: `Web access log: POST /api/v1/transfers on ${site.site} from ${bots[1]}, status 202.` }),
    wafRequest(site, { id: "ebs33", ts: T(6.5), mitre: "T1110.004", tactic: "Credential Access", srcIp: bots[0], method: "POST", path: login, action: "block", rule: "rate", ruleName: "ebanking-login-rate", rateLimit: 10, rateWindowSec: 300,
      ua: UA_BOT, severity: "medium",
      description: `WAF: the rate rule ebanking-login-rate blocked POST ${login} from ${bots[0]}.` }),
    ticket({ id: "ebs34", ts: T(420), mitre: "T1657", tactic: "Impact", number: "INC0093855", state: "New", caller: "customer.care@nexacorp.com", systemCaller: true, severity: "high",
      shortDescription: "Customer reports a payee and a transfer they did not make in e-banking", eventType: "policy_modification",
      description: "ServiceNow incident INC0093855 from Customer Care: a retail customer called about a new payee and a pending transfer in e-banking overnight that they did not make; the customer uses the same password on other sites." }),
  );
  return withIncident(rows.sort((a, b) => Date.parse(a.ts) - Date.parse(b.ts)), "inc:solo-pools:web-ebanking-credential-stuffing");
}

export const SOLO_POOLS_QB: AiStoryDef[] = [
  { id: "okta-aitm-client-payment-redirect", title: "Relayed Okta Sign-In, Then the Session Mails a Client New Settlement Instructions",
    complexity: "advanced", mode: "solo", companies: ["quantumbank"], seat: "finance", officeEgress: OFFICE_EGRESS, events: authoredFor("quantumbank", aitmPaymentRedirect()) },
  { id: "web-card-testing-checkout", title: "Checkout Authorize Endpoint Is Used to Test a List of Cards",
    complexity: "advanced", mode: "solo", companies: ["rocketstack", "globallogis", "quantumbank"], events: authoredFor("rocketstack", cardTesting()) },
  { id: "qb-departing-rm-client-list-upload", title: "A Banker Who Resigned Exports the Client Book and Uploads It to a File-Sharing Site",
    complexity: "advanced", mode: "solo", companies: ["quantumbank"], seat: "finance", officeEgress: OFFICE_EGRESS, events: authoredFor("quantumbank", departingUpload()) },
  { id: "qb-deal-room-anyone-link", title: "One Approved Push from Abroad, Then an Anyone Link on the Deal Model",
    complexity: "advanced", mode: "solo", companies: ["quantumbank"], seat: "finance", officeEgress: OFFICE_EGRESS, events: authoredFor("quantumbank", dealRoomAnyoneLink()) },
  { id: "qb-exchange-admin-cfo-mailbox", title: "The Exchange Administrator Grants Themselves Full Access to the CFO Mailbox",
    complexity: "advanced", mode: "solo", companies: ["quantumbank"], seat: "it", officeEgress: OFFICE_EGRESS, events: authoredFor("quantumbank", adminCfoMailbox()) },
  { id: "web-ebanking-credential-stuffing", title: "Stolen Password Pairs Tried on the E-Banking Login, Then a New Payee",
    complexity: "advanced", mode: "solo", companies: ["quantumbank"], events: authoredFor("quantumbank", ebankingStuffing()) },
];
