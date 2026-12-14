import type { PhishCase } from "../types";

const ENVID = "c4a81f3e-92d7-4b1a-8e60-5f3d07b2a9c6";
const ENV = `https://app.inkpath.net/sign/e/${ENVID}?t=eyJyIjoibi50aWVybmFuIiwiZSI6ImM0YTgxZjNlIn0.cX7jkTvAKyKj`;
const ENV_CD = `https://app.inkpath.net/sign/e/${ENVID}?t=eyJyIjoiYy5kdW5sZWF2eSIsImUiOiJjNGE4MWYzZSJ9.F-AHLe3qhph0`;
const VIEW = `https://app.inkpath.net/sign/e/${ENVID}/view`;
const DOC = `https://app.inkpath.net/sign/e/${ENVID}/doc/1`;
const HELP = "https://help.inkpath.net/signing/access-codes";
const PRIVACY = "https://www.inkpath.net/legal/privacy";
const REPORT = `https://www.inkpath.net/report?env=${ENVID}`;
const HOME = "https://www.inkpath.net/";
const VIEW_LINK = "https://view.inkpathdocs.com/d/DV2027-4471";
const LOGIN =
  "https://login.inkpathdocs.com/common/oauth2/v2.0/authorize?client_id=4765445b-32c6-49b0-83e6-1d93765276ca&response_type=code%20id_token&scope=openid%20profile&response_mode=form_post&sso_reload=true";
const KIT = "https://login.inkpathdocs.com";
const PDF = `${VIEW_LINK}/agreement.pdf`;
const SP_PROC = "https://lettermoyfoods.sharepoint.com/sites/Procurement/SitePages/Home.aspx";
const SP_PROC_DOCS = "https://lettermoyfoods.sharepoint.com/sites/Procurement/Shared%20Documents/Forms/AllItems.aspx";
const SP_FIN = "https://lettermoyfoods.sharepoint.com/sites/Finance/SitePages/Home.aspx";
const SUBJECT = "Dunvarra Packaging sent you a document to review and sign: Supply Agreement 2027";

const EDGE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0";
const CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";
const LINUX = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";
const OUTLOOK = "Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.20517; Pro)";
const TEAMS = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0 Teams/25290.205.4069.4894";

const NT = { user: "n.tiernan", host: "LM-NB-0412", clientIp: "10.20.14.63", userAgent: EDGE };
const CD = { user: "c.dunleavy", host: "LM-NB-0377", clientIp: "10.20.15.21", userAgent: CHROME };
const OFFICE = { clientIp: "192.0.2.26", asn: "AS64700 (Callowmore Fibre Ltd)", location: "Cork, IE" };
const RELAY = { clientIp: "198.51.100.124", asn: "AS64701 (Veldwerk Hosting B.V.)", location: "Amsterdam, NL" };
const REPLAY = { clientIp: "192.0.2.37", asn: "AS64702 (Pellbrook Cloud Ltd)", location: "London, GB" };
const S_NT = "1a65e751-fe7b-49a3-a9ce-7fa314cdd3ef";
const S_KIT = "0ab69198-94a1-4084-b66e-5ed497a117d0";
const S_CD = "2a5936ac-73e3-4c93-97f0-3bbd2306cb8c";
const NRD = "Newly Registered Domain";

// Microsoft Purview unified audit log (Exchange mailbox records). CreationTime is UTC without a zone
// suffix; field names as Microsoft documents them for MailItemsAccessed (RecordType 50) and Send (2).
const TENANT = "077a77ff-e2d7-4627-9258-637e4cbb5038";
const MBX_GUID = "5c0e8a3d-2f71-4b96-a1d4-7e93c6f20b58";
const NT_SID = "S-1-5-21-2481935706-1384729105-3920571846-41873";
const EXO_APP = "00000002-0000-0ff1-ce00-000000000000";
const OWA_APP = "9199bf20-a13f-4107-85dc-02114787ef48";
const OUTLOOK_APP = "d3590ed6-52b3-4102-aeff-aad2292ab01c";
const X_NT = "6b8e1f04-93a2-4c57-b0d1-2e7a59c4f813";
const X_KIT = "e05d27b9-4c16-4a83-9f72-d81b3a6c0e54";
const F_INBOX = "LgAAAADt8Q0n9Xv4S6yM1kR2bHwJAQBc3eE7nA5uQ4mZ0t2yWv8hAAAAAAEMAAAB";
const F_SENT = "LgAAAADt8Q0n9Xv4S6yM1kR2bHwJAQBc3eE7nA5uQ4mZ0t2yWv8hAAAAAAEJAAAB";
const F_RSS = "LgAAAADt8Q0n9Xv4S6yM1kR2bHwJAQBc3eE7nA5uQ4mZ0t2yWv8hAAAAABr9AAAB";
interface PurviewIn {
  time: string; id: string; op: "MailItemsAccessed" | "Send"; ip: string; client: string; app: string;
  session: string; aad: string; issued: string; token: string;
  access?: "Bind" | "Sync"; folders?: { id: string; path: string; items: string[] }[]; syncFolder?: { id: string; path: string };
  item?: { id: string; msgId: string; size: number; subject: string };
}
function purview(o: PurviewIn): string {
  const rec: Record<string, unknown> = {
    CreationTime: o.time, Id: o.id, Operation: o.op, OrganizationId: TENANT, RecordType: o.op === "Send" ? 2 : 50,
    ResultStatus: "Succeeded", UserKey: "10032004A8C3F1D2", UserType: 0, Version: 1, Workload: "Exchange",
    UserId: "n.tiernan@lettermoy-foods.ie",
    AppAccessContext: { AADSessionId: o.aad, IssuedAtTime: o.issued, UniqueTokenId: o.token },
    AppId: EXO_APP, ClientAppId: o.app, ClientIPAddress: o.ip, ClientInfoString: o.client,
    ExternalAccess: false, InternalLogonType: 0, LogonType: 0, LogonUserSid: NT_SID,
    MailboxGuid: MBX_GUID, MailboxOwnerSid: NT_SID, MailboxOwnerUPN: "n.tiernan@lettermoy-foods.ie",
  };
  if (o.op === "MailItemsAccessed") rec.OperationProperties = [{ Name: "MailAccessType", Value: o.access }, { Name: "IsThrottled", Value: "False" }];
  rec.OrganizationName = "lettermoyfoods.onmicrosoft.com";
  rec.OriginatingServer = "AS8PR03MB6950 (15.20.10433.009)";
  rec.SessionId = o.session;
  if (o.folders) {
    rec.Folders = o.folders.map(f => ({ FolderItems: f.items.map(m => ({ InternetMessageId: m })), Id: f.id, Path: f.path }));
    rec.OperationCount = o.folders.reduce((n, f) => n + f.items.length, 0);
  }
  // Sync is audited per folder (Microsoft Learn, "Use MailItemsAccessed to investigate compromised accounts"): the record names the synced folder, never single items.
  if (o.syncFolder) { rec.Folders = [{ Id: o.syncFolder.id, Path: o.syncFolder.path }]; rec.OperationCount = 1; }
  if (o.item) rec.Item = { Id: o.item.id, InternetMessageId: o.item.msgId, IsRecord: false, ParentFolder: { Id: F_SENT, Path: "\\Sent Items" }, SizeInBytes: o.item.size, Subject: o.item.subject };
  return JSON.stringify(rec);
}
// Exchange admin cmdlet records in the unified audit log (RecordType 1, ExchangeAdmin): the cmdlet's
// parameters as a Name/Value array, ResultStatus "True", ClientIP with the source port.
function exoAdmin(o: { time: string; id: string; ip: string; port: number; app: string; pool: string; server: string; session: string; aad?: string; issued?: string; token?: string; rule: string; params: [string, string][] }): string {
  return JSON.stringify({
    CreationTime: o.time, Id: o.id, Operation: "New-InboxRule", OrganizationId: TENANT, RecordType: 1, ResultStatus: "True",
    UserKey: "10032004A8C3F1D2", UserType: 0, Version: 1, Workload: "Exchange", ClientIP: `${o.ip}:${o.port}`,
    ObjectId: `EURPR03A007.prod.outlook.com/Microsoft Exchange Hosted Organizations/lettermoyfoods.onmicrosoft.com/n.tiernan\\${o.rule}`,
    UserId: "n.tiernan@lettermoy-foods.ie", AppId: EXO_APP, AppPoolName: o.pool, ClientAppId: o.app, CorrelationID: "", ExternalAccess: false,
    OrganizationName: "lettermoyfoods.onmicrosoft.com", OriginatingServer: `${o.server} (15.20.10433.009)`,
    Parameters: o.params.map(([Name, Value]) => ({ Name, Value })),
    SessionId: o.session,
    ...(o.aad ? { AppAccessContext: { AADSessionId: o.aad, IssuedAtTime: o.issued, UniqueTokenId: o.token } } : {}),
  });
}
const MINE = { ip: "192.0.2.26", client: "Client=MSExchangeRPC", app: OUTLOOK_APP, session: X_NT, aad: S_NT };
const KITS = { ip: "192.0.2.37", client: "Client=OWA;Action=ViaProxy", app: OWA_APP, session: X_KIT, aad: S_KIT };

const CLEAN = [
  { engine: "Arclight", verdict: "clean" as const },
  { engine: "Vigilo", verdict: "clean" as const },
  { engine: "Northwatch", verdict: "clean" as const },
  { engine: "Kestrel", verdict: "clean" as const },
  { engine: "Bastion", verdict: "clean" as const },
];

export const case_: PhishCase = {
  id: "supply-agreement-envelope",
  title: "Supply agreement envelope after an identity alert",
  channel: "email",
  level: "expert",
  org: { name: "Lettermoy Foods", sector: "Food manufacturer (dairy desserts and cheese)", country: "Ireland", size: "about 340 staff", mailPlatform: "Exchange Online (EU region) with Microsoft Entra ID", domain: "lettermoy-foods.ie" },
  brief:
    "Alert ALR-2026-12-08-0193 (Microsoft Entra ID Protection, through the SIEM), opened 08:41 Europe/Dublin: 'Unfamiliar sign-in properties', risk level medium, user n.tiernan@lettermoy-foods.ie (Procurement Manager). " +
    "The detection refers to the Entra sign-in event at 08:40:12 with correlation ID eda49e16-a8a0-4ba8-baa5-c31b00f63c2c. n.tiernan has not contacted the service desk today. " +
    "A mail search of her mailbox for messages with links received this morning returned the envelope below. Decide what it is, mark what supports your decision, scope it and choose the response.",
  artifact: {
    kind: "email",
    folder: "Inbox",
    fromName: "Dunvarra Packaging via Inkpath",
    fromAddress: "sign@inkpath.net",
    fromSpot: "s1",
    avatar: "inkpath",
    to: "n.tiernan@lettermoy-foods.ie",
    date: "Tue 08/12/2026 08:14",
    dateSpot: "s3",
    subject: SUBJECT,
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "EXTERNAL: This email came from outside Lettermoy Foods. Do not click links or open attachments unless you know the sender and expected the message." },
    ],
    theme: { page: "#f6f4f5", card: "#ffffff", text: "#1f2937", muted: "#6b7280", link: "#BE185D", font: "sans", width: 600, border: true, headerBar: "#BE185D" },
    body: [
      { t: "brandmark", spot: "s5", brand: "inkpath", size: 22 },
      { t: "h", inl: [{ t: "spot", spot: "s6", text: "Dunvarra Packaging sent you a document to review and sign." }] },
      { t: "p", inl: [{ t: "spot", spot: "s7", text: "Hello Niamh Tiernan," }] },
      { t: "p", inl: [
        "Please review and sign ", { t: "spot", spot: "s8", text: "Dunvarra_Lettermoy_Supply_Agreement_2027.pdf", bold: true }, " (1 page).",
      ] },
      { t: "button", spot: "s9", text: "Review document", href: ENV, color: "#BE185D", shape: "rect" },
      { t: "p", inl: [
        "Message from the sender: ",
        { t: "spot", spot: "s10", text: "\"Hi Niamh, please find our supply agreement for 2027 with the updated pricing schedule. We would be grateful for your signature before Friday so the new terms can start in January. Kind regards, Dunvarra Packaging contracts team\"" },
      ] },
      { t: "p", inl: [{ t: "spot", spot: "s11", text: "This envelope expires on 15 December 2026." }] },
      { t: "small", inl: [{ t: "spot", spot: "s12", text: "Envelope ID: C4A81F3E-92D7-4B1A-8E60-5F3D07B2A9C6" }] },
      { t: "hr" },
      { t: "small", inl: [{ t: "spot", spot: "s13", text: "Do not share this email. It contains a secure link to Inkpath; anyone with the link could sign for you." }] },
      { t: "footerlinks", links: [
        { spot: "s14", text: "About access codes", href: HELP },
        { spot: "s15", text: "Privacy", href: PRIVACY },
        { spot: "s16", text: "Report this email", href: REPORT },
      ] },
      { t: "small", inl: [{ t: "spot", spot: "s17", text: "Inkpath Systems Ltd., 9 Harbour Lane, Cork T12 X7K2, Ireland" }] },
    ],
    headerSpots: [
      { spot: "h1", header: "Authentication-Results", match: "spf=pass (sender IP is 198.51.100.179)" },
      { spot: "h2", header: "DKIM-Signature", match: "d=inkpath.net" },
      { spot: "h3", header: "Reply-To", match: "dunvarra.contracts@orbimail.io" },
      { spot: "h4", header: "Return-Path", match: "bounce-c4a81f3e@mail.inkpath.net" },
      { spot: "h5", header: "Received", match: "mta-03.mail.inkpath.net (198.51.100.179)" },
      { spot: "h6", header: "X-Inkpath-Envelope", match: ENVID },
    ],
    reportedBy: "Not reported by the user. Found by mail search for alert ALR-2026-12-08-0193 (mailbox n.tiernan@lettermoy-foods.ie, messages with links received 07:00 to 08:41), Tue 08/12/2026 09:12",
    rawHeaders: `Received: from PA4PR03MB7134.eurprd03.prod.outlook.com (::1) by
 AS8PR03MB6950.eurprd03.prod.outlook.com with HTTPS; Tue, 8 Dec 2026 08:14:53
 +0000
Received: from DU2PR04CA0118.eurprd04.prod.outlook.com (2603:10a6:10:230::13)
 by PA4PR03MB7134.eurprd03.prod.outlook.com (2603:10a6:102:f2::9) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10433.9; Tue, 8 Dec
 2026 08:14:53 +0000
Received: from DB1PEPF000509F4.eurprd03.prod.outlook.com
 (2603:10a6:10:230:cafe::2e) by DU2PR04CA0118.outlook.office365.com
 (2603:10a6:10:230::13) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10412.12 via Frontend Transport; Tue,
 8 Dec 2026 08:14:52 +0000
Received: from mta-03.mail.inkpath.net (198.51.100.179) by
 DB1PEPF000509F4.mail.protection.outlook.com (10.167.242.70) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.10412.12
 via Frontend Transport; Tue, 8 Dec 2026 08:14:52 +0000
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=inkpath.net; s=ip2026;
        t=1796717690; h=from:reply-to:to:subject:date:message-id:mime-version;
        bh=69L3Mx6ba6Vcg+gEyiNCFOpRvSeXYVC9pJ5LxiqxEYI=;
        b=tUqFyrDeRns02ESKYevM/2in+UwkoCVFzsdQaI5prDChQKJ2gGVLdrQ6epSj
	 rZxpZSYTIPdzMXVKnJ4d50OQzoXGHn7HQ0f/1nHOMrC10HXSNPMB+MzqZgm5QILLaFxHGt0s
	 xnSQ8nrw1Z/F5uc/NWRPEWS/KTa3WHZKXetfuvr7xitPh3c+4W5paIxAUYfL6HzmSr7EdtDg
	 dXKRGTcVriI1oYwZ/A6IwPAg8ZkhL6PZnB0/M3Dondr20ZKWf872kyP3tIHwi3a4C3d7YmHw
	 GpRlqZKkZuRKLWyEahp0gwWs/sr3A72XECxSaAuArhPRO+d8xicA2m++TQIdRAuPqA==
Received: from sign-mailer-12 (unknown [10.48.6.12])
        by mta-03.mail.inkpath.net (Postfix) with ESMTP id 4jkBbG2FltzPTRk
        for <n.tiernan@lettermoy-foods.ie>; Tue,  8 Dec 2026 08:14:50 +0000 (UTC)
From: Dunvarra Packaging via Inkpath <sign@inkpath.net>
Reply-To: Dunvarra Packaging <dunvarra.contracts@orbimail.io>
To: Niamh Tiernan <n.tiernan@lettermoy-foods.ie>
Subject: ${SUBJECT}
Date: Tue, 08 Dec 2026 08:14:50 +0000
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="ip_alt_8e4b27c1f6"
X-Inkpath-Envelope: ${ENVID}
X-Inkpath-Template: envelope.sign_request.v7
Message-Id: <4jkBbG2FltzPTRk@mta-03.mail.inkpath.net>
Return-Path: <bounce-c4a81f3e@mail.inkpath.net>
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 08:14:52.6318
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 5b2e91c7-4d3a-4f86-0c27-08df550355a4
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: 077a77ff-e2d7-4627-9258-637e4cbb5038:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 DB1PEPF000509F4:EE_|PA4PR03MB7134:EE_|AS8PR03MB6950:EE_
X-MS-Exchange-Organization-AuthSource:
 DB1PEPF000509F4.eurprd03.prod.outlook.com
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: 5b2e91c7-4d3a-4f86-0c27-08df550355a4
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|82310400026|376014|61400799027;
X-Forefront-Antispam-Report:
 CIP:198.51.100.179;CTRY:IE;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mta-03.mail.inkpath.net;PTR:mta-03.mail.inkpath.net;CAT:NONE;SFS:(13230040)(82310400026)(376014)(61400799027);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 08:14:52.4127
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: 5b2e91c7-4d3a-4f86-0c27-08df550355a4
X-MS-Exchange-CrossTenant-Id: 077a77ff-e2d7-4627-9258-637e4cbb5038
X-MS-Exchange-CrossTenant-AuthSource:
 DB1PEPF000509F4.eurprd03.prod.outlook.com
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: PA4PR03MB7134
X-MS-Exchange-Transport-EndToEndLatency: 00:00:01.4386215
X-MS-Exchange-Processed-By-BccFoldering: 15.20.10433.009
X-Microsoft-Antispam-Mailbox-Delivery:
 ucf:0;jmr:0;auth:0;dest:I;ENG:(910001)(944506478)(944626604)(920097)(930097)(3100021)(140003);`,
    gateway: {
      mxHop: "DB1PEPF000509F4.mail.protection.outlook.com",
      stamp: `Authentication-Results: spf=pass (sender IP is 198.51.100.179)
 smtp.mailfrom=mail.inkpath.net; dkim=pass (signature was verified)
 header.d=inkpath.net;dmarc=pass action=none
 header.from=inkpath.net;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of mail.inkpath.net
 designates 198.51.100.179 as permitted sender) receiver=protection.outlook.com;
 client-ip=198.51.100.179; helo=mta-03.mail.inkpath.net; pr=C`,
    },
  },
  tools: {
    people: [
      { user: "n.tiernan", role: "Procurement manager" },
      { user: "c.dunleavy", role: "Packaging buyer" },
      { user: "e.mcgrory", role: "Head of sales" },
      { user: "r.ruane", role: "Quality manager" },
      { user: "m.gilsenan", role: "No mailbox in the directory (former purchasing assistant, left in 2025)" },
    ],
    urls: [
      {
        url: ENV,
        redirects: [
          { url: ENV, status: 302 },
          { url: VIEW, status: 200 },
        ],
        finalUrl: VIEW,
        finalTitle: "Review and sign | Inkpath",
        httpRequests: [
          { method: "GET", url: ENV, status: 302, note: `Token accepted for envelope c4a81f3e; Location: /sign/e/${ENVID}/view` },
          { method: "GET", url: VIEW, status: 200, note: "text/html, 24 KB; Strict-Transport-Security: max-age=63072000" },
          { method: "GET", url: "https://static.inkpath.net/sign/app.91c4e2.js", status: 200, note: "application/javascript, 244 KB" },
          { method: "GET", url: DOC, status: 200, note: `application/pdf, 41 KB, 1 page; PDF producer 'Microsoft Word 2021'; 1 link annotation, URI ${VIEW_LINK}` },
        ],
        screenshotNote:
          "Sandbox run at 09:20. An Inkpath page with the magenta header: 'Dunvarra Packaging sent you Dunvarra_Lettermoy_Supply_Agreement_2027.pdf'. The document viewer shows one page: a letterhead 'Dunvarra Packaging Ltd, Little Island, Cork', " +
          "the title 'Supply Agreement 2027', the line 'The full agreement and the 2027 pricing schedule are held in our secure document portal.' and a blue box 'Open full agreement'. " +
          "No signature field is placed on the page; the 'Finish' button stays greyed out. The sandbox did not click the box.",
      },
      {
        url: VIEW_LINK,
        redirects: [
          { url: VIEW_LINK, status: 302 },
          { url: HOME, status: 200 },
        ],
        finalUrl: HOME,
        finalTitle: "Inkpath | Sign documents online",
        httpRequests: [
          { method: "GET", url: VIEW_LINK, status: 302, note: "From the sandbox egress (hosting provider ASN): 0 bytes, no Set-Cookie; Location: https://www.inkpath.net/" },
          { method: "GET", url: HOME, status: 200, note: "text/html, 88 KB" },
          { method: "GET", url: VIEW_LINK, status: 302, note: `Repeated from a residential exit in Ireland: Location: ${LOGIN}` },
          { method: "GET", url: LOGIN, status: 200, note: "Residential exit, next request: text/html, 3.4 KB, title 'Checking your browser', one CAPTCHA widget; the sandbox did not get past it" },
        ],
        screenshotNote: "From the hosting egress: the Inkpath public homepage on www.inkpath.net. From the residential exit: a page 'Checking your browser' with a CAPTCHA box and no other content.",
      },
      {
        url: LOGIN,
        redirects: [
          { url: LOGIN, status: 302 },
          { url: HOME, status: 200 },
        ],
        finalUrl: HOME,
        finalTitle: "Inkpath | Sign documents online",
        httpRequests: [
          { method: "GET", url: LOGIN, status: 302, note: "From the sandbox egress (hosting provider ASN): 0 bytes; Location: https://www.inkpath.net/" },
          { method: "GET", url: HOME, status: 200, note: "text/html, 88 KB" },
        ],
        screenshotNote: "Opened directly from the hosting egress, the address sends the sandbox to the Inkpath public homepage.",
      },
      {
        url: HELP,
        finalUrl: HELP,
        finalTitle: "Access codes on envelopes | Inkpath Help",
        httpRequests: [{ method: "GET", url: HELP, status: 200, note: "text/html, 37 KB" }],
        screenshotNote:
          "Help article: 'A sender can protect an envelope with an access code and give it to the signer by phone or another channel. To sign, open the envelope from the link in the Inkpath email, enter the access code if the sender set one, and sign in your browser. An Inkpath account is optional for signers.'",
      },
      {
        url: PRIVACY,
        finalUrl: PRIVACY,
        finalTitle: "Privacy Notice | Inkpath",
        httpRequests: [{ method: "GET", url: PRIVACY, status: 200, note: "text/html, 61 KB" }],
        screenshotNote: "The Inkpath privacy notice, Inkpath Systems Ltd., Cork. No form.",
      },
      {
        url: REPORT,
        finalUrl: REPORT,
        finalTitle: "Report an envelope | Inkpath",
        httpRequests: [{ method: "GET", url: REPORT, status: 200, note: "text/html, 14 KB" }],
        screenshotNote: "A form to report an envelope to Inkpath's trust team, with the envelope ID already filled in and a reason list. It asks for nothing else.",
      },
    ],
    domains: [
      {
        domain: "inkpath.net",
        registered: "2010-08-17",
        registrar: "MarkMonitor Inc.",
        registrant: "Inkpath Systems Ltd.",
        nameServers: ["ns-611.awsdns-12.net", "ns-1302.awsdns-34.org", "ns-1795.awsdns-32.co.uk", "ns-188.awsdns-23.com"],
        mx: ["10 inbound.inkpath.net"],
        spf: "v=spf1 include:mail.inkpath.net -all",
        dmarc: "v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@inkpath.net",
        dkim: [{ selector: "ip2026", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA52Zzh2zDI3RejSE1+cj2wwpyL1vMFjORpCI2XrXYEtE5JpHt8b3v0qZ5ya+bXploJddW3nVXHQSLdJqJqzESwB5j9pW9MqMOj10djXRAozZDu67/5M801poymBHS6auFL79syUSQno5oCINvSO706rAzPrmfrYJoA7896wF4Ot/+pcLPhJGH+lFG/tdXxyJObKjW2tzitZL8W/vK+59mkti2hqtzmBgge87dYc/owl/FUx51cIqnahtcGfuCVHMZVIv2RMbVbalFSmGrIIhOUKLCFfMzSFv4405EPIGS0sULQR//tD6x4JLuicSLZKoy261i3mUNW01vFWMfitZN1QIDAQAB" }],
        a: ["198.51.100.184"],
        asn: "AS64634 (Inkpath Systems Ltd., IE)",
        reputation: CLEAN,
        categories: ["Business software", "Electronic signature"],
        firstSeen: "2010-09-02",
        cert: {
          issuer: "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
          subject: "CN=*.inkpath.net, O=Inkpath Systems Ltd., L=Cork, C=IE",
          san: ["*.inkpath.net", "inkpath.net"],
          notBefore: "2026-08-21",
          notAfter: "2027-03-08",
          ctFirstSeen: "2026-08-21",
        },
      },
      {
        domain: "mail.inkpath.net",
        mx: ["10 mta-01.mail.inkpath.net", "10 mta-02.mail.inkpath.net"],
        spf: "v=spf1 ip4:198.51.100.176/29 -all",
        a: ["198.51.100.179"],
        asn: "AS64634 (Inkpath Systems Ltd., IE)",
        reputation: CLEAN,
        categories: ["Electronic signature", "Transactional email"],
      },
      {
        domain: "inkpathdocs.com",
        registered: "2026-12-06",
        registrar: "NameSilo, LLC",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.veldwerkhost.net", "ns2.veldwerkhost.net"],
        a: ["198.51.100.124"],
        asn: "AS64701 (Veldwerk Hosting B.V., NL)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "suspicious", note: "Registered 2026-12-06; three host names in certificate transparency on the same day" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Electronic signature"],
        firstSeen: "2026-12-06",
        cert: {
          issuer: "Let's Encrypt YE1",
          subject: "CN=inkpathdocs.com",
          san: ["inkpathdocs.com", "login.inkpathdocs.com", "view.inkpathdocs.com"],
          notBefore: "2026-12-06T21:47:13Z",
          notAfter: "2027-03-06T21:47:12Z",
          ctFirstSeen: "2026-12-06",
        },
      },
      {
        domain: "login.inkpathdocs.com",
        a: ["198.51.100.124"],
        asn: "AS64701 (Veldwerk Hosting B.V., NL)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Electronic signature"],
        firstSeen: "2026-12-07",
      },
      {
        domain: "view.inkpathdocs.com",
        a: ["198.51.100.124"],
        asn: "AS64701 (Veldwerk Hosting B.V., NL)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Electronic signature"],
        firstSeen: "2026-12-07",
      },
      {
        domain: "orbimail.io",
        registered: "2011-04-19",
        registrar: "MarkMonitor Inc.",
        registrant: "Orbimail GmbH",
        nameServers: ["ns1.orbimail.io", "ns2.orbimail.io"],
        mx: ["10 mx1.orbimail.io", "10 mx2.orbimail.io"],
        spf: "v=spf1 include:_spf.orbimail.io -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@orbimail.io",
        dkim: [{ selector: "pm2024", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAvYyHRI85mqxomQWyBSvHT8rrw73yXbQu69JlaV1cj4wbIRmKMirYCKQlzctCa6e3VorlLE70NmjaLHNOayJ6YkxZGX5RLfFUNoxDoSIqSyBBTh44qvvSL9cbPlJP8c+/J/29lNhFYqphwnzSBhwYFOXtkmBvsXwORKyw9n4+YfcCIoofGAo1YeiknoUgFW1y99OfHAmCov3iTLtznTc5SlNC1K+O1JPEUw7AGVuHyIgDB53ZznE6AYpzWn5SAAElbUR/MmwLrKJod1lK+gIwRAu/GCHgEGNTvUE28bul+CxRtqKqUmwiUCV+tkhV8ZRCrcHFRXawwQkanMz8WDOhhwIDAQAB" }],
        a: ["198.51.100.212"],
        asn: "AS64610 (Orbimail GmbH, DE)",
        reputation: CLEAN,
        categories: ["Free webmail"],
        cert: {
          issuer: "Sectigo RSA Domain Validation Secure Server CA",
          subject: "CN=orbimail.io",
          san: ["orbimail.io", "www.orbimail.io", "mail.orbimail.io"],
          notBefore: "2026-09-15",
          notAfter: "2027-04-02",
          ctFirstSeen: "2026-09-15",
        },
      },
      {
        domain: "dunvarra-packaging.ie",
        registered: "2009-05-12",
        registrar: "Blacknight Internet Solutions Ltd",
        registrant: "Dunvarra Packaging Ltd",
        nameServers: ["ns1.dunvarra-packaging.ie", "ns2.dunvarra-packaging.ie"],
        mx: ["10 mail.dunvarra-packaging.ie"],
        spf: "v=spf1 mx ip4:198.51.100.130 -all",
        dmarc: "v=DMARC1; p=quarantine; rua=mailto:dmarc@dunvarra-packaging.ie",
        a: ["198.51.100.130"],
        asn: "AS64700 (Callowmore Fibre Ltd, IE)",
        reputation: CLEAN,
        categories: ["Business", "Manufacturing"],
        firstSeen: "2009-06-02",
      },
      {
        domain: "lettermoy-foods.ie",
        registered: "2003-09-15",
        registrar: "Blacknight Internet Solutions Ltd",
        registrant: "Lettermoy Foods Ltd",
        nameServers: ["ns1-04.azure-dns.com", "ns2-04.azure-dns.net", "ns3-04.azure-dns.org", "ns4-04.azure-dns.info"],
        mx: ["0 lettermoy-foods-ie.mail.protection.outlook.com"],
        spf: "v=spf1 include:spf.protection.outlook.com -all",
        dmarc: "v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@lettermoy-foods.ie",
        reputation: CLEAN,
        categories: ["Food and drink"],
        firstSeen: "2003-10-02",
      },
    ],
    ips: [
      {
        ip: "198.51.100.179",
        asn: "AS64634 (Inkpath Systems Ltd.)",
        country: "Ireland",
        rdns: "mta-03.mail.inkpath.net",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean", note: "Transactional mail of an e-signature service" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
      {
        ip: "198.51.100.124",
        asn: "AS64701 (Veldwerk Hosting B.V.)",
        country: "Netherlands",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "suspicious", note: "VPS range; TLS certificate for inkpathdocs.com served since 2026-12-06" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
      {
        ip: "192.0.2.37",
        asn: "AS64702 (Pellbrook Cloud Ltd)",
        country: "United Kingdom",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated", note: "VPS hosting range; address leased 2026-12-04" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
      {
        ip: "192.0.2.26",
        asn: "AS64700 (Callowmore Fibre Ltd)",
        country: "Ireland",
        rdns: "gw1.lettermoy-foods.ie",
        reputation: CLEAN,
      },
      {
        ip: "198.51.100.127",
        asn: "AS64703 (Navigli Net S.r.l.)",
        country: "Italy",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "unrated", note: "Hotel guest network range" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
    ],
    proxyTz: "Europe/Dublin (GMT, UTC+0)",
    proxyLogs: [
      { spot: "e7", time: "2026-12-08 08:09:44", ...NT, method: "GET", url: SP_PROC, status: 200, bytes: 48210, action: "allowed", category: "Business and Economy" },
      { spot: "e8", time: "2026-12-08 08:21:37", ...NT, method: "GET", url: ENV, status: 302, bytes: 395, location: `/sign/e/${ENVID}/view`, action: "allowed", category: "Business and Economy" },
      { spot: "e9", time: "2026-12-08 08:21:38", ...NT, method: "GET", url: VIEW, status: 200, bytes: 24577, action: "allowed", category: "Business and Economy" },
      { spot: "e10", time: "2026-12-08 08:22:09", ...NT, method: "GET", url: VIEW_LINK, status: 302, bytes: 382, location: LOGIN, referer: "https://app.inkpath.net/", action: "allowed", category: NRD },
      { spot: "e11", time: "2026-12-08 08:22:10", ...NT, method: "GET", url: LOGIN, status: 200, bytes: 61402, action: "allowed", category: NRD },
      { spot: "e12", time: "2026-12-08 08:22:27", ...NT, method: "POST", url: `${KIT}/common/GetCredentialType?mkt=en-GB`, status: 200, bytes: 1906, requestBytes: 1184, action: "allowed", category: NRD },
      { spot: "e13", time: "2026-12-08 08:22:41", ...NT, method: "POST", url: `${KIT}/common/login`, status: 200, bytes: 10744, requestBytes: 2317, action: "allowed", category: NRD },
      { spot: "e14", time: "2026-12-08 08:22:43", ...NT, method: "POST", url: `${KIT}/common/SAS/BeginAuth`, status: 200, bytes: 690, requestBytes: 412, action: "allowed", category: NRD },
      { spot: "e15", time: "2026-12-08 08:22:57", ...NT, method: "POST", url: `${KIT}/common/SAS/EndAuth`, status: 200, bytes: 702, requestBytes: 388, action: "allowed", category: NRD },
      { spot: "e16", time: "2026-12-08 08:22:59", ...NT, method: "POST", url: `${KIT}/common/SAS/ProcessAuth`, status: 200, bytes: 9880, requestBytes: 1962, action: "allowed", category: NRD },
      { spot: "e17", time: "2026-12-08 08:23:02", ...NT, method: "POST", url: `${KIT}/kmsi`, status: 302, bytes: 307, requestBytes: 1604, location: PDF, action: "allowed", category: NRD },
      { spot: "e18", time: "2026-12-08 08:23:03", ...NT, method: "GET", url: PDF, status: 200, bytes: 188416, action: "allowed", category: NRD },
      { spot: "e19", time: "2026-12-08 08:31:20", ...NT, method: "GET", url: SP_PROC_DOCS, status: 200, bytes: 73655, action: "allowed", category: "Business and Economy" },
      { spot: "e20", time: "2026-12-08 08:57:02", ...CD, method: "GET", url: ENV_CD, status: 302, bytes: 328, location: `/sign/e/${ENVID}/view`, action: "allowed", category: "Business and Economy" },
      { spot: "e21", time: "2026-12-08 08:57:03", ...CD, method: "GET", url: VIEW, status: 200, bytes: 24594, action: "allowed", category: "Business and Economy" },
      { spot: "e22", time: "2026-12-08 08:57:31", ...CD, method: "GET", url: VIEW_LINK, status: 302, bytes: 294, location: LOGIN, referer: "https://app.inkpath.net/", action: "allowed", category: NRD },
      { spot: "e23", time: "2026-12-08 08:57:32", ...CD, method: "GET", url: LOGIN, status: 200, bytes: 61396, action: "allowed", category: NRD },
      { spot: "e24", time: "2026-12-08 09:01:15", ...CD, method: "GET", url: SP_FIN, status: 200, bytes: 51377, action: "allowed", category: "Business and Economy" },
    ],
    messageTrace: { recipients: 4, delivered: 3 },
    mailboxSearch: {
      tz: "Europe/Dublin (GMT, UTC+0)",
      rows: [
        { spot: "e1", time: "2026-12-08 08:14:53", recipient: "n.tiernan@lettermoy-foods.ie", sender: "sign@inkpath.net", subject: SUBJECT, status: "Delivered (Inbox)", messageId: "<4jkBbG2FltzPTRk@mta-03.mail.inkpath.net>" },
        { spot: "e2", time: "2026-12-08 08:14:55", recipient: "c.dunleavy@lettermoy-foods.ie", sender: "sign@inkpath.net", subject: SUBJECT, status: "Delivered (Inbox)", messageId: "<4jkBbH4zf9zPTRp@mta-03.mail.inkpath.net>" },
        { spot: "e3", time: "2026-12-08 08:14:56", recipient: "r.ruane@lettermoy-foods.ie", sender: "sign@inkpath.net", subject: SUBJECT, status: "Delivered (Inbox)", messageId: "<4jkBbJ0gGlzPTRv@mta-03.mail.inkpath.net>" },
        { spot: "e4", time: "2026-12-08 08:14:57", recipient: "m.gilsenan@lettermoy-foods.ie", sender: "sign@inkpath.net", subject: SUBJECT, status: "Failed (550 5.4.1 Recipient address rejected: Access denied)", messageId: "<4jkBbK3w4wzPTS0@mta-03.mail.inkpath.net>" },
        { spot: "e5", time: "2026-11-26 10:32:18", recipient: "n.tiernan@lettermoy-foods.ie", sender: "orders@dunvarra-packaging.ie", subject: "Price review 2027: revised schedule", status: "Delivered (Inbox)", messageId: "<a3f1c9e2-5b7d-4e08-9c61-2d4e8f0b7a13@dunvarra-packaging.ie>" },
        { spot: "e6", time: "2026-12-08 08:52:06", recipient: "n.tiernan@lettermoy-foods.ie", sender: "orders@dunvarra-packaging.ie", subject: "RE: Price review 2027: revised schedule", status: "Delivered (Inbox/folder: RSS Subscriptions)", messageId: "<6e02b8d4-91c5-4a7f-b3e0-58d1f2c94a6b@dunvarra-packaging.ie>" },
      ],
    },
    signInLog: {
      source: "Microsoft Entra ID sign-in logs (interactive and non-interactive), tenant lettermoyfoods.onmicrosoft.com",
      tz: "Europe/Dublin (GMT, UTC+0)",
      rows: [
        { spot: "e25", time: "2026-12-08 07:48:22", user: "n.tiernan@lettermoy-foods.ie", app: "Microsoft Office", resource: "Office 365 Exchange Online", eventType: "Non-interactive user sign-in", outcome: "Success; MFA requirement satisfied by claim in the token", ...OFFICE, userAgent: OUTLOOK, sessionId: S_NT, details: "Device: LM-NB-0412 (Microsoft Entra joined, compliant); Correlation ID: 3c41e0a7-6d25-4b9e-8f13-c7a2d95e0b48" },
        { spot: "e26", time: "2026-12-08 07:55:40", user: "c.dunleavy@lettermoy-foods.ie", app: "Microsoft Office", resource: "Office 365 Exchange Online", eventType: "Non-interactive user sign-in", outcome: "Success; MFA requirement satisfied by claim in the token", ...OFFICE, userAgent: OUTLOOK, sessionId: S_CD, details: "Device: LM-NB-0377 (Microsoft Entra joined, compliant); Correlation ID: 9a7e3f10-2b6c-4d84-a51e-0f8c6b2d7e95" },
        { spot: "e27", time: "2026-12-08 08:02:11", user: "e.mcgrory@lettermoy-foods.ie", app: "OfficeHome", resource: "OfficeHome", eventType: "Interactive user sign-in", outcome: "Success; MFA completed in Microsoft Authenticator (number matching)", clientIp: "198.51.100.127", asn: "AS64703 (Navigli Net S.r.l.)", location: "Milan, IT", userAgent: EDGE, sessionId: "bf9bf54b-36ec-4818-97f5-ecedf5a04995", details: "Device: LM-NB-0290 (Microsoft Entra joined, compliant); Correlation ID: 4e8b2c61-07da-4f3e-9b25-d16a0c7f83e2" },
        { spot: "e28", time: "2026-12-08 08:05:03", user: "n.tiernan@lettermoy-foods.ie", app: "Microsoft Teams", resource: "Microsoft Teams Services", eventType: "Non-interactive user sign-in", outcome: "Success; MFA requirement satisfied by claim in the token", ...OFFICE, userAgent: TEAMS, sessionId: S_NT, details: "Device: LM-NB-0412 (Microsoft Entra joined, compliant); Correlation ID: 7f20d4b9-1e63-4ac8-b07d-25e9f6a3c1d0" },
        { spot: "e29", time: "2026-12-08 08:23:00", user: "n.tiernan@lettermoy-foods.ie", app: "OfficeHome", resource: "OfficeHome", eventType: "Interactive user sign-in", outcome: "Success; MFA completed in Microsoft Authenticator (number matching)", ...RELAY, userAgent: EDGE, sessionId: S_KIT, details: "Device: (none, not registered); Conditional Access: LF-CA-01 Require MFA for all users (success); Correlation ID: 621f111e-251f-4378-8751-249f7f4c365d" },
        { spot: "e30", time: "2026-12-08 08:30:14", user: "r.ruane@lettermoy-foods.ie", app: "Microsoft Office", resource: "Office 365 Exchange Online", eventType: "Non-interactive user sign-in", outcome: "Success; MFA requirement satisfied by claim in the token", ...OFFICE, userAgent: OUTLOOK, sessionId: "77c83c86-d282-47c5-8221-fb53fef0e711", details: "Device: LM-NB-0455 (Microsoft Entra joined, compliant); Correlation ID: b5d19e42-8c07-4f6a-a3e1-6024d7f9b8c3" },
        { spot: "e31", time: "2026-12-08 08:40:12", user: "n.tiernan@lettermoy-foods.ie", app: "One Outlook Web", resource: "Office 365 Exchange Online", eventType: "Interactive user sign-in", outcome: "Success; MFA requirement satisfied by claim in the token", ...REPLAY, userAgent: LINUX, sessionId: S_KIT, details: "Device: (none, not registered); Sign-in risk (real-time): medium, unfamiliarFeatures; Correlation ID: eda49e16-a8a0-4ba8-baa5-c31b00f63c2c" },
        { spot: "e32", time: "2026-12-08 08:40:15", user: "n.tiernan@lettermoy-foods.ie", app: "One Outlook Web", resource: "Office 365 Exchange Online", eventType: "Non-interactive user sign-in", outcome: "Success", ...REPLAY, userAgent: LINUX, sessionId: S_KIT, details: "Device: (none, not registered); Correlation ID: eda49e16-a8a0-4ba8-baa5-c31b00f63c2c" },
        { spot: "e33", time: "2026-12-08 08:58:47", user: "n.tiernan@lettermoy-foods.ie", app: "One Outlook Web", resource: "Office 365 Exchange Online", eventType: "Non-interactive user sign-in", outcome: "Success", ...REPLAY, userAgent: LINUX, sessionId: S_KIT, details: "Device: (none, not registered); Correlation ID: 1d6a8f35-c2e9-47b0-9e14-a83f5c0d26b7" },
        { spot: "e34", time: "2026-12-08 09:02:48", user: "n.tiernan@lettermoy-foods.ie", app: "Microsoft Office", resource: "Office 365 Exchange Online", eventType: "Non-interactive user sign-in", outcome: "Success; MFA requirement satisfied by claim in the token", ...OFFICE, userAgent: OUTLOOK, sessionId: S_NT, details: "Device: LM-NB-0412 (Microsoft Entra joined, compliant); Correlation ID: e2c07b58-4f19-4d63-8a2e-9b51f6d0c374" },
        { spot: "e35", time: "2026-12-08 09:06:30", user: "c.dunleavy@lettermoy-foods.ie", app: "Microsoft Office", resource: "Office 365 Exchange Online", eventType: "Non-interactive user sign-in", outcome: "Success; MFA requirement satisfied by claim in the token", ...OFFICE, userAgent: OUTLOOK, sessionId: S_CD, details: "Device: LM-NB-0377 (Microsoft Entra joined, compliant); Correlation ID: 0c94f6e1-5a3b-4e27-b8d6-71e2a9c05f13" },
      ],
    },
    businessRecords: [
      {
        spot: "e36",
        system: "Microsoft Entra ID Protection",
        title: "Risk detection: Unfamiliar sign-in properties",
        fields: [
          { k: "Detection type", v: "Unfamiliar sign-in properties (unfamiliarFeatures)" },
          { k: "Risk level", v: "Medium" },
          { k: "Detection timing", v: "Real-time" },
          { k: "User", v: "n.tiernan@lettermoy-foods.ie" },
          { k: "Sign-in time", v: "2026-12-08 08:40:12 (UTC)" },
          { k: "IP address", v: "192.0.2.37 (London, GB)" },
          { k: "Correlation ID", v: "eda49e16-a8a0-4ba8-baa5-c31b00f63c2c" },
          { k: "Request ID", v: "0921d5b9-96f3-41b9-832b-0b66ec74a5ba" },
          { k: "Risk state", v: "At risk" },
        ],
      },
      {
        spot: "e39",
        system: "Microsoft Entra ID (authentication methods)",
        title: "n.tiernan@lettermoy-foods.ie",
        fields: [
          { k: "Password", v: "Last changed 2026-09-21" },
          { k: "Microsoft Authenticator", v: "Device 'iPhone 15', push with number matching, registered 2025-02-18" },
          { k: "Methods registered or changed since 2025-02-18", v: "0" },
          { k: "Default method", v: "Microsoft Authenticator (push)" },
        ],
      },
      {
        spot: "e40",
        system: "ERP vendor master",
        title: "Vendor 100482: Dunvarra Packaging Ltd",
        fields: [
          { k: "Address", v: "Little Island, Cork" },
          { k: "Contact email", v: "orders@dunvarra-packaging.ie" },
          { k: "Contract", v: "Supply agreement 2025 to 2027 (signed on paper, 2024-11-29, counter-signed by post); price review each December by email" },
          { k: "Buyer", v: "n.tiernan@lettermoy-foods.ie" },
          { k: "Last change", v: "2025-01-14 (payment terms)" },
        ],
      },
      {
        spot: "e41",
        system: "Travel desk",
        title: "Booking TRV-2026-0388",
        fields: [
          { k: "Traveller", v: "e.mcgrory@lettermoy-foods.ie (Sales Director)" },
          { k: "Trip", v: "Cork to Milan, Sun 6 Dec to Wed 9 Dec 2026" },
          { k: "Purpose", v: "Dairy trade fair, customer meetings" },
          { k: "Hotel", v: "Hotel in the Navigli district, Milan, 6 to 9 Dec" },
          { k: "Approved by", v: "Chief Commercial Officer, 2026-11-17" },
        ],
      },
    ],
    auditLogs: [
      {
        source: "Microsoft Purview audit (unified audit log), Exchange admin: Search-UnifiedAuditLog -UserIds n.tiernan@lettermoy-foods.ie -Operations New-InboxRule,Set-InboxRule,UpdateInboxRules, 2026-01-01 to 2026-12-08 09:12 UTC",
        tz: "Europe/Dublin (GMT, UTC+0)",
        format: "json",
        rows: [
          {
            spot: "e38", time: "2026-03-02 09:14:05", user: "n.tiernan@lettermoy-foods.ie", ip: "192.0.2.26", event: "New-InboxRule",
            raw: exoAdmin({ time: "2026-03-02T09:14:05", id: "d2a7f4c1-5e38-4b96-8a0d-31c6e9b72f45", ip: "192.0.2.26", port: 51384, app: OWA_APP, pool: "MSExchangeOWAAppPool", server: "AS8PR03MB6950", session: "b13e6d02-8f4a-4c71-9d25-6e0a8b3f17c4", aad: "f6014ae0-cb76-4bc5-af56-f167102aac2a", issued: "2026-03-02T08:02:11", token: "Pq3sV8mX1bNcW6tY0zLKAA", rule: "Supplier statements",
              params: [["Name", "Supplier statements"], ["SubjectContainsWords", "Statement of account"], ["MoveToFolder", "Statements"], ["AlwaysDeleteOutlookRulesBlob", "False"], ["Force", "False"]] }),
          },
          {
            spot: "e37", time: "2026-12-08 08:41:37", user: "n.tiernan@lettermoy-foods.ie", ip: "192.0.2.37", event: "New-InboxRule",
            raw: exoAdmin({ time: "2026-12-08T08:41:37", id: "7c4e19a3-0b6d-4f28-95e7-c8a2d1f60b39", ip: "192.0.2.37", port: 44102, app: OWA_APP, pool: "MSExchangeOWAAppPool", server: "AS8PR03MB6950", session: X_KIT, aad: S_KIT, issued: "2026-12-08T08:40:12", token: "Zr8nW1cK5UeYpQ0vT6hBAA", rule: "..",
              params: [["AlwaysDeleteOutlookRulesBlob", "False"], ["Force", "False"], ["Name", ".."], ["SubjectOrBodyContainsWords", "Dunvarra;Inkpath;invoice;bank details;remittance"], ["MoveToFolder", "RSS Subscriptions"], ["MarkAsRead", "True"], ["StopProcessingRules", "True"]] }),
          },
        ],
      },
      {
        source: "Microsoft Purview audit (unified audit log), Exchange: Search-UnifiedAuditLog -UserIds n.tiernan@lettermoy-foods.ie -Operations MailItemsAccessed,Send, 2026-12-08 07:00 to 09:12 UTC",
        tz: "Europe/Dublin (GMT, UTC+0)",
        format: "json",
        rows: [
          {
            spot: "e42", time: "2026-12-08 07:48:31", user: "n.tiernan@lettermoy-foods.ie", ip: "192.0.2.26", event: "MailItemsAccessed (Sync)",
            raw: purview({ ...MINE, time: "2026-12-08T07:48:31", id: "3f9c1a72-8e4d-4b05-a6c3-19d27e5b0f84", op: "MailItemsAccessed", access: "Sync", issued: "2026-12-08T07:48:22", token: "q2Hk7VbR0kWm3xT9nL4pAA", syncFolder: { id: F_INBOX, path: "\\Inbox" } }),
          },
          {
            spot: "e43", time: "2026-12-08 08:33:15", user: "n.tiernan@lettermoy-foods.ie", ip: "192.0.2.26", event: "Send",
            raw: purview({ ...MINE, time: "2026-12-08T08:33:15", id: "a7d40e19-2c6b-4f83-95e1-0b8c3d7a6f52", op: "Send", issued: "2026-12-08T07:48:22", token: "q2Hk7VbR0kWm3xT9nL4pAA", item: { id: "RgAAAADt8Q0n9Xv4S6yM1kR2bHwJBwBc3eE7nA5uQ4mZ0t2yWv8hAAAAAAEJAABc3eE7nA5uQ4mZ0t2yWv8hAAAkQ7fGAAA", msgId: "<AS8PR03MB69507C1E4A2D9F03B6E8A15C2D7F4E90@AS8PR03MB6950.eurprd03.prod.outlook.com>", size: 48211, subject: "Pallet forecast w/c 14 Dec" } }),
          },
          {
            spot: "e44", time: "2026-12-08 08:40:41", user: "n.tiernan@lettermoy-foods.ie", ip: "192.0.2.37", event: "MailItemsAccessed (Bind)",
            raw: purview({ ...KITS, time: "2026-12-08T08:40:41", id: "c51b7e08-94f2-4d3a-8b61-e27f0a9c4d13", op: "MailItemsAccessed", access: "Bind", issued: "2026-12-08T08:40:12", token: "Zr8nW1cK5UeYpQ0vT6hBAA", folders: [{ id: F_INBOX, path: "\\Inbox", items: ["<4jkBbG2FltzPTRk@mta-03.mail.inkpath.net>", "<a3f1c9e2-5b7d-4e08-9c61-2d4e8f0b7a13@dunvarra-packaging.ie>", "<DB7PR10MB2391E6A4C08F1B27D9E3A5C4F6B81D20@DB7PR10MB2391.EURPRD10.PROD.OUTLOOK.COM>"] }] }),
          },
          {
            spot: "e45", time: "2026-12-08 08:43:58", user: "n.tiernan@lettermoy-foods.ie", ip: "192.0.2.37", event: "MailItemsAccessed (Bind)",
            raw: purview({ ...KITS, time: "2026-12-08T08:43:58", id: "0e6f2d94-b73a-4c18-a0e5-5d91c8b27f36", op: "MailItemsAccessed", access: "Bind", issued: "2026-12-08T08:40:12", token: "Zr8nW1cK5UeYpQ0vT6hBAA", folders: [{ id: F_SENT, path: "\\Sent Items", items: ["<AS8PR03MB6950F21C7A3E48B9D0C6E15A2B4F7C83@AS8PR03MB6950.eurprd03.prod.outlook.com>", "<AS8PR03MB69503B8D1E6F0A27C4E9D51B8A2C6F04@AS8PR03MB6950.eurprd03.prod.outlook.com>"] }] }),
          },
          {
            spot: "e46", time: "2026-12-08 08:58:53", user: "n.tiernan@lettermoy-foods.ie", ip: "192.0.2.37", event: "MailItemsAccessed (Bind)",
            raw: purview({ ...KITS, time: "2026-12-08T08:58:53", id: "9b2e5f17-6a0c-4e94-b3d8-74c1f6e20a59", op: "MailItemsAccessed", access: "Bind", issued: "2026-12-08T08:58:47", token: "Lm4tS9gD2QaXjR7uE1kCAA", folders: [{ id: F_RSS, path: "\\RSS Subscriptions", items: ["<6e02b8d4-91c5-4a7f-b3e0-58d1f2c94a6b@dunvarra-packaging.ie>"] }] }),
          },
          {
            spot: "e47", time: "2026-12-08 09:02:55", user: "n.tiernan@lettermoy-foods.ie", ip: "192.0.2.26", event: "MailItemsAccessed (Sync)",
            raw: purview({ ...MINE, time: "2026-12-08T09:02:55", id: "5d83a0c6-1f27-4b9e-8c45-a2e60d7f3b18", op: "MailItemsAccessed", access: "Sync", issued: "2026-12-08T09:02:48", token: "Vb6yH3pN8LcTq1wZ5rMDAA", syncFolder: { id: F_INBOX, path: "\\Inbox" } }),
          },
        ],
      },
    ],
  },
};
