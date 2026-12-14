import type { PhishCase } from "../types";

const C2 = "https://cdn-sync.helioport-media.com/api/v2/check";
const PLAY = "https://play.rufvera-notify.com/l/7Qk2Z?r=Yy56d3lzc2lnQGJydW5ubWF0dC1icm9rZXIuY2g";
const PLAY_RL = "https://play.rufvera-notify.com/l/7Qk2Z?r=ci5sYXViZXJAYnJ1bm5tYXR0LWJyb2tlci5jaA";
const IOS_UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148";
const PLAY_PAGE = "https://media.helioport-media.com/vm/0812/play.html?mb=4127";
const EDGE_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0";
const DLL_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; Trident/7.0; rv:11.0) like Gecko";
const NOTICE_SUBJECT = "Voice message from +44 20 7946 0807 (0:47)";
const OUTLOOK_UA = "Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.20712; Pro)";
const REPLAY_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";
const NOTICE_NMID = "c2e81f04-7a9b-4d61-1f3a-08df54fa8f24";
const NOTICE_NMID_RL = "4b07e2d9-3c15-4f8a-2b96-08df54fa8fbd";
const TENANT = "3f8d6e57-9544-4bea-bb32-b2227869faaa";
/** Wave S (R12 tier3): the tenant wraps links with Safe Links, so a click first reaches the wrapper, which redirects. */
const safe = (url: string, upn: string, nmid: string, ticks: string, sdata: string) =>
  `https://eur02.safelinks.protection.outlook.com/?url=${encodeURIComponent(url)}&data=05%7C02%7C${encodeURIComponent(upn)}%7C${nmid.replace(/-/g, "")}%7C${TENANT.replace(/-/g, "")}%7C0%7C0%7C${ticks}%7CUnknown%7CTWFpbGZsb3d8eyJFbXB0eU1hcGkiOnRydWV9%7C0%7C%7C%7C&sdata=${sdata}&reserved=0`;
const SAFE_CZ = safe(PLAY, "c.zwyssig@brunnmatt-broker.ch", NOTICE_NMID, "639008207188432155", "q8Lr2Vx0nWm5Tk3Hc7YpZb1dGf4Ja9Qs6Eu2Ro8Ni0M%3D");
const SAFE_RL = safe(PLAY_RL, "r.lauber@brunnmatt-broker.ch", NOTICE_NMID_RL, "639008207188457019", "Xa4Tn7Kd2Pw9Lm1Rc5Vy8Hb3Qe6Zs0Gu4Fj7Ok2Wi1U%3D");
const CZ_SID = "S-1-5-21-3318620745-2209184356-1947720381-30418";
const CZ_MBX = "74c027c4-825c-485d-9e13-dbe9910eb127";
const OWA_APP = "9199bf20-a13f-4107-85dc-02114787ef48";
const OUTLOOK_APP = "d3590ed6-52b3-4102-aeff-aad2292ab01c";
const F_INBOX = "LgAAAACq7Rk2mW9xT4u1bE0cV3dKAQCs8fN2pL4hR0yq6gJ1xZ7vAAAAAAEMAAAB";
const F_FINMA = "LgAAAACq7Rk2mW9xT4u1bE0cV3dKAQCs8fN2pL4hR0yq6gJ1xZ7vAAAAB4QpAAAB";
const F_SENT = "LgAAAACq7Rk2mW9xT4u1bE0cV3dKAQCs8fN2pL4hR0yq6gJ1xZ7vAAAAAAEJAAAB";
/** Purview MailItemsAccessed record (Management Activity API schema, RecordType 50). Bind lists each message; Sync names only the folder. */
function mia(o: { time: string; id: string; ip: string; client: string; app: string; session: string; issued: string; token: string; access: "Bind" | "Sync"; folders: { id: string; path: string; items?: string[] }[] }): string {
  return JSON.stringify({
    CreationTime: o.time, Id: o.id, Operation: "MailItemsAccessed", OrganizationId: TENANT, RecordType: 50, ResultStatus: "Succeeded",
    UserKey: "10032003B71E4C90", UserType: 0, Version: 1, Workload: "Exchange", UserId: "c.zwyssig@brunnmatt-broker.ch",
    AppAccessContext: { AADSessionId: S_CZ, IssuedAtTime: o.issued, UniqueTokenId: o.token },
    AppId: "00000002-0000-0ff1-ce00-000000000000", ClientAppId: o.app, ClientIPAddress: o.ip, ClientInfoString: o.client,
    ExternalAccess: false, InternalLogonType: 0, LogonType: 0, LogonUserSid: CZ_SID,
    MailboxGuid: CZ_MBX, MailboxOwnerSid: CZ_SID, MailboxOwnerUPN: "c.zwyssig@brunnmatt-broker.ch",
    OperationProperties: [{ Name: "MailAccessType", Value: o.access }, { Name: "IsThrottled", Value: "False" }],
    OrganizationName: "brunnmattbroker.onmicrosoft.com", OriginatingServer: "GV0P278MB0384 (15.20.10421.014)", SessionId: o.session,
    Folders: o.folders.map(f => (f.items ? { FolderItems: f.items.map(m => ({ InternetMessageId: m })), Id: f.id, Path: f.path } : { Id: f.id, Path: f.path })),
    OperationCount: o.access === "Sync" ? 1 : o.folders.reduce((n, f) => n + (f.items?.length ?? 0), 0),
  });
}
/** Defender XDR advanced hunting, UrlClickEvents (Safe Links), the documented columns. */
function click(o: { ts: string; url: string; upn: string; nmid: string; ip: string; chain: string[]; report: string }): string {
  return JSON.stringify({ Timestamp: o.ts, Url: o.url, ActionType: "ClickAllowed", AccountUpn: o.upn, Workload: "Email", NetworkMessageId: o.nmid, ThreatTypes: "", DetectionMethods: "", IPAddress: o.ip, IsClickedThrough: false, UrlChain: JSON.stringify(o.chain), ReportId: o.report });
}
const S_CZ = "7d3f9a21-c84e-4b16-95a0-e2b61f0c4d87";
const CZ_OFFICE = { clientIp: "192.0.2.29", asn: "AS64533 (Rigiwell Fiber AG)", location: "Lucerne, CH" };
const CZ_REPLAY = { clientIp: "203.0.113.117", asn: "AS64532 (Kaskad Hosting Ltd)", location: "Sofia, BG" };
const CZ_DEVICE_ID = "fce409d1-9c76-4794-ba3c-3b3824af1dce";
const CZ_DEVICE = `Device: WKS-BB-033 (Microsoft Entra joined, compliant), device ID ${CZ_DEVICE_ID}`;

/** A voicemail notice from the organisation's cloud telephony provider (Rufvera). */
/** "Mon, 16 Nov 2026" -> "16 Nov 2026" as Exchange writes it in the X-MS-Exchange time headers. */
const exo = (day: string) => day.replace(/^\w+, (\d) /, "0$1 ").replace(/^\w+, /, "");
function notice(o: { mbx: string; fe: string; id: string; nmid: string; date: string; utc: string; utcDay: string; cet: string; t: number; qid: string; ca: string; caIp: string; msgId: string; subject: string; bh: string; b: string[]; caller: string; received: string; duration: string; file: string; size: string; link: string }) {
  return {
    id: o.id,
    from: "Brunnmatt Voice <voicemail@rufvera.ch>",
    to: "c.zwyssig@brunnmatt-broker.ch",
    date: o.date,
    subject: o.subject,
    rawHeaders: `Received: from GV0P278MB0384.CHEP278.PROD.OUTLOOK.COM (::1) by
 ZR0P278MB0712.CHEP278.PROD.OUTLOOK.COM with HTTPS; ${o.utcDay} ${o.utc}
 +0000
Received: from ${o.ca}.CHEP278.PROD.OUTLOOK.COM (${o.caIp})
 by GV0P278MB0384.CHEP278.PROD.OUTLOOK.COM (2603:10a6:710:3e::7) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id ${o.mbx}; ${o.utcDay}
 ${o.utc} +0000
Received: from ZR1PEPF0000A2C1.CHEP278.PROD.OUTLOOK.COM
 (2603:10a6:910:22:cafe::4d) by ${o.ca}.outlook.office365.com
 (${o.caIp}) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id ${o.fe} via Frontend Transport;
 ${o.utcDay} ${o.utc} +0000
Authentication-Results: spf=pass (sender IP is 198.51.100.224)
 smtp.mailfrom=rufvera.ch; dkim=pass (signature was verified)
 header.d=rufvera.ch;dmarc=pass action=none header.from=rufvera.ch;compauth=pass
 reason=100
Received-SPF: Pass (protection.outlook.com: domain of rufvera.ch designates
 198.51.100.224 as permitted sender) receiver=protection.outlook.com;
 client-ip=198.51.100.224; helo=mta1.rufvera.ch; pr=C
Received: from mta1.rufvera.ch (198.51.100.224) by
 ZR1PEPF0000A2C1.mail.protection.outlook.com (10.167.247.20) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id ${o.fe}
 via Frontend Transport; ${o.utcDay} ${o.utc} +0000
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=rufvera.ch; s=rv2026;
	t=${o.t}; h=From:To:Subject:Date:Message-ID:MIME-Version:Content-Type;
	bh=${o.bh};
	b=${o.b.join("\n\t ")}
Received: from vmnotify-02.int.rufvera.ch (vmnotify-02.int.rufvera.ch [10.40.8.22])
	by mta1.rufvera.ch (Postfix) with ESMTP id ${o.qid}
	for <c.zwyssig@brunnmatt-broker.ch>; ${o.cet} +0100 (CET)
From: Brunnmatt Voice <voicemail@rufvera.ch>
To: c.zwyssig@brunnmatt-broker.ch
Subject: ${o.subject}
Date: ${o.date}
Message-ID: ${o.msgId}
X-Mailer: Rufvera Voice Notify 4.2
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="rvn-${o.msgId.slice(-20, -12)}-mixed"
Return-Path: <bounce-vm@rufvera.ch>
X-MS-Exchange-Organization-ExpirationStartTime: ${exo(o.utcDay)} ${o.utc}.${5000 + (o.t % 4999)}
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 ${o.nmid}
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: 3f8d6e57-9544-4bea-bb32-b2227869faaa:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 ZR1PEPF0000A2C1:EE_|GV0P278MB0384:EE_|ZR0P278MB0712:EE_
X-MS-Exchange-Organization-AuthSource:
 ZR1PEPF0000A2C1.CHEP278.PROD.OUTLOOK.COM
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: ${o.nmid}
X-MS-Exchange-AtpMessageProperties: SA|SL
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|376014|82310400026;
X-Forefront-Antispam-Report:
 CIP:198.51.100.224;CTRY:CH;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mta1.rufvera.ch;PTR:mta1.rufvera.ch;CAT:NONE;SFS:(13230040)(376014)(82310400026);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: ${exo(o.utcDay)} ${o.utc}.${1000 + (o.t % 3989)}
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: ${o.nmid}
X-MS-Exchange-CrossTenant-Id: 3f8d6e57-9544-4bea-bb32-b2227869faaa
X-MS-Exchange-CrossTenant-AuthSource:
 ZR1PEPF0000A2C1.CHEP278.PROD.OUTLOOK.COM
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: GV0P278MB0384
X-MS-Exchange-Processed-By-BccFoldering: ${o.mbx.replace(/\.(\d+)$/, (_, b: string) => "." + b.padStart(3, "0"))}
X-Microsoft-Antispam-Mailbox-Delivery:
 ucf:0;jmr:0;auth:0;dest:I;ENG:(910001)(944506478)(944626604)(920097)(930097)(3100021)(140003);`,
    body:
      `You have a new voice message\n\nCaller: ${o.caller}\nReceived: ${o.received}\nDuration: ${o.duration}\nMailbox: Corina Zwyssig (ext. 4127)\n\n` +
      `The recording is attached to this notification. Press Play to listen to the message in your browser.\n[Play message] ${o.link}\n\n` +
      "Voice messages are kept for 30 days and then deleted automatically.\n\nBrunnmatt Broker AG | Unified Communications | Lucerne\nThis notification was generated automatically. Please do not reply.\n\n" +
      `Attachment: ${o.file} (${o.size})`,
  };
}

export const case_: PhishCase = {
  id: "voicemail-notification",
  title: "Voice message notification",
  channel: "email",
  level: "expert",
  org: { name: "Brunnmatt Broker", sector: "Insurance broker", country: "Switzerland", size: "about 260 staff", mailPlatform: "Exchange Online (Switzerland region); cloud telephony from an outside provider", domain: "brunnmatt-broker.ch" },
  brief:
    "c.zwyssig (Compliance Officer) reported a voice message notification at 08:31. She pressed Play and asks whether the notice is real. " +
    "Her workstation is WKS-BB-033. Attached: the web proxy log for the morning (her traffic, and every request from any company device to the message's link), the Safe Links clicks on the link, the EDR timeline of the workstation, her Entra sign-in log and her mailbox audit. Work the report and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Brunnmatt Voice",
    fromAddress: "voicemail@rufvera-notify.com",
    fromSpot: "s1",
    to: "c.zwyssig@brunnmatt-broker.ch",
    date: "Tue 08/12/2026 08:12",
    dateSpot: "s3",
    subject: NOTICE_SUBJECT,
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "EXTERNAL: This message comes from outside Brunnmatt Broker. Do not click links or open attachments unless you recognise the sender and know the content is safe." },
    ],
    body: [
      { t: "logo", spot: "s6", brand: "Brunnmatt Broker", color: "#0e5a4f", sub: "Voice Services" },
      { t: "h", inl: [{ t: "spot", spot: "s7", text: "You have a new voice message" }] },
      { t: "table", rows: [
        [["Caller"], [{ t: "spot", spot: "s8", text: "+44 20 7946 0807" }]],
        [["Received"], [{ t: "spot", spot: "s9", text: "Tue 08.12.2026 08:11" }]],
        [["Duration"], [{ t: "spot", spot: "s10", text: "0:47" }]],
        [["Mailbox"], [{ t: "spot", spot: "s11", text: "Corina Zwyssig (ext. 4127)" }]],
      ] },
      { t: "p", inl: [
        { t: "spot", spot: "s12", text: "Press Play to listen to the message in your browser." },
      ] },
      { t: "button", spot: "s16", text: "Play message", href: PLAY, color: "#0e5a4f" },
      { t: "p", inl: [{ t: "spot", spot: "s13", text: "Voice messages are kept for 30 days and then deleted automatically." }] },
      { t: "hr" },
      { t: "small", inl: [{ t: "spot", spot: "s14", text: "Brunnmatt Broker AG | Unified Communications | Lucerne" }] },
      { t: "small", inl: [{ t: "spot", spot: "s15", text: "This notification was generated automatically. Please do not reply." }] },
    ],
    headerSpots: [
      { spot: "h10", header: "Authentication-Results", match: "spf=pass (sender IP is 203.0.113.104)" },
      { spot: "h1", header: "From", match: "Brunnmatt Voice <voicemail@rufvera-notify.com>" },
      { spot: "h2", header: "X-MS-Exchange-Organization-AuthAs", match: "Anonymous" },
      { spot: "h3", header: "Received", match: "mail.rufvera-notify.com (203.0.113.104)" },
      { spot: "h4", header: "X-Forefront-Antispam-Report", match: "SFV:NSPM" },
      { spot: "h5", header: "Received", match: "by mail.rufvera-notify.com (Postfix, from userid 1001)" },
      { spot: "h6", header: "DKIM-Signature", match: "d=rufvera-notify.com" },
      { spot: "h7", header: "X-Forefront-Antispam-Report", match: "CTRY:NL" },
      { spot: "h8", header: "Message-Id", match: "20261208071158.836BE3BEF3A@mail.rufvera-notify.com" },
      { spot: "h9", header: "Return-Path", match: "voicemail@rufvera-notify.com" },
    ],
    reportedBy: "c.zwyssig@brunnmatt-broker.ch via the Report button in the mail client, Tue 08/12/2026 08:31",
    rawHeaders: `Received: from GV0P278MB0384.CHEP278.PROD.OUTLOOK.COM (::1) by
 ZR0P278MB0712.CHEP278.PROD.OUTLOOK.COM with HTTPS; Tue, 8 Dec 2026 07:12:05
 +0000
Received: from ZR0P278CA0091.CHEP278.PROD.OUTLOOK.COM (2603:10a6:910:22::18)
 by GV0P278MB0384.CHEP278.PROD.OUTLOOK.COM (2603:10a6:710:3e::7) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10421.14; Tue, 8 Dec
 2026 07:12:04 +0000
Received: from ZR1PEPF0000A2C1.CHEP278.PROD.OUTLOOK.COM
 (2603:10a6:910:22:cafe::4d) by ZR0P278CA0091.outlook.office365.com
 (2603:10a6:910:22::18) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10412.12 via Frontend Transport; Tue,
 8 Dec 2026 07:12:04 +0000
Received: from mail.rufvera-notify.com (203.0.113.104) by
 ZR1PEPF0000A2C1.mail.protection.outlook.com (10.167.247.20) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.10412.12
 via Frontend Transport; Tue, 8 Dec 2026 07:12:03 +0000
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/simple; d=rufvera-notify.com;
	s=mail; t=1796713918;
	bh=0SIQh3KUsgwrXeYLVtL9mJVw8dhkuh3OPzth/QT29do=;
	h=From:To:Subject:MIME-Version:Content-Type:Message-Id:Date;
	b=hlFpK/dojERh15RpWIGMOQwFPYOrlHZCcVrSOeW0k1y9kC//3Uj+RWZ8jpEZb4nx
	 9FEFnqcgWhl2pIaW1NybPlUWbf32bnpvpVDjx2XglT4mkVVsaezBV3k4MqATYjnN
	 tMoeKacQsdPk8it4cpB4kVFNHIJyIDaZ49ExwETVbA+snqtLYyoIqNRL7RUJVQOs
	 vD2UPt9CvK2ALuBE9r4Hg7E0wvWQboptRmmlkBNA6hiai4wm29I11evhk6I1R3Ap
	 PBKEcGdVaKmZW5cl59MGIZvOl8MuNNy3h4ejc8kP57JnHM+N3+7pApxV0P5d9ziw
	 Cj61tfvznvpsM96LXhyCCw==
Received: by mail.rufvera-notify.com (Postfix, from userid 1001)
	id 836BE3BEF3A; Tue,  8 Dec 2026 07:11:58 +0000 (UTC)
From: Brunnmatt Voice <voicemail@rufvera-notify.com>
To: c.zwyssig@brunnmatt-broker.ch
Subject: ${NOTICE_SUBJECT}
MIME-Version: 1.0
Content-Type: multipart/alternative;
 boundary="=_vm7f2c0e91b4d8a3561e"
Message-Id: <20261208071158.836BE3BEF3A@mail.rufvera-notify.com>
Date: Tue,  8 Dec 2026 07:11:58 +0000 (UTC)
Return-Path: <voicemail@rufvera-notify.com>
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 07:12:04.2216
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 c2e81f04-7a9b-4d61-1f3a-08df54fa8f24
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: 3f8d6e57-9544-4bea-bb32-b2227869faaa:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 ZR1PEPF0000A2C1:EE_|GV0P278MB0384:EE_|ZR0P278MB0712:EE_
X-MS-Exchange-Organization-AuthSource:
 ZR1PEPF0000A2C1.CHEP278.PROD.OUTLOOK.COM
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: c2e81f04-7a9b-4d61-1f3a-08df54fa8f24
X-MS-Exchange-AtpMessageProperties: SA|SL
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|376014|82310400026|1800799024;
X-Forefront-Antispam-Report:
 CIP:203.0.113.104;CTRY:NL;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mail.rufvera-notify.com;PTR:mail.rufvera-notify.com;CAT:NONE;SFS:(13230040)(376014)(82310400026)(1800799024);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 07:12:03.9921
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: c2e81f04-7a9b-4d61-1f3a-08df54fa8f24
X-MS-Exchange-CrossTenant-Id: 3f8d6e57-9544-4bea-bb32-b2227869faaa
X-MS-Exchange-CrossTenant-AuthSource:
 ZR1PEPF0000A2C1.CHEP278.PROD.OUTLOOK.COM
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: GV0P278MB0384
X-MS-Exchange-Transport-EndToEndLatency: 00:00:07.0632108
X-MS-Exchange-Processed-By-BccFoldering: 15.20.10421.014
X-Microsoft-Antispam-Mailbox-Delivery:
 ucf:0;jmr:0;auth:0;dest:I;ENG:(910001)(944506478)(944626604)(920097)(930097)(3100021)(140003);`,
    gateway: {
      mxHop: "ZR1PEPF0000A2C1.mail.protection.outlook.com",
      stamp: `Authentication-Results: spf=pass (sender IP is 203.0.113.104)
 smtp.mailfrom=rufvera-notify.com; dkim=pass (signature was verified)
 header.d=rufvera-notify.com;dmarc=pass action=none
 header.from=rufvera-notify.com;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of rufvera-notify.com
 designates 203.0.113.104 as permitted sender) receiver=protection.outlook.com;
 client-ip=203.0.113.104; helo=mail.rufvera-notify.com; pr=C`,
    },
  },
  tools: {
    people: [
      { user: "c.zwyssig", role: "Compliance officer (reported the notice)" },
      { user: "r.lauber", role: "Account executive, commercial lines" },
      { user: "p.egli", role: "Claims handler" },
      { user: "d.frei", role: "Underwriting assistant" },
      { user: "a.bachmann", role: "Client service manager" },
      { user: "n.kaelin", role: "Broker, private clients" },
      { user: "j.schnyder", role: "Finance controller" },
      { user: "s.ammann", role: "Office manager" },
    ],
    urls: [
      {
        url: PLAY,
        redirects: [
          { url: PLAY, status: 302 },
          { url: "https://www.brunnmatt-broker.ch/", status: 200 },
        ],
        finalUrl: "https://www.brunnmatt-broker.ch/",
        finalTitle: "Brunnmatt Broker | Insurance brokerage for companies",
        httpRequests: [
          { method: "GET", url: PLAY, status: 302, note: "From the sandbox egress (hosting provider ASN). text/html, 0 bytes; Location: https://www.brunnmatt-broker.ch/" },
          { method: "GET", url: "https://www.brunnmatt-broker.ch/", status: 200, note: "text/html, 84 KB, Brunnmatt Broker public website" },
          { method: "GET", url: PLAY, status: 302, note: "Repeated from the sandbox's residential egress in Switzerland and an Edge user agent: same 302 to https://www.brunnmatt-broker.ch/" },
        ],
        screenshotNote: "The Brunnmatt Broker public homepage on www.brunnmatt-broker.ch. Media players: 0. Files downloaded: 0. Forms: 0. Hosts requested after the redirect: www.brunnmatt-broker.ch only.",
      },
      {
        url: PLAY_PAGE,
        finalUrl: PLAY_PAGE,
        finalTitle: "Voice message",
        httpRequests: [
          { method: "GET", url: PLAY_PAGE, status: 200, note: "Address taken from the proxy log. From the sandbox's residential egress in Switzerland with an Edge user agent: text/html, 1,482,915 bytes" },
          { method: "GET", url: "https://media.helioport-media.com/vm/0812/player.css", status: 200, note: "text/css, 3,120 bytes" },
        ],
        screenshotNote:
          "A grey audio player with the text 'Loading message...' and a play button that does nothing. Network requests after the page loaded: 0. " +
          "Page source: one <script> block, 1,481,206 characters. Calls: atob() x1, new Blob(type application/zip) x1, URL.createObjectURL x1, a[download=VM_0812.zip].click() x1. " +
          "Downloads by the sandbox browser: VM_0812.zip, 1.03 MB, SHA-256 ee232de5f9c96c1c28bbca3a0062a1380fe9d22ee712b988f03d218a530a8dd7. Archive listing: VM_0812_play.lnk (2 KB, SHA-256 fdbbed6d9322a6d31c564b705bb2c0c30339de93a2eba9f98a481953ece1ae54); 1,029,884 bytes after the end-of-central-directory record. " +
          "LNK fields: TargetPath C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe; Arguments -w hidden -ep bypass -c \"$z=gci $env:USERPROFILE\\Downloads\\VM_0812*.zip|sort LastWriteTime|select -l 1;...\" (truncated in this view); ShowCommand SW_SHOWMINNOACTIVE; IconLocation %SystemRoot%\\System32\\imageres.dll,125. " +
          "Hash lookup (ZIP): first submitted 2026-12-07 16:48 UTC; Arclight and Kestrel: 3 sandbox uploads, file names VM_0811.zip and VM_0812.zip; Vigilo, Northwatch, Bastion: no record.",
      },
      {
        url: C2,
        finalUrl: C2,
        finalTitle: "404 Not Found",
        httpRequests: [
          { method: "GET", url: C2, status: 404, note: "text/html, 0 bytes, Server: nginx" },
        ],
        screenshotNote:
          "Address taken from the proxy log (it is not in the email body). A GET returns an empty 404 page.",
      },
    ],
    domains: [
      {
        domain: "rufvera-notify.com",
        registered: "2026-12-06",
        registrar: "NameSilo, LLC",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.dnsowl.com", "ns2.dnsowl.com", "ns3.dnsowl.com"],
        mx: ["10 mail.rufvera-notify.com"],
        spf: "v=spf1 ip4:203.0.113.104 -all",
        dmarc: "v=DMARC1; p=none",
        dkim: [{ selector: "mail", record: "v=DKIM1; h=sha256; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAqHDhSXR7nUWyjsSnguxoPbjZx/Pclx9Y1q1B7J+L+s1aNH1DfToU5qph7II4D8jzHxj8eObaKjEZhcg7ajge5/CB+42Rl2YJC7M+RIpW6DsODzJSdISj22udlcVlBAzFOJTkd758IAC9f2oZ2tpER8M7F8L7oD3KijpR2rzOptevvcCXJ34gVoMhXiVnL33oOfYaw9EyDJWWh57IEzpYtDnr2BqrxQ5cr9oAAyGQgVjhZrJIbmSyKpO/Xn70G5NZ9zAxp3Q89ZvZHSL5nJGVBLfta3sywRlKWjhmgmwEYTyokra0gM1DHdLTsBaiUcegYXC1Ia0fKLpqINa5wLkb9wIDAQAB" }],
        a: ["203.0.113.119"],
        asn: "AS64532 (Kaskad Hosting Ltd, BG)",
        lastSeen: "2026-12-08", reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion", note: "Crawled 2026-12-08: play.rufvera-notify.com redirects to www.brunnmatt-broker.ch" },
        ],
        categories: ["Telecommunications", "Newly Registered Domains"],
        firstSeen: "2026-12-07",
      },
      {
        domain: "rufvera.ch",
        registered: "2012-03-08",
        registrar: "Hostpoint AG",
        registrant: "Not disclosed (.ch registry policy)",
        nameServers: ["ns1.rufvera.ch", "ns2.rufvera.ch"],
        mx: ["10 mx1.rufvera.ch"],
        spf: "v=spf1 ip4:198.51.100.224/31 -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@rufvera.ch",
        dkim: [{ selector: "rv2026", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA00c6ZUWTYUWECxYvy8vhfOAlGfiSw8hB/Ts9yLgeW1zfmlV/CXcWlQYtHDiaXBVZfYuAswFPUStC8d8KztamiBz3zfLrxEItDnHo/J/crZf+Foj6GnKC27rZ+HAeOHqIMbEMqGuFN1tdVI8dyax42MyVFpZCr3Sefbp0uK7TD9Z0GbWzoU8qKyU18YEEiRJ7POT8VdLRXVuD3Z2EwKKvclX/oKM/mnbkHEwBYa11SiDgpKtRjrt03ueytwmoQhXQUcva+MQml10hredU7ILRW3R6vr6Ebx3CG3EJHdQBE/VJQeLLDkhz8PphN73GmRL7TZcVWd7/w91KHRe3pIIgfwIDAQAB" }],
        a: ["198.51.100.226"],
        asn: "AS64669 (Rufvera AG, CH)",
        lastSeen: "2026-12-08", reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
        categories: ["Telecommunications", "Business software"],
        firstSeen: "2012-04-01",
      },
      {
        domain: "brunnmatt-broker.ch",
        registered: "2004-08-23",
        a: ["198.51.100.246"],
        asn: "AS64807 (Wesselgrat Hosting AG, CH)",
        registrar: "Hostpoint AG",
        registrant: "Not disclosed (.ch registry policy)",
        nameServers: ["ns1.brunnmatt-broker.ch", "ns2.brunnmatt-broker.ch"],
        mx: ["0 brunnmattbroker-ch.mail.protection.outlook.com"],
        spf: "v=spf1 include:spf.protection.outlook.com -all",
        dmarc: "v=DMARC1; p=reject; sp=reject; pct=100; rua=mailto:dmarc-rua@brunnmatt-broker.ch",
        firstSeen: "2004-08-26", lastSeen: "2026-12-08", reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
        categories: ["Finance", "Insurance"],
      },
      {
        domain: "helioport-media.com",
        registered: "2026-11-29",
        registrar: "NameSilo, LLC",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.dnsowl.com", "ns2.dnsowl.com", "ns3.dnsowl.com"],
        a: ["203.0.113.117"],
        asn: "AS64532 (Kaskad Hosting Ltd, BG)",
        lastSeen: "2026-12-08", reputation: [
          { engine: "Arclight", note: "Communicating files: 3 (Win64 DLL), each POSTing to /api/v2/check; first seen 2026-11-30" },
          { engine: "Vigilo" },
          { engine: "Northwatch", note: "Passive DNS: first resolution 2026-12-01, one A record (203.0.113.117)" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
        categories: ["Uncategorized", "Newly Registered Domains"],
        firstSeen: "2026-11-30",
      },
      {
        domain: "play.rufvera-notify.com",
        a: ["203.0.113.119"],
        asn: "AS64532 (Kaskad Hosting Ltd, BG)",
        firstSeen: "2026-12-07",
        lastSeen: "2026-12-08",
        categories: ["Telecommunications", "Newly Registered Domains"],
        cert: {
          issuer: "Let's Encrypt YE1",
          subject: "CN=play.rufvera-notify.com",
          san: ["play.rufvera-notify.com"],
          notBefore: "2026-12-06",
          notAfter: "2027-03-06",
          ctFirstSeen: "2026-12-06",
        },
        reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion", note: "Crawled 2026-12-08: play.rufvera-notify.com redirects to www.brunnmatt-broker.ch" },
        ],
      },
      {
        domain: "cdn-sync.helioport-media.com",
        a: ["203.0.113.117"],
        asn: "AS64532 (Kaskad Hosting Ltd, BG)",
        firstSeen: "2026-11-30",
        lastSeen: "2026-12-08",
        categories: ["Uncategorized", "Newly Registered Domains"],
        cert: {
          issuer: "Let's Encrypt YR2",
          subject: "CN=cdn-sync.helioport-media.com",
          san: ["cdn-sync.helioport-media.com", "media.helioport-media.com"],
          notBefore: "2026-11-30",
          notAfter: "2027-02-28",
          ctFirstSeen: "2026-11-30",
        },
        reputation: [
          { engine: "Arclight", note: "Communicating files: 3 (Win64 DLL), each POSTing to /api/v2/check; first seen 2026-11-30" },
          { engine: "Vigilo" },
          { engine: "Northwatch", note: "Passive DNS: first resolution 2026-12-01, one A record (203.0.113.117)" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
      },
    ],
    ips: [
      {
        ip: "198.51.100.224",
        asn: "AS64669 (Rufvera AG)",
        country: "Switzerland",
        rdns: "mta1.rufvera.ch",
        category: "Email (transactional)", sharedDomains: 0, reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch", note: "Outbound notification relay of a cloud telephony provider" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
      },
      {
        ip: "192.0.2.29",
        asn: "AS64533 (Rigiwell Fiber AG)",
        country: "Switzerland",
        rdns: "gw.brunnmatt-broker.ch",
        category: "Business network", sharedDomains: 0, reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
      },
      {
        ip: "203.0.113.104",
        asn: "AS64548 (Nordlicht Cloud B.V.)",
        country: "Netherlands",
        rdns: "mail.rufvera-notify.com",
        category: "Hosting", sharedDomains: 0, reputation: [
          { engine: "Arclight", note: "Hosting range" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
      },
      {
        ip: "203.0.113.119",
        asn: "AS64532 (Kaskad Hosting Ltd)",
        country: "Bulgaria",
        category: "Hosting", sharedDomains: 1, reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
      },
      {
        ip: "203.0.113.117",
        asn: "AS64532 (Kaskad Hosting Ltd)",
        country: "Bulgaria",
        category: "Hosting", sharedDomains: 1, reputation: [
          { engine: "Arclight", note: "Hosts cdn-sync.helioport-media.com and media.helioport-media.com" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
      },
    ],
    proxyTz: "CET (UTC+1)",
    proxyLogs: [
      { time: "2026-12-08 08:03:12", user: "c.zwyssig", host: "WKS-BB-033", clientIp: "10.20.4.33", method: "GET", url: "https://brunnmattbroker.sharepoint.com/sites/Compliance/SitePages/Home.aspx", status: 200, bytes: 61408, action: "allowed", userAgent: EDGE_UA, category: "Business and Economy" },
      { time: "2026-12-08 08:15:44", user: "c.zwyssig", host: "WKS-BB-033", clientIp: "10.20.4.33", method: "GET", url: "https://brunnmattbroker.sharepoint.com/sites/Compliance/Shared%20Documents/Forms/AllItems.aspx", status: 200, bytes: 88215, action: "allowed", userAgent: EDGE_UA, category: "Business and Economy" },
      { time: "2026-12-08 08:19:36", user: "c.zwyssig", host: "WKS-BB-033", clientIp: "10.20.4.33", method: "GET", url: SAFE_CZ, status: 302, bytes: 612, location: PLAY, action: "allowed", userAgent: EDGE_UA, category: "Web-based Email" },
      { spot: "e1", time: "2026-12-08 08:19:37", user: "c.zwyssig", host: "WKS-BB-033", clientIp: "10.20.4.33", method: "GET", url: PLAY, status: 302, bytes: 418, location: "https://media.helioport-media.com/vm/0812/play.html?mb=4127", action: "allowed", userAgent: EDGE_UA, category: "Newly Registered Domains" },
      { spot: "e2", time: "2026-12-08 08:19:38", user: "c.zwyssig", host: "WKS-BB-033", clientIp: "10.20.4.33", method: "GET", url: "https://media.helioport-media.com/vm/0812/play.html?mb=4127", status: 200, bytes: 1483187, action: "allowed", userAgent: EDGE_UA, category: "Newly Registered Domains" },
      { spot: "e9", time: "2026-12-08 08:19:39", user: "c.zwyssig", host: "WKS-BB-033", clientIp: "10.20.4.33", method: "GET", url: "https://media.helioport-media.com/vm/0812/player.css", status: 200, bytes: 3398, action: "allowed", userAgent: EDGE_UA, category: "Newly Registered Domains" },
      { spot: "e10", time: "2026-12-08 08:21:12", user: "c.zwyssig", host: "WKS-BB-033", clientIp: "10.20.4.33", method: "GET", url: "https://teams.microsoft.com/v2/", status: 200, bytes: 48211, action: "allowed", userAgent: EDGE_UA, category: "Web Conferencing" },
      { time: "2026-12-08 08:22:46", user: "r.lauber", host: "IPH-BB-0310", clientIp: "10.20.9.110", method: "GET", url: SAFE_RL, status: 302, bytes: 598, location: PLAY_RL, action: "allowed", userAgent: IOS_UA, category: "Web-based Email" },
      { spot: "e37", time: "2026-12-08 08:22:47", user: "r.lauber", host: "IPH-BB-0310", clientIp: "10.20.9.110", method: "GET", url: PLAY_RL, status: 302, bytes: 345, location: "https://www.brunnmatt-broker.ch/", action: "allowed", userAgent: IOS_UA, category: "Newly Registered Domains" },
      { spot: "e38", time: "2026-12-08 08:22:48", user: "r.lauber", host: "IPH-BB-0310", clientIp: "10.20.9.110", method: "GET", url: "https://www.brunnmatt-broker.ch/", status: 200, bytes: 86114, action: "allowed", userAgent: IOS_UA, category: "Finance" },
      { spot: "e3", time: "2026-12-08 08:24:06", user: "c.zwyssig", host: "WKS-BB-033", clientIp: "10.20.4.33", method: "POST", url: C2, status: 200, bytes: 391, requestBytes: 1184, action: "allowed", userAgent: DLL_UA, category: "Newly Registered Domains" },
      { spot: "e11", time: "2026-12-08 08:25:06", user: "c.zwyssig", host: "WKS-BB-033", clientIp: "10.20.4.33", method: "POST", url: C2, status: 200, bytes: 388, requestBytes: 236, action: "allowed", userAgent: DLL_UA, category: "Newly Registered Domains" },
      { spot: "e12", time: "2026-12-08 08:26:07", user: "c.zwyssig", host: "WKS-BB-033", clientIp: "10.20.4.33", method: "POST", url: C2, status: 200, bytes: 391, requestBytes: 236, action: "allowed", userAgent: DLL_UA, category: "Newly Registered Domains" },
      { spot: "e13", time: "2026-12-08 08:27:06", user: "c.zwyssig", host: "WKS-BB-033", clientIp: "10.20.4.33", method: "POST", url: C2, status: 200, bytes: 2604, requestBytes: 236, action: "allowed", userAgent: DLL_UA, category: "Newly Registered Domains" },
      { spot: "e27", time: "2026-12-08 08:28:06", user: "c.zwyssig", host: "WKS-BB-033", clientIp: "10.20.4.33", method: "POST", url: C2, status: 200, bytes: 388, requestBytes: 3418, action: "allowed", userAgent: DLL_UA, category: "Newly Registered Domains" },
      { spot: "e28", time: "2026-12-08 08:29:06", user: "c.zwyssig", host: "WKS-BB-033", clientIp: "10.20.4.33", method: "POST", url: C2, status: 200, bytes: 391, requestBytes: 236, action: "allowed", userAgent: DLL_UA, category: "Newly Registered Domains" },
      { spot: "e29", time: "2026-12-08 08:30:07", user: "c.zwyssig", host: "WKS-BB-033", clientIp: "10.20.4.33", method: "POST", url: C2, status: 200, bytes: 388, requestBytes: 236, action: "allowed", userAgent: DLL_UA, category: "Newly Registered Domains" },
    ],
    messageTrace: { recipients: 9, delivered: 9 },
    mailboxSearch: {
      tz: "CET (UTC+1)",
      rows: [
        { spot: "e4", time: "2026-12-08 08:12:03", recipient: "c.zwyssig@brunnmatt-broker.ch", sender: "voicemail@rufvera-notify.com", subject: NOTICE_SUBJECT, status: "Delivered (Inbox)", messageId: "<20261208071158.836BE3BEF3A@mail.rufvera-notify.com>" },
        { spot: "e16", time: "2026-12-08 08:12:03", recipient: "compliance@brunnmatt-broker.ch", sender: "voicemail@rufvera-notify.com", subject: NOTICE_SUBJECT, status: "Delivered (Inbox)", messageId: "<20261208071158.D24CAEE904B@mail.rufvera-notify.com>" },
        { spot: "e17", time: "2026-12-08 08:12:04", recipient: "r.lauber@brunnmatt-broker.ch", sender: "voicemail@rufvera-notify.com", subject: NOTICE_SUBJECT, status: "Delivered (Inbox)", messageId: "<20261208071159.928D5E4A02C@mail.rufvera-notify.com>" },
        { spot: "e18", time: "2026-12-08 08:12:04", recipient: "p.egli@brunnmatt-broker.ch", sender: "voicemail@rufvera-notify.com", subject: NOTICE_SUBJECT, status: "Delivered (Inbox)", messageId: "<20261208071159.F0DEB07B0C1@mail.rufvera-notify.com>" },
        { spot: "e19", time: "2026-12-08 08:12:04", recipient: "d.frei@brunnmatt-broker.ch", sender: "voicemail@rufvera-notify.com", subject: NOTICE_SUBJECT, status: "Delivered (Inbox)", messageId: "<20261208071159.FF81F46D11E@mail.rufvera-notify.com>" },
        { spot: "e20", time: "2026-12-08 08:12:05", recipient: "risk@brunnmatt-broker.ch", sender: "voicemail@rufvera-notify.com", subject: NOTICE_SUBJECT, status: "Delivered (Inbox)", messageId: "<20261208071200.FC28EEFFE27@mail.rufvera-notify.com>" },
        { spot: "e21", time: "2026-12-08 08:12:05", recipient: "a.bachmann@brunnmatt-broker.ch", sender: "voicemail@rufvera-notify.com", subject: NOTICE_SUBJECT, status: "Delivered (Inbox)", messageId: "<20261208071200.A8A4DE79614@mail.rufvera-notify.com>" },
        { spot: "e22", time: "2026-12-08 08:12:06", recipient: "n.kaelin@brunnmatt-broker.ch", sender: "voicemail@rufvera-notify.com", subject: NOTICE_SUBJECT, status: "Delivered (Inbox)", messageId: "<20261208071201.D310A7BA0B5@mail.rufvera-notify.com>" },
        { spot: "e23", time: "2026-12-08 08:12:06", recipient: "j.schnyder@brunnmatt-broker.ch", sender: "voicemail@rufvera-notify.com", subject: NOTICE_SUBJECT, status: "Delivered (Inbox)", messageId: "<20261208071201.11A6CDC7EA8@mail.rufvera-notify.com>" },
        { spot: "e39", time: "2026-12-08 07:46:12", recipient: "s.ammann@brunnmatt-broker.ch", sender: "voicemail@rufvera.ch", subject: "Voice message from ext. 4219 (0:21)", status: "Delivered (Inbox)", messageId: "<vm.20261208064609.4388.9c1e57d2@rufvera.ch>" },
        { spot: "e24", time: "2026-12-02 16:03:30", recipient: "c.zwyssig@brunnmatt-broker.ch", sender: "voicemail@rufvera.ch", subject: "Voice message from +44 20 7946 0233 (1:14)", status: "Delivered (Inbox)", messageId: "<vm.20261202150326.4127.052387c6@rufvera.ch>", open: "m3" },
        { spot: "e25", time: "2026-11-24 08:15:48", recipient: "c.zwyssig@brunnmatt-broker.ch", sender: "voicemail@rufvera.ch", subject: "Voice message from ext. 4310 (0:32)", status: "Delivered (Inbox)", messageId: "<vm.20261124071544.4127.4ef9faa1@rufvera.ch>", open: "m2" },
        { spot: "e26", time: "2026-11-16 14:42:12", recipient: "c.zwyssig@brunnmatt-broker.ch", sender: "voicemail@rufvera.ch", subject: "Voice message from +44 20 7946 0512 (0:58)", status: "Delivered (Inbox)", messageId: "<vm.20261116134208.4127.5cff335b@rufvera.ch>", open: "m1" },
      ],
      messages: [
        notice({
          mbx: "15.20.10344.16", fe: "15.20.10351.8", id: "m1", nmid: "7b14c9e2-3a60-4f8d-6c21-08df43e76a7d", date: "Mon, 16 Nov 2026 14:42:08 +0100", utcDay: "Mon, 16 Nov 2026", utc: "13:42:11", cet: "Mon, 16 Nov 2026 14:42:10", t: 1794836529,
          qid: "4jSpv63tkdz3wVn", ca: "ZR0P278CA0117", caIp: "2603:10a6:910:22::2a", msgId: "<vm.20261116134208.4127.5cff335b@rufvera.ch>",
          subject: "Voice message from +44 20 7946 0512 (0:58)",
          bh: "KVPZnp03MzvxNQImXm7g7HaUgdYsQO7NrObgKeo81UI=",
          b: ["x0AY3+kSSxv8VYmct4BWU/jQbQQBi7trHl2liOFuROjPz/QQDOq5xoLJ4BTd", "jQ20goJ1W9xDPIiWjLY2mY45HKCeNsJaN6W85M01f4Mgvq0aLRYE4HEcE61XhmFWAQFvYS/J", "ePp+Bz50sQDE8iLzsvierd19rFo8wBVKQuHn5nR+oUcUX29+7kzGOWFCYvvtFhRdNO1scsZp", "bCaz4sLI02SqcpOu/7zM/qmuO/1w+ylTKu0lzJw3uJYhKHYfPXxrw/AFpI9ypKYvNz/mxKzJ", "x5ZS/C9cn3ebdWHjA6tDFYDAMf7ZJuTgYXTWHOPUIeIyNe7yiw+HJumid3SetsIZ2g=="],
          caller: "+44 20 7946 0512", received: "Mon 16.11.2026 14:41", duration: "0:58", file: "VM_+442079460512_1441.wav", size: "465 KB", link: "https://voice.rufvera.ch/p/5cff335b",
        }),
        notice({
          mbx: "15.20.10344.16", fe: "15.20.10370.11", id: "m2", nmid: "e3059a7d-c1b8-4e26-9f04-08df49fac31c", date: "Tue, 24 Nov 2026 08:15:44 +0100", utcDay: "Tue, 24 Nov 2026", utc: "07:15:47", cet: "Tue, 24 Nov 2026 08:15:46", t: 1795504545,
          qid: "4jYYxZ14ypz3wVb", ca: "ZR0P278CA0064", caIp: "2603:10a6:910:22::11", msgId: "<vm.20261124071544.4127.4ef9faa1@rufvera.ch>",
          subject: "Voice message from ext. 4310 (0:32)",
          bh: "OL3FBNCCa1j0vGx1OobClEZH4CW3GrJoiVY+Zfj2IEM=",
          b: ["g242fO+gcvLqT9uqU6JcZimX6Xr5uaAUb2gRF0/b8LZWyBn9l9/s0idXL8hL", "3mb6pDfNHso4gPmpzeACFEyYdyckres6W8GdSVNzMC7ohXaM5pKZGhWeU+LbcSA6OLol1dJC", "gZWmD5bT8QLbRONfbCSmEMxuCrXa2CQ+S/3qdtftQIoPbLCwdJVUgg6aC/cckE/1JIc/GgL2", "dG6BFISCvklUk/yzyPZoKUI9rkUVt4m4JIcGcmTCa3HTQD3CKdaO8gON73d9BUtCLePfcYal", "CVnQFkJaivglKkCt8g2cz3i1d3du4eNWkO+TX4S0CRBf6ajD3J4rx6llafuJ5JVVnQ=="],
          caller: "ext. 4310 (Reto Lauber)", received: "Tue 24.11.2026 08:15", duration: "0:32", file: "VM_4310_0815.wav", size: "256 KB", link: "https://voice.rufvera.ch/p/4ef9faa1",
        }),
        notice({
          mbx: "15.20.10398.12", fe: "15.20.10398.12", id: "m3", nmid: "41d8b6f3-07ae-4c95-d2e7-08df50856c8d", date: "Wed, 2 Dec 2026 16:03:26 +0100", utcDay: "Wed, 2 Dec 2026", utc: "15:03:29", cet: "Wed,  2 Dec 2026 16:03:28", t: 1796223807,
          qid: "4jfgxX3BnPz3wVd", ca: "ZR0P278CA0091", caIp: "2603:10a6:910:22::18", msgId: "<vm.20261202150326.4127.052387c6@rufvera.ch>",
          subject: "Voice message from +44 20 7946 0233 (1:14)",
          bh: "c/09rwNF7WAlFY6MTUubn7TExMX0Pmnun3/iqT9ln4A=",
          b: ["Tmss1eIJHcTLKmK2E1RMfi1h70LzSDrgkL6FmoFVMmctCaAeUxNdQhQRrQyV", "F1kIFieot/97Rtu4WAdq3QbuNhOCLrUsym//sdCDJC3I4fXdnx3WgcPQvy0fQJ6Dsrn+/XvI", "Y5yoIj0B0i9UI6nf67UP9PGk19Pa2jxkuLB0le8oq8l3dcm/rbRv3bCEWngnlKT+OhapBYMa", "eGhFmooeteFXnY7R3MZPATHJrNAyyeX1WwapNVsm0DrEIDqZcCT3RbipGRkWNtvZ5zrYXJpJ", "jmXf5m+VnU2288ed8ngfm8HF/sErYKrcgW1Myv31vyOX/YS9H01u6UentyNVZ6/cvQ=="],
          caller: "+44 20 7946 0233", received: "Wed 02.12.2026 16:02", duration: "1:14", file: "VM_+442079460233_1602.wav", size: "590 KB", link: "https://voice.rufvera.ch/p/052387c6",
        }),
      ],
    },
    endpointEvents: {
      source: `EDR device timeline, WKS-BB-033 (Entra device ID ${CZ_DEVICE_ID}) (repeat connections of one process to one address after the first are folded into that first row; the proxy log lists each request)`,
      tz: "CET (UTC+1)",
      rows: [
        { spot: "e5", time: "2026-12-08 08:19:40", host: "WKS-BB-033", user: "c.zwyssig", kind: "file", action: "FileCreated", process: "msedge.exe", path: "C:\\Users\\c.zwyssig\\Downloads\\VM_0812.zip", sha256: "ee232de5f9c96c1c28bbca3a0062a1380fe9d22ee712b988f03d218a530a8dd7" },
        { spot: "e40", time: "2026-12-08 08:23:48", host: "WKS-BB-033", user: "c.zwyssig", kind: "file", action: "FileCreated", process: "explorer.exe", path: "C:\\Users\\c.zwyssig\\AppData\\Local\\Temp\\Temp1_VM_0812.zip\\VM_0812_play.lnk", sha256: "fdbbed6d9322a6d31c564b705bb2c0c30339de93a2eba9f98a481953ece1ae54" },
        { spot: "e6", time: "2026-12-08 08:23:51", host: "WKS-BB-033", user: "c.zwyssig", kind: "process", action: "ProcessCreated", process: "powershell.exe", parent: "explorer.exe", commandLine: "powershell.exe -w hidden -ep bypass -c \"$z=gci $env:USERPROFILE\\Downloads\\VM_0812*.zip|sort LastWriteTime|select -l 1;...\"" },
        { spot: "e7", time: "2026-12-08 08:23:53", host: "WKS-BB-033", user: "c.zwyssig", kind: "file", action: "FileCreated", process: "powershell.exe", path: "C:\\Users\\c.zwyssig\\AppData\\Roaming\\Helio\\vmsvc.dll", sha256: "da150313a35b56fd19727bac7a867f2eefb3e7f16ae3f37d267178a07e7d626a" },
        { spot: "e14", time: "2026-12-08 08:23:54", host: "WKS-BB-033", user: "c.zwyssig", kind: "process", action: "ProcessCreated", process: "rundll32.exe", parent: "powershell.exe", commandLine: "rundll32.exe C:\\Users\\c.zwyssig\\AppData\\Roaming\\Helio\\vmsvc.dll,DllRegisterServer" },
        { spot: "e43", time: "2026-12-08 08:23:54", host: "WKS-BB-033", user: "c.zwyssig", kind: "process", action: "ImageLoaded", process: "rundll32.exe", parent: "powershell.exe", path: "C:\\Users\\c.zwyssig\\AppData\\Roaming\\Helio\\vmsvc.dll", sha256: "da150313a35b56fd19727bac7a867f2eefb3e7f16ae3f37d267178a07e7d626a" },
        { spot: "e44", time: "2026-12-08 08:23:55", host: "WKS-BB-033", user: "c.zwyssig", kind: "process", action: "ScheduledTaskCreated", process: "rundll32.exe", path: "\\HelioMediaSync", additionalFields: "{\"TaskName\":\"\\\\HelioMediaSync\",\"TaskContent\":\"<Task version=\\\"1.2\\\"><Triggers><LogonTrigger><UserId>BRUNNMATT\\\\c.zwyssig</UserId></LogonTrigger></Triggers><Actions><Exec><Command>C:\\\\Windows\\\\System32\\\\rundll32.exe</Command><Arguments>C:\\\\Users\\\\c.zwyssig\\\\AppData\\\\Roaming\\\\Helio\\\\vmsvc.dll,DllRegisterServer</Arguments></Exec></Actions></Task>\"}" },
        { spot: "e15", time: "2026-12-08 08:23:55", host: "WKS-BB-033", user: "SYSTEM", kind: "file", action: "FileCreated", process: "svchost.exe", path: "C:\\Windows\\System32\\Tasks\\HelioMediaSync" },
        { spot: "e8", time: "2026-12-08 08:24:06", host: "WKS-BB-033", user: "c.zwyssig", kind: "network", action: "ConnectionSuccess", process: "rundll32.exe", remote: "203.0.113.117:443 (cdn-sync.helioport-media.com)" },
        { spot: "e30", time: "2026-12-08 08:27:09", host: "WKS-BB-033", user: "c.zwyssig", kind: "process", action: "ProcessCreated", process: "BrowserCore.exe", parent: "rundll32.exe", commandLine: "\"C:\\Windows\\BrowserCore\\BrowserCore.exe\"" },
      ],
    },
    signInLog: {
      source: "Microsoft Entra ID sign-in logs (interactive and non-interactive), c.zwyssig@brunnmatt-broker.ch, 07:00 to 08:35",
      tz: "CET (UTC+1)",
      rows: [
        { spot: "e31", time: "2026-12-08 07:51:18", user: "c.zwyssig@brunnmatt-broker.ch", app: "Windows Sign In", resource: "Windows Azure Active Directory", eventType: "Interactive user sign-in", outcome: "Success; MFA completed (Windows Hello for Business)", ...CZ_OFFICE, userAgent: "Windows-AzureAD-Authentication-Provider/1.0", sessionId: S_CZ, details: `${CZ_DEVICE}; Correlation ID: 2b84e0f1-6c3a-4d97-a815-f09d2c7b6e43` },
        { spot: "e32", time: "2026-12-08 07:52:03", user: "c.zwyssig@brunnmatt-broker.ch", app: "Microsoft Office", resource: "Office 365 Exchange Online", eventType: "Non-interactive user sign-in", outcome: "Success; MFA requirement satisfied by claim in the token", ...CZ_OFFICE, userAgent: OUTLOOK_UA, sessionId: S_CZ, details: `${CZ_DEVICE}; Incoming token type: primaryRefreshToken; Correlation ID: 8f1d6a39-04be-4c72-9e5d-3a7c18b0f264` },
        { spot: "e33", time: "2026-12-08 08:21:11", user: "c.zwyssig@brunnmatt-broker.ch", app: "Microsoft Teams Web Client", resource: "Microsoft Teams Services", eventType: "Interactive user sign-in", outcome: "Success; MFA requirement satisfied by claim in the token", ...CZ_OFFICE, userAgent: EDGE_UA, sessionId: S_CZ, details: `${CZ_DEVICE}; Incoming token type: primaryRefreshToken; Correlation ID: c06e2b57-913f-4a8d-b4e1-75d0a9f3c218` },
        { spot: "e34", time: "2026-12-08 08:29:41", user: "c.zwyssig@brunnmatt-broker.ch", app: "OfficeHome", resource: "OfficeHome", eventType: "Interactive user sign-in", outcome: "Success; MFA requirement satisfied by claim in the token", ...CZ_REPLAY, userAgent: REPLAY_UA, sessionId: S_CZ, details: `${CZ_DEVICE}; Incoming token type: primaryRefreshToken; Correlation ID: 5a9c3e7d-28f1-4b06-a3d4-e1b07f6c952a` },
        { spot: "e35", time: "2026-12-08 08:30:04", user: "c.zwyssig@brunnmatt-broker.ch", app: "One Outlook Web", resource: "Office 365 Exchange Online", eventType: "Non-interactive user sign-in", outcome: "Success", ...CZ_REPLAY, userAgent: REPLAY_UA, sessionId: S_CZ, details: `${CZ_DEVICE}; Correlation ID: 5a9c3e7d-28f1-4b06-a3d4-e1b07f6c952a` },
        { spot: "e36", time: "2026-12-08 08:33:40", user: "c.zwyssig@brunnmatt-broker.ch", app: "Microsoft Office", resource: "Office 365 Exchange Online", eventType: "Non-interactive user sign-in", outcome: "Success; MFA requirement satisfied by claim in the token", ...CZ_OFFICE, userAgent: OUTLOOK_UA, sessionId: S_CZ, details: `${CZ_DEVICE}; Incoming token type: primaryRefreshToken; Correlation ID: e47b0c92-5d18-4f3a-86c1-0b9f2e7d5a36` },
      ],
    },
    businessRecords: [
      {
        spot: "e42",
        system: "Microsoft Entra ID Protection",
        title: "Risk detection: Possible attempt to access Primary Refresh Token (PRT)",
        fields: [
          { k: "Detection type", v: "Possible attempt to access Primary Refresh Token (PRT) (attemptedPrtAccess)" },
          { k: "Source", v: "Microsoft Defender for Endpoint" },
          { k: "Detection timing", v: "Offline" },
          { k: "Risk level", v: "High" },
          { k: "User", v: "c.zwyssig@brunnmatt-broker.ch" },
          { k: "Activity time", v: "2026-12-08 08:27:09 (CET)" },
          { k: "Detected", v: "2026-12-08 08:32:47 (CET)" },
          { k: "Device", v: `WKS-BB-033 (${CZ_DEVICE_ID})` },
          { k: "User risk level", v: "High" },
          { k: "Risk state", v: "At risk" },
        ],
      },
    ],
    auditLogs: [
      {
        source: "Microsoft Defender XDR advanced hunting: UrlClickEvents | where Url has \"rufvera-notify.com\" (Safe Links), 2026-12-08",
        tz: "CET (UTC+1)",
        format: "json",
        rows: [
          { spot: "e45", time: "2026-12-08 08:19:37", user: "c.zwyssig@brunnmatt-broker.ch", ip: "192.0.2.29", event: "ClickAllowed",
            raw: click({ ts: "2026-12-08T07:19:36.8410000Z", url: PLAY, upn: "c.zwyssig@brunnmatt-broker.ch", nmid: NOTICE_NMID, ip: "192.0.2.29", chain: [PLAY, "https://www.brunnmatt-broker.ch/"], report: "8156c484-5e28-49cb-974e-f34d2f9914bd" }) },
          { spot: "e46", time: "2026-12-08 08:22:47", user: "r.lauber@brunnmatt-broker.ch", ip: "192.0.2.29", event: "ClickAllowed",
            raw: click({ ts: "2026-12-08T07:22:46.5230000Z", url: PLAY_RL, upn: "r.lauber@brunnmatt-broker.ch", nmid: NOTICE_NMID_RL, ip: "192.0.2.29", chain: [PLAY_RL, "https://www.brunnmatt-broker.ch/"], report: "553af86d-7d52-438e-adc9-8c773bc293a7" }) },
        ],
      },
      {
        source: "Microsoft Purview audit (unified audit log), Exchange: Search-UnifiedAuditLog -UserIds c.zwyssig@brunnmatt-broker.ch -Operations MailItemsAccessed, 2026-12-08 06:30 to 07:40 UTC",
        tz: "CET (UTC+1)",
        format: "json",
        rows: [
          { spot: "e49", time: "2026-12-08 07:52:14", user: "c.zwyssig@brunnmatt-broker.ch", ip: "192.0.2.29", event: "MailItemsAccessed (Sync)",
            raw: mia({ time: "2026-12-08T06:52:14", id: "370ff08a-b1a4-4566-8bee-93cd2227ac77", ip: "192.0.2.29", client: "Client=MSExchangeRPC", app: OUTLOOK_APP, session: "480724ba-6e7c-4884-bcd9-9f11d39b52d5", issued: "2026-12-08T06:52:03", token: "Hq2wT7nKc0aY9sLmB4xRAA", access: "Sync", folders: [{ id: F_INBOX, path: "\\Inbox" }] }) },
          { spot: "e47", time: "2026-12-08 08:30:51", user: "c.zwyssig@brunnmatt-broker.ch", ip: "203.0.113.117", event: "MailItemsAccessed (Bind)",
            raw: mia({ time: "2026-12-08T07:30:51", id: "2b8cb1a7-15fb-4a6d-8da0-109bfdbe95b9", ip: "203.0.113.117", client: "Client=OWA;Action=ViaProxy", app: OWA_APP, session: "3104d6b2-66a7-4aad-a729-70109764db0d", issued: "2026-12-08T07:30:04", token: "5aOjRxOTg25yy7Lr2KDvAA", access: "Bind",
              folders: [{ id: F_INBOX, path: "\\Inbox", items: ["<GV0P278MB0384D833523BF9613CDDE57356B928319DDA@GV0P278MB0384.CHEP278.PROD.OUTLOOK.COM>", "<ZR0P278MB07128F1C2A6D4B0E93A5C7E1D2F4B6A8C0@ZR0P278MB0712.CHEP278.PROD.OUTLOOK.COM>", "<GV0P278MB0384A6C70205739AC3E75483742474F25789@GV0P278MB0384.CHEP278.PROD.OUTLOOK.COM>", `<20261208071158.836BE3BEF3A@mail.rufvera-notify.com>`] }] }) },
          { spot: "e48", time: "2026-12-08 08:32:58", user: "c.zwyssig@brunnmatt-broker.ch", ip: "203.0.113.117", event: "MailItemsAccessed (Bind)",
            raw: mia({ time: "2026-12-08T07:32:58", id: "6f9e5354-357a-46d8-8d9d-55dad78f5858", ip: "203.0.113.117", client: "Client=OWA;Action=ViaProxy", app: OWA_APP, session: "3104d6b2-66a7-4aad-a729-70109764db0d", issued: "2026-12-08T07:30:04", token: "5aOjRxOTg25yy7Lr2KDvAA", access: "Bind",
              folders: [
                { id: F_FINMA, path: "\\Inbox\\Regulator", items: ["<GV0P278MB0384A33D20931FD78A042F4B8235215B43BF@GV0P278MB0384.CHEP278.PROD.OUTLOOK.COM>", "<ZR0P278MB071294323D19EF74B419549346CF6647D8B5@ZR0P278MB0712.CHEP278.PROD.OUTLOOK.COM>", "<GV0P278MB03845BDDFCB849F34584AC58DD16CE4C886E@GV0P278MB0384.CHEP278.PROD.OUTLOOK.COM>"] },
                { id: F_SENT, path: "\\Sent Items", items: ["<GV0P278MB0384A3DE7902F44641278164C089F36E364E@GV0P278MB0384.CHEP278.PROD.OUTLOOK.COM>"] },
              ] }) },
        ],
      },
      {
        source: "Microsoft Purview audit (unified audit log), Exchange: Search-UnifiedAuditLog -UserIds c.zwyssig@brunnmatt-broker.ch -Operations New-InboxRule,Set-InboxRule,UpdateInboxRules,Send,SendAs,SendOnBehalf, 2026-12-08 06:30 to 09:10 UTC",
        tz: "CET (UTC+1)",
        format: "json",
        rows: [],
        note: "0 results. Mailbox auditing is on for this mailbox with the default owner, delegate and admin actions (Send included for this licence); the search covers mailbox rules set from any client and every message sent from the mailbox.",
      },
    ],
  },
};
