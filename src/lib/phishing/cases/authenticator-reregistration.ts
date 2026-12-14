import type { PhishCase } from "../types";

const QR = "https://login.azmeerhoven-it.com/mfa/register?id=bGRlY2xlcmNx";
const LANDING =
  "https://login.azmeerhoven-it.com/adfs/ls/?client-request-id=4f1d9a2e-7c30-4b8e-9d51-a6e2f0c3b718&username=l.declercq%40azmeerhoven.be&wa=wsignin1.0";

export const case_: PhishCase = {
  id: "authenticator-reregistration",
  title: "Two-step sign-in activation notice",
  channel: "email",
  level: "intermediate",
  org: { name: "AZ Meerhoven", sector: "Regional hospital", country: "Belgium", size: "about 4,200 staff", mailPlatform: "Exchange Online (EU region) with AD FS", domain: "azmeerhoven.be" },
  brief:
    "l.declercq (Ward Nurse) used the Report button in the mail client at 08:05 on a message about her two-step sign-in app. Her note: \"Is this really from Loqvane? Several of us got it, and I don't want to scan a code from an email.\" " +
    "Work the report: decide what it is, mark what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Loqvane",
    fromAddress: "no-reply@loqvane-enroll.com",
    fromSpot: "s1",
    to: "l.declercq@azmeerhoven.be",
    date: "Tue 08/12/2026 07:31",
    dateSpot: "s3",
    subject: "Re-activate Loqvane on your phone by 10 December",
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "[EXTERNAL] This message came from outside AZ Meerhoven. Do not click links or open attachments unless you recognise the sender." },
      { spot: "s5", text: "You don't often get email from no-reply@loqvane-enroll.com. Learn why this is important" },
    ],
    avatar: "loqvane",
    theme: { page: "#eef0f8", card: "#ffffff", text: "#1f2340", muted: "#6b7094", link: "#3730A3", font: "sans", width: 560, headerBar: "#3730A3" },
    body: [
      { t: "brandmark", spot: "s6", brand: "loqvane", size: 24 },
      { t: "h", inl: [{ t: "spot", spot: "s7", text: "Re-activate two-step sign-in" }] },
      { t: "p", inl: [{ t: "spot", spot: "s8", text: "Hello L. Declercq," }] },
      { t: "p", inl: [
        "AZ Meerhoven is moving to a new Loqvane configuration as part of its ",
        { t: "spot", spot: "s9", text: "NIS2 information security audit" },
        ". Every account needs to be activated again on the phone you use to sign in.",
      ] },
      { t: "p", inl: ["Scan the code below with your phone to start."] },
      { t: "qr", spot: "s10", payload: QR, caption: "Activation code for l.declercq@azmeerhoven.be" },
      { t: "p", inl: [{ t: "spot", spot: "s11", text: "Accounts that are not re-activated by Thursday 10 December 17:00 will be locked by your organisation's administrator.", bold: true }] },
      { t: "p", inl: [{ t: "spot", spot: "s12", text: "Keep your phone with the Loqvane app at hand when you start." }] },
      { t: "p", inl: ["Reference: ", { t: "spot", spot: "s13", text: "ICT-SEC-2026-1182" }] },
      { t: "hr" },
      { t: "small", inl: [{ t: "spot", spot: "s14", text: "Sent by Loqvane on behalf of AZ Meerhoven." }] },
      { t: "small", inl: [{ t: "spot", spot: "s15", text: "Loqvane B.V., Utrecht. You receive this message because your organisation uses Loqvane for two-step sign-in." }, " Privacy statement"] },
      { t: "small", inl: [{ t: "spot", spot: "s16", text: "Questions? Contact your organisation's ICT Service Desk (ext. 3300)." }, " Service Desk page"] },
    ],
    headerSpots: [
      { spot: "h5", header: "Authentication-Results", match: "spf=pass (sender IP is 203.0.113.60)" },
      { spot: "h1", header: "Return-Path", match: "no-reply@loqvane-enroll.com" },
      { spot: "h2", header: "X-MS-Exchange-Organization-AuthAs", match: "Anonymous" },
      { spot: "h3", header: "Received", match: "mail.loqvane-enroll.com (203.0.113.60)" },
      { spot: "h4", header: "DKIM-Signature", match: "d=loqvane-enroll.com" },
    ],
    reportedBy: "l.declercq@azmeerhoven.be via the Report button in the mail client, Tue 08/12/2026 08:05",
    rawHeaders: `Received: from AM8PR04MB7745.eurprd04.prod.outlook.com (::1) by
 DB9PR04MB8412.eurprd04.prod.outlook.com with HTTPS; Tue, 8 Dec 2026 06:31:06
 +0000
Received: from AS9PR06CA0412.eurprd06.prod.outlook.com (2603:10a6:20b:461::10)
 by AM8PR04MB7745.eurprd04.prod.outlook.com (2603:10a6:20b:24d::7) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10418.9; Tue, 8 Dec
 2026 06:31:05 +0000
Received: from AM4PEPF00027A6C.eurprd04.prod.outlook.com
 (2603:10a6:20b:461:cafe::5b) by AS9PR06CA0412.outlook.office365.com
 (2603:10a6:20b:461::10) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10418.9 via Frontend Transport; Tue,
 8 Dec 2026 06:31:05 +0000
Received: from mail.loqvane-enroll.com (203.0.113.60) by
 AM4PEPF00027A6C.mail.protection.outlook.com (10.167.16.90) with Microsoft
 SMTP Server (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id
 15.20.10418.9 via Frontend Transport; Tue, 8 Dec 2026 06:31:04 +0000
Received: from [10.0.0.4] (unknown [203.0.113.61])
	by mail.loqvane-enroll.com (Postfix) with ESMTPSA id 4jk8HV54f7z1xKq
	for <l.declercq@azmeerhoven.be>; Tue,  8 Dec 2026 07:31:02 +0100 (CET)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=loqvane-enroll.com;
	s=mail; t=1796711462;
	bh=6xBnOLhf3BNVBsPTgKKw79pk+7NAS1i9ro1pTNOsfgE=;
	h=From:To:Subject:Date:From;
	b=oDDbW4ufvZYT9m4mRl8vbRpiqNzSRww4kGY6fo03tcJdURsuRsdI05VoASkQ
	 pzthxp+JXNFz+OFt/hLwRnQbVtDxrciiaknhQPXpVFw7XZ72j+WdVeoHUeCzcvvuXHAppiUK
	 InPh6mB++B21j+4+D7SRgUjgL+Yzfbb72d3uHrcu6KMv1mey4BQTHesVVzdv0xp40/cO8XhU
	 LpwbTM0ORFkCoaWYn1cq1RtilHUf5D9awInZgmtw8BBpBMXSKdz/bnvQ6HukXNCwChO1NNPJ
	 nH0Cx1aVaKNlxru+828GXoQYnezMrMzAi7i8QsPwiiIPatNVw9c5/OdSoTccadDUXA==
From: Loqvane <no-reply@loqvane-enroll.com>
To: l.declercq@azmeerhoven.be
Subject: Re-activate Loqvane on your phone by 10 December
Date: Tue, 8 Dec 2026 07:31:02 +0100
Message-ID: <9c41e7b20d5a4f86b3e1f07a2c58d913@loqvane-enroll.com>
MIME-Version: 1.0
Content-Type: multipart/related;
	boundary="------------mc8Vq2Lr0Xa7Tz3Nk5Pw"
Return-Path: <no-reply@loqvane-enroll.com>
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 06:31:05.2716
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 9c41e7a2-3b5d-4f06-2a77-08df54f4d577
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: 077ef0ab-8f58-4910-b464-e52392bd743c:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 AM4PEPF00027A6C:EE_|AM8PR04MB7745:EE_|DB9PR04MB8412:EE_
X-MS-Exchange-Organization-AuthSource:
 AM4PEPF00027A6C.eurprd04.prod.outlook.com
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: 9c41e7a2-3b5d-4f06-2a77-08df54f4d577
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|82310400026|376014|61400799027;
X-Forefront-Antispam-Report:
 CIP:203.0.113.60;CTRY:DE;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mail.loqvane-enroll.com;PTR:mail.loqvane-enroll.com;CAT:NONE;SFS:(13230040)(82310400026)(376014)(61400799027);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 06:31:04.8803
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: 9c41e7a2-3b5d-4f06-2a77-08df54f4d577
X-MS-Exchange-CrossTenant-Id: 077ef0ab-8f58-4910-b464-e52392bd743c
X-MS-Exchange-CrossTenant-AuthSource:
 AM4PEPF00027A6C.eurprd04.prod.outlook.com
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: AM8PR04MB7745
X-MS-Exchange-Transport-EndToEndLatency: 00:00:03.9012457
X-MS-Exchange-Processed-By-BccFoldering: 15.20.10418.009
X-Microsoft-Antispam-Mailbox-Delivery:
 ucf:0;jmr:0;auth:0;dest:I;ENG:(910001)(944506478)(944626604)(920097)(930097)(3100021)(140003);`,
    gateway: {
      mxHop: "AM4PEPF00027A6C.mail.protection.outlook.com",
      stamp: `Authentication-Results: spf=pass (sender IP is 203.0.113.60)
 smtp.mailfrom=loqvane-enroll.com; dkim=pass (signature was verified)
 header.d=loqvane-enroll.com;dmarc=pass action=none
 header.from=loqvane-enroll.com;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of loqvane-enroll.com
 designates 203.0.113.60 as permitted sender) receiver=protection.outlook.com;
 client-ip=203.0.113.60; helo=mail.loqvane-enroll.com; pr=C`,
    },
  },
  tools: {
    people: [
      { user: "l.declercq", role: "Ward nurse (reported the message)" },
      { user: "n.peeters", role: "Ward nurse, cardiology" },
      { user: "j.claes", role: "Radiographer" },
      { user: "s.wouters", role: "Pharmacy technician" },
    ],
    urls: [
      {
        url: QR,
        redirects: [
          { url: QR, status: 302 },
          { url: LANDING, status: 200 },
        ],
        finalUrl: LANDING,
        finalTitle: "Sign In",
        httpRequests: [
          { method: "GET", url: QR, status: 302, note: "Location: /adfs/ls/?client-request-id=4f1d9a2e-...&username=l.declercq%40azmeerhoven.be&wa=wsignin1.0" },
          { method: "GET", url: LANDING, status: 200, note: "text/html, 21.4 KB; Server: Microsoft-HTTPAPI/2.0; Set-Cookie: MSISSamlRequest (domain login.azmeerhoven-it.com); the HTML references https://sts.azmeerhoven.be/adfs/ls/ in 3 places" },
          { method: "GET", url: "https://login.azmeerhoven-it.com/adfs/portal/css/style.css?id=D74D4D6E", status: 200, note: "text/css, 18.0 KB" },
          { method: "GET", url: "https://login.azmeerhoven-it.com/adfs/portal/logo/logo.png?id=8C1F2B", status: 200, note: "image/png, 7.7 KB, AZ Meerhoven logo" },
          { method: "GET", url: "https://login.azmeerhoven-it.com/adfs/portal/illustration/illustration.png?id=5A0E3C", status: 200, note: "image/png, 142 KB" },
          { method: "GET", url: "https://login.azmeerhoven-it.com/adfs/portal/script/onload.js", status: 200, note: "application/javascript, 4.9 KB" },
        ],
        formAction: "https://login.azmeerhoven-it.com/adfs/ls/?client-request-id=4f1d9a2e-7c30-4b8e-9d51-a6e2f0c3b718&wa=wsignin1.0",
        screenshotNote:
          "QR payload opened with a mobile user agent (iPhone, Safari). Rendered an AD FS style page titled 'Sign In' with the AZ Meerhoven logo and illustration; " +
          "the user name box holds l.declercq@azmeerhoven.be and the password box is empty. Requests: 6, all to login.azmeerhoven-it.com (203.0.113.62). File downloads: 0.",
      },
    ],
    domains: [
      {
        domain: "azmeerhoven-it.com",
        registered: "2026-12-04",
        registrar: "PDR Ltd. d/b/a PublicDomainRegistry.com",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.hostvex-dns.net", "ns2.hostvex-dns.net"],
        a: ["203.0.113.62"],
        asn: "AS64516 (Hostvex GmbH, DE)",
        lastSeen: "2026-12-08", reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
        categories: ["Health"],
        firstSeen: "2026-12-05",
        cert: {
          issuer: "Let's Encrypt YR2",
          subject: "CN=login.azmeerhoven-it.com",
          san: ["login.azmeerhoven-it.com", "azmeerhoven-it.com"],
          notBefore: "2026-12-04T19:22:07Z",
          notAfter: "2027-03-04T19:22:06Z",
          ctFirstSeen: "2026-12-04",
        },
      },
      {
        domain: "azmeerhoven.be",
        registered: "2003-05-20",
        registrar: "MarkMonitor Inc.",
        registrant: "AZ Meerhoven",
        nameServers: ["ns1-07.azure-dns.com", "ns2-07.azure-dns.net"],
        mx: ["0 azmeerhoven-be.mail.protection.outlook.com"],
        spf: "v=spf1 include:spf.protection.outlook.com -all",
        dmarc: "v=DMARC1; p=reject; pct=100; rua=mailto:dmarc-reports@azmeerhoven.be",
        firstSeen: "2003-05-23", lastSeen: "2026-12-08", reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
        categories: ["Health"],
      },
      {
        domain: "loqvane-enroll.com",
        registered: "2026-12-04",
        registrar: "PDR Ltd. d/b/a PublicDomainRegistry.com",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.hostvex-dns.net", "ns2.hostvex-dns.net"],
        mx: ["10 mail.loqvane-enroll.com"],
        spf: "v=spf1 ip4:203.0.113.60 -all",
        dmarc: "v=DMARC1; p=none",
        dkim: [{ selector: "mail", record: "v=DKIM1; h=sha256; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAnVjT7YY2U4vu7K85DOkHIjmJ0kZgsynTPLH6ZFnc221CbjvP6MKfqCfcpUDS88zUJ1ynQoshw4XVuVf/3RtpJBDUzqMdILZTF5/9Ims08It/Hwvp5VO4ov/lh6/zi2TR17KRPND55g1s12lF3xns8MEzY48sZ6hy1q1g8unSPJOgBsPr4Sgyn3fuyQYPvnDtAHLkL8FmxUzB/Mc33eaxKQBQRnbawki1CmBz0701ZH9ArP5XYIKf+Yc3QhHgrZ0qRzs5cFZla+4XuKLz371gCA11LuESQn2vZYotOc5rs4/g3AE16ZrL/Gr/Ba/K42P7784GxfbGjwVtHzQ6pgfBSQIDAQAB" }],
        a: ["203.0.113.60"],
        asn: "AS64516 (Hostvex GmbH, DE)",
        lastSeen: "2026-12-08", reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
        categories: ["Business software"],
        firstSeen: "2026-12-05",
      },
      {
        domain: "loqvane.io",
        registered: "2015-02-10",
        registrar: "Gandi SAS",
        registrant: "Loqvane B.V.",
        nameServers: ["ns1.loqvane.io", "ns2.loqvane.io", "ns3.loqvane.io"],
        mx: ["10 mx1.loqvane.io", "20 mx2.loqvane.io"],
        spf: "v=spf1 ip4:192.0.2.160/28 -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@loqvane.io",
        dkim: [{ selector: "lq2026", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAubFc2qzwAZ9Pct+Nnyc5x8z7CmISyxiRDsTRYCVNbTqpKHhbaB2wFP/XsavifGah0royFcfkJ8PYlT+zWyFipkd6qPw01Pc0rMzRnGk4Z19pxa0YHOCiJyaQXB3/YQjsH+lhlLbfRl7+cDOUzzeaaWdP/FYzEHZR6cznIMC+ucE9M/8GMHjVPohSxSRwkwHp4bbEgduIfhyk0GkSrvtQwb6lgx2tTL1hEnxocA7ede8Ol1N5ZB8OAw6UxsCgbCOGWK1CFjN26zySdV1tYEcrTw9VAJ06zrBy+sytSIDkIH37Xvw0cTzLg+GWUYbHMnog2GCBbzuhhICU5smIyxxTRQIDAQAB" }],
        a: ["192.0.2.162"],
        asn: "AS64639 (Loqvane B.V., NL)",
        firstSeen: "2015-02-13", lastSeen: "2026-12-08", reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
        categories: ["Business software", "Information security"],
      },
    ],
    ips: [
      {
        ip: "203.0.113.60",
        asn: "AS64516 (Hostvex GmbH)",
        country: "Germany",
        rdns: "mail.loqvane-enroll.com",
        category: "Hosting", sharedDomains: 1, reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
      },
      {
        ip: "203.0.113.62",
        asn: "AS64516 (Hostvex GmbH)",
        country: "Germany",
        rdns: "login.azmeerhoven-it.com",
        category: "Hosting", sharedDomains: 1, reputation: [
          { engine: "Arclight", note: "Hosting range; first seen 2026-12-04" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
      },
    ],
    messageTrace: { recipients: 212, delivered: 212 },
    // Wave P (Tal 2026-12-14): what the hospital's ICT really does, so the comparison is made in a tool.
    businessRecords: [
      {
        spot: "e12",
        system: "ICT knowledge base (intranet, page saved 2026-12-08)",
        title: "KB-0412: Setting up Loqvane (two-step sign-in) on a new phone",
        fields: [
          { k: "When", v: "You have a new phone or lost your old one: call the Service Desk (ext. 3300), which resets your Loqvane device; Loqvane then mails you an activation code" },
          { k: "Activation mail", v: "From Loqvane, no-reply@notify.loqvane.io, with an [EXTERNAL] banner like all mail from outside" },
          { k: "How", v: "Open the Loqvane app and scan the code in the mail from inside the app. The code holds a loqvane:// activation link, which the app opens" },
          { k: "Mail from ICT", v: "Sent from ict@azmeerhoven.be or servicedesk@azmeerhoven.be" },
          { k: "Changes for all staff", v: "Announced on the intranet and by the ward managers first; the Service Desk helps on the ward" },
          { k: "Last update", v: "2026-09-22" },
        ],
      },
      {
        spot: "e19",
        system: "Mail search, message view (j.claes, opened from the 26 Nov row)",
        title: "Activate Loqvane on your new phone",
        fields: [
          { k: "From", v: "Loqvane <no-reply@notify.loqvane.io>, with the [EXTERNAL] banner" },
          { k: "Body", v: "AZ Meerhoven's ICT Service Desk has reset two-step sign-in for your account. Activate Loqvane on the phone you use to sign in. Scan the code below with your phone to start." },
          { k: "QR caption", v: "Activation code for j.claes@azmeerhoven.be" },
          { k: "QR payload (decoded)", v: "loqvane://activate?org=azmeerhoven&c=7Q4M-K2XD-93PL" },
          { k: "Deadline line", v: "Accounts that are not activated by Monday 30 November 17:00 will be locked by your organisation's administrator." },
          { k: "Footer", v: "Sent by Loqvane on behalf of AZ Meerhoven. Loqvane B.V., Utrecht. Privacy statement (www.loqvane.io/privacy). Questions? Contact your organisation's ICT Service Desk (ext. 3300). Service Desk page (www.azmeerhoven.be/ict/servicedesk)" },
        ],
      },
      {
        spot: "e20",
        system: "ICT change calendar and intranet news (searched 2026-12-08 08:40)",
        title: "Search: Loqvane, two-step, MFA, ICT-SEC-2026-1182 (since 2026-10-01)",
        fields: [
          { k: "Change records", v: "0 rows" },
          { k: "Intranet news", v: "0 rows" },
          { k: "ICT-SEC-2026-1182", v: "0 rows (the NIS2 audit actions run ICT-SEC-2026-0001 to ICT-SEC-2026-0419)" },
          { k: "Last Loqvane change", v: "CHG-2026-0874, 2026-09-22: Loqvane app 6 rollout; KB-0412 updated" },
        ],
      },
    ],
    mailboxSearch: {
      tz: "CET (UTC+1)",
      total: 212,
      rows: [
        { spot: "e1", time: "2026-12-08 07:31:05", recipient: "l.declercq@azmeerhoven.be", sender: "no-reply@loqvane-enroll.com", subject: "Re-activate Loqvane on your phone by 10 December", status: "Delivered", messageId: "<9c41e7b20d5a4f86b3e1f07a2c58d913@loqvane-enroll.com>" },
        { spot: "e10", time: "2026-12-08 07:31:09", recipient: "n.peeters@azmeerhoven.be", sender: "no-reply@loqvane-enroll.com", subject: "Re-activate Loqvane on your phone by 10 December", status: "Delivered", messageId: "<3e0a5c71f29b4d18a6c4e2b90d7f1a35@loqvane-enroll.com>" },
        { spot: "e11", time: "2026-12-08 07:31:12", recipient: "s.wouters@azmeerhoven.be", sender: "no-reply@loqvane-enroll.com", subject: "Re-activate Loqvane on your phone by 10 December", status: "Delivered", messageId: "<b7d2914e0c6a4f53819e5d0a3c2b7f86@loqvane-enroll.com>" },
        { spot: "e2", time: "2026-12-08 07:44:20", recipient: "verpleging-c3@azmeerhoven.be", sender: "no-reply@loqvane-enroll.com", subject: "Re-activate Loqvane on your phone by 10 December", status: "Delivered", messageId: "<5f8c03ad71e24b9c96a0d4e1b2f7c839@loqvane-enroll.com>" },
        { spot: "e13", time: "2026-11-26 10:12:44", recipient: "j.claes@azmeerhoven.be", sender: "no-reply@notify.loqvane.io", subject: "Activate Loqvane on your new phone", status: "Delivered", messageId: "<act-7f3c90d2e1b84a65@notify.loqvane.io>" },
      ],
    },
    signInLog: {
      source: "AD FS (events 1200 and 1203, session = the event's ActivityId; the MFA step is the Loqvane adapter) and the Loqvane admin console device log (session = Loqvane request ID)",
      tz: "CET (UTC+1)",
      rows: [
        { spot: "e14", time: "2026-12-08 07:46:28", user: "l.declercq@azmeerhoven.be", app: "Loqvane admin console (device log)", eventType: "Push answered: sent to 1 device, Android SM-A556B (registered 2025-06-30); approved on SM-A556B. Sign-in request from 192.0.2.84", outcome: "Approved", clientIp: "192.0.2.84", userAgent: "Loqvane/6.2.0 (Android 16; SM-A556B)", sessionId: "a6c1f3e8-52d7-4b09-8e14-3d90b7f25c61", asn: "AS64570 (AZ Meerhoven)", location: "Hasselt, BE" },
        { spot: "e3", time: "2026-12-08 07:46:31", user: "l.declercq@azmeerhoven.be", app: "Microsoft 365 (relying party urn:federation:MicrosoftOnline)", eventType: "Token issued (1200)", outcome: "Success; MFA performed: Loqvane adapter (push)", clientIp: "192.0.2.84", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0", sessionId: "5e8b2c71-0d94-4f3a-a6e1-9c27b40f8d13", asn: "AS64570 (AZ Meerhoven)", location: "Hasselt, BE" },
        { spot: "e15", time: "2026-12-08 07:52:11", user: "n.peeters@azmeerhoven.be", app: "Loqvane admin console (device log)", eventType: "Push answered: sent to 1 device, iPhone 13 (registered 2024-10-08); approved on iPhone 13. Sign-in request from 203.0.113.62", outcome: "Approved", clientIp: "192.0.2.84", userAgent: "Loqvane/6.2.0 (iOS 18.6.2; iPhone14,5)", sessionId: "7e02b9d4-c815-4f63-a2e7-90d1c46b3f58", asn: "AS64570 (AZ Meerhoven)", location: "Hasselt, BE" },
        { spot: "e4", time: "2026-12-08 07:52:14", user: "n.peeters@azmeerhoven.be", app: "Microsoft 365 (relying party urn:federation:MicrosoftOnline)", eventType: "Token issued (1200)", outcome: "Success; MFA performed: Loqvane adapter (push)", clientIp: "203.0.113.62", userAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.1 Mobile/15E148 Safari/604.1", sessionId: "c83e07b9-4a1d-4e62-9f05-7b3d18a2c6e4", asn: "AS64516 (Hostvex GmbH)", location: "Frankfurt, DE" },
        { spot: "e5", time: "2026-12-08 07:54:02", user: "n.peeters@azmeerhoven.be", app: "Loqvane admin console (device log)", eventType: "Device activated: iPhone, Loqvane app 6.2 (activation started from a signed-in web session)", outcome: "Success", clientIp: "203.0.113.62", userAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.1 Mobile/15E148 Safari/604.1", sessionId: "2a9f4d16-e3c8-47b1-8d52-06e9f17b3c20", asn: "AS64516 (Hostvex GmbH)", location: "Frankfurt, DE" },
        { spot: "e16", time: "2026-12-08 07:58:44", user: "j.claes@azmeerhoven.be", app: "Loqvane admin console (device log)", eventType: "Push answered: sent to 1 device, iPhone 16 (activated 2026-11-26 10:31 after a Service Desk reset); approved on iPhone 16. Sign-in request from 192.0.2.84", outcome: "Approved", clientIp: "192.0.2.84", userAgent: "Loqvane/6.2.0 (iOS 18.6.2; iPhone17,3)", sessionId: "d4b8e15a-09c2-4e7f-b631-5f2a8c07e9d4", asn: "AS64570 (AZ Meerhoven)", location: "Hasselt, BE" },
        { spot: "e8", time: "2026-12-08 07:58:47", user: "j.claes@azmeerhoven.be", app: "Microsoft 365 (relying party urn:federation:MicrosoftOnline)", eventType: "Token issued (1200)", outcome: "Success; MFA performed: Loqvane adapter (push)", clientIp: "192.0.2.84", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0", sessionId: "0b5d9e3f-27c8-4a91-b6d4-e15f803a7c29", asn: "AS64570 (AZ Meerhoven)", location: "Hasselt, BE" },
        { spot: "e17", time: "2026-12-08 08:10:06", user: "s.wouters@azmeerhoven.be", app: "Loqvane admin console (device log)", eventType: "Push answered: sent to 1 device, Android SM-S931B (registered 2025-02-17); approved on SM-S931B. Sign-in request from 203.0.113.62", outcome: "Approved", clientIp: "192.0.2.84", userAgent: "Loqvane/6.2.0 (Android 16; SM-S931B)", sessionId: "3f9a6d20-e7b4-41c8-95d3-b08e2f7c164a", asn: "AS64570 (AZ Meerhoven)", location: "Hasselt, BE" },
        { spot: "e6", time: "2026-12-08 08:10:09", user: "s.wouters@azmeerhoven.be", app: "Microsoft 365 (relying party urn:federation:MicrosoftOnline)", eventType: "Token issued (1200)", outcome: "Success; MFA performed: Loqvane adapter (push)", clientIp: "203.0.113.62", userAgent: "Mozilla/5.0 (Linux; Android 16; SM-S931B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36", sessionId: "f41a7c58-0e93-4d2b-a8c6-5b17e920d43f", asn: "AS64516 (Hostvex GmbH)", location: "Frankfurt, DE" },
        { spot: "e7", time: "2026-12-08 08:11:36", user: "s.wouters@azmeerhoven.be", app: "Loqvane admin console (device log)", eventType: "Device activated: iPhone, Loqvane app 6.2 (activation started from a signed-in web session)", outcome: "Success", clientIp: "203.0.113.62", userAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.1 Mobile/15E148 Safari/604.1", sessionId: "9d36e0a4-7b1f-4c85-92e7-3fa8c614b05d", asn: "AS64516 (Hostvex GmbH)", location: "Frankfurt, DE" },
        { spot: "e18", time: "2026-12-08 08:16:52", user: "s.wouters@azmeerhoven.be", app: "Loqvane admin console (device log)", eventType: "Push answered: sent to 2 devices, Android SM-S931B (registered 2025-02-17) and iPhone (activated 2026-12-08 08:11:36); approved on SM-S931B. Sign-in request from 192.0.2.84", outcome: "Approved", clientIp: "192.0.2.84", userAgent: "Loqvane/6.2.0 (Android 16; SM-S931B)", sessionId: "c27e40b9-6d18-4a5f-8e93-1b7f05d2a6c8", asn: "AS64570 (AZ Meerhoven)", location: "Hasselt, BE" },
        { spot: "e9", time: "2026-12-08 08:16:55", user: "s.wouters@azmeerhoven.be", app: "Microsoft 365 (relying party urn:federation:MicrosoftOnline)", eventType: "Token issued (1200)", outcome: "Success; MFA performed: Loqvane adapter (push)", clientIp: "192.0.2.84", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0", sessionId: "e41a7c09-5b3d-4f82-9a16-d07c2e95b4f1", asn: "AS64570 (AZ Meerhoven)", location: "Hasselt, BE" },
      ],
    },
  },
};
