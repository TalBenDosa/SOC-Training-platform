import type { PhishCase } from "../types";

const QR = "https://login.medcorehealth-it.org/mfa/register?id=cmJha2tlcg";
const LANDING =
  "https://login.medcorehealth-it.org/adfs/ls/?client-request-id=4f1d9a2e-7c30-4b8e-9d51-a6e2f0c3b718&username=r.bakker%40medcorehealth.org&wa=wsignin1.0";

export const case_: PhishCase = {
  id: "authenticator-reregistration",
  title: "Authenticator registration notice",
  channel: "email",
  level: "intermediate",
  company: "medcore",
  brief:
    "r.bakker (Nurse) used the Report button in the mail client at 08:05 on a message about her authenticator app, saying several colleagues on her ward received it too. " +
    "Work the report: decide what it is, flag what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "MedCore ICT Security",
    fromAddress: "security@medcorehealth-it.org",
    fromSpot: "s1",
    to: "r.bakker@medcorehealth.org",
    date: "Tue 08/12/2026 07:31",
    dateSpot: "s3",
    subject: "Action required: re-register your authenticator before 10 December",
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "[EXTERNAL] This message came from outside MedCore. Do not click links or open attachments unless you recognise the sender." },
      { spot: "s5", text: "You don't often get email from security@medcorehealth-it.org. Learn why this is important" },
    ],
    body: [
      { t: "logo", spot: "s6", brand: "MedCore", color: "#0f766e", sub: "ICT Security Office" },
      { t: "h", inl: [{ t: "spot", spot: "s7", text: "Multi-factor authentication re-registration" }] },
      { t: "p", inl: [{ t: "spot", spot: "s8", text: "Dear colleague," }] },
      { t: "p", inl: [
        "As part of the ",
        { t: "spot", spot: "s9", text: "NEN 7510 information security audit" },
        ", ICT is moving all staff accounts to a new authenticator configuration. Every employee must re-register the authenticator app on their phone.",
      ] },
      { t: "p", inl: ["Scan the code below with your phone camera and follow the steps on screen."] },
      { t: "qr", spot: "s10", payload: QR, caption: "Scan with your phone camera" },
      { t: "p", inl: [{ t: "spot", spot: "s11", text: "Accounts that are not re-registered by Thursday 10 December 17:00 will be locked and will need a visit to the Service Desk to be unlocked.", bold: true }] },
      { t: "p", inl: [{ t: "spot", spot: "s12", text: "This process cannot be completed on a hospital workstation." }] },
      { t: "p", inl: ["Reference: ", { t: "spot", spot: "s13", text: "ICT-SEC-2026-1182" }] },
      { t: "p", inl: ["With kind regards,"] },
      { t: "p", inl: [{ t: "spot", spot: "s14", text: "ICT Security Office", bold: true }, ", MedCore Regional Hospital"] },
      { t: "hr" },
      { t: "small", inl: [{ t: "spot", spot: "s15", text: "MedCore Regional Hospital, Amsterdam. This is an automated message; replies to this address are not monitored." }] },
      { t: "small", inl: [{ t: "spot", spot: "s16", text: "Questions? Call the ICT Service Desk on ext. 2200." }] },
    ],
    headerSpots: [
      { spot: "h1", header: "Return-Path", match: "security@medcorehealth-it.org" },
      { spot: "h2", header: "X-MS-Exchange-Organization-AuthAs", match: "Anonymous" },
      { spot: "h3", header: "Received", match: "mail.medcorehealth-it.org (203.0.113.60)" },
      { spot: "h4", header: "DKIM-Signature", match: "d=medcorehealth-it.org" },
    ],
    reportedBy: "r.bakker@medcorehealth.org via the Report button in the mail client, Tue 08/12/2026 08:05",
    rawHeaders: `Received: from AM8PR04MB7745.eurprd04.prod.outlook.com (::1) by
 DB9PR04MB8412.eurprd04.prod.outlook.com with HTTPS; Tue, 8 Dec 2026 06:31:06
 +0000
Received: from AS9PR06CA0412.eurprd06.prod.outlook.com (2603:10a6:20b:461::10)
 by AM8PR04MB7745.eurprd04.prod.outlook.com (2603:10a6:20b:24d::7) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.8293.22; Tue, 8 Dec
 2026 06:31:05 +0000
Received: from AM4PEPF00027A6C.eurprd04.prod.outlook.com
 (2603:10a6:20b:461:cafe::5b) by AS9PR06CA0412.outlook.office365.com
 (2603:10a6:20b:461::10) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.8293.22 via Frontend Transport; Tue,
 8 Dec 2026 06:31:05 +0000
Received: from mail.medcorehealth-it.org (203.0.113.60) by
 AM4PEPF00027A6C.mail.protection.outlook.com (10.167.16.90) with Microsoft
 SMTP Server (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id
 15.20.8293.22 via Frontend Transport; Tue, 8 Dec 2026 06:31:04 +0000
Received: from [10.0.0.4] (unknown [203.0.113.61])
	by mail.medcorehealth-it.org (Postfix) with ESMTPSA id 4dQ9Bz3VxPz1xKq
	for <r.bakker@medcorehealth.org>; Tue,  8 Dec 2026 07:31:02 +0100 (CET)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=medcorehealth-it.org;
	s=mail; t=1796711462;
	bh=Qm9vZ3l0a2pXb2tJb0xVd1NnN0hCd0R2c2Z0a2c9PQ==;
	h=From:To:Subject:Date:From;
	b=kP3vX8rT1mQ6wZ0sL4yN7cE2uB9aH5fD3gJ8iK1oR6tS0vW4xA7zC2nM5qE8pT1y
	 G4hK7jL0fN3aS6dF9gH2jZ5xC8vB1nM4qW7eR0tY3uI6oP9aS2dF5gH8jK1lZ4xC7
From: MedCore ICT Security <security@medcorehealth-it.org>
To: r.bakker@medcorehealth.org
Subject: Action required: re-register your authenticator before 10 December
Date: Tue, 8 Dec 2026 07:31:02 +0100
Message-ID: <20261208063102.4dQ9Bz3VxPz1xKq@mail.medcorehealth-it.org>
MIME-Version: 1.0
Content-Type: multipart/related;
	boundary="------------mc8Vq2Lr0Xa7Tz3Nk5Pw"
Return-Path: security@medcorehealth-it.org
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 06:31:05.2716
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 9c41e7a2-3b5d-4f06-2a77-08dd179b6e15
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: 768740b9-44ef-4d51-95aa-b8de0fb44774:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 AM4PEPF00027A6C:EE_|AM8PR04MB7745:EE_|DB9PR04MB8412:EE_
X-MS-Exchange-Organization-AuthSource:
 AM4PEPF00027A6C.eurprd04.prod.outlook.com
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: 9c41e7a2-3b5d-4f06-2a77-08dd179b6e15
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|82310400026|376014|61400799027;
X-Forefront-Antispam-Report:
 CIP:203.0.113.60;CTRY:DE;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mail.medcorehealth-it.org;PTR:mail.medcorehealth-it.org;CAT:NONE;SFS:(13230040)(82310400026)(376014)(61400799027);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 06:31:04.8803
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: 9c41e7a2-3b5d-4f06-2a77-08dd179b6e15
X-MS-Exchange-CrossTenant-Id: 768740b9-44ef-4d51-95aa-b8de0fb44774
X-MS-Exchange-CrossTenant-AuthSource:
 AM4PEPF00027A6C.eurprd04.prod.outlook.com
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: AM8PR04MB7745
X-MS-Exchange-Transport-EndToEndLatency: 00:00:03.9012457
X-MS-Exchange-Processed-By-BccFoldering: 15.20.8293.020
X-Microsoft-Antispam-Mailbox-Delivery:
 ucf:0;jmr:0;auth:0;dest:I;ENG:(910001)(944506478)(944626604)(920097)(930097)(3100021)(140003);`,
  },
  tools: {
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
          { method: "GET", url: QR, status: 302, note: "Location: /adfs/ls/?client-request-id=4f1d9a2e-...&username=r.bakker%40medcorehealth.org&wa=wsignin1.0" },
          { method: "GET", url: LANDING, status: 200, note: "text/html, 21.4 KB; Server: Microsoft-HTTPAPI/2.0; Set-Cookie: MSISSamlRequest (domain login.medcorehealth-it.org); the HTML references https://sts.medcorehealth.org/adfs/ls/ in 3 places" },
          { method: "GET", url: "https://login.medcorehealth-it.org/adfs/portal/css/style.css?id=D74D4D6E", status: 200, note: "text/css, 18.0 KB" },
          { method: "GET", url: "https://login.medcorehealth-it.org/adfs/portal/logo/logo.png?id=8C1F2B", status: 200, note: "image/png, 7.7 KB, MedCore logo" },
          { method: "GET", url: "https://login.medcorehealth-it.org/adfs/portal/illustration/illustration.png?id=5A0E3C", status: 200, note: "image/png, 142 KB" },
          { method: "GET", url: "https://login.medcorehealth-it.org/adfs/portal/script/onload.js", status: 200, note: "application/javascript, 4.9 KB" },
        ],
        formAction: "https://login.medcorehealth-it.org/adfs/ls/?client-request-id=4f1d9a2e-7c30-4b8e-9d51-a6e2f0c3b718&wa=wsignin1.0",
        screenshotNote:
          "QR payload opened with a mobile user agent (iPhone, Safari). Rendered an AD FS style page titled 'Sign In' with the MedCore logo and illustration; " +
          "the user name box holds r.bakker@medcorehealth.org and the password box is empty. All requests went to login.medcorehealth-it.org (203.0.113.62). Nothing was downloaded.",
      },
    ],
    domains: [
      {
        domain: "medcorehealth-it.org",
        registered: "2026-12-04",
        registrar: "PDR Ltd. d/b/a PublicDomainRegistry.com",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.hostvex-dns.net", "ns2.hostvex-dns.net"],
        mx: ["10 mail.medcorehealth-it.org"],
        spf: "v=spf1 ip4:203.0.113.60 -all",
        dmarc: "v=DMARC1; p=none",
        dkim: [{ selector: "mail", record: "v=DKIM1; h=sha256; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAx3Lq7Vb0Nw5Kz8Pj1Fh6Sd3YeAAB4c9KmT2rX8vQp1Lw6Hz0Ny4Gk7Jc2Ud5Fe9Ra3Ws8Tb1Ox6Ih0Pl4Zm7Kq2Vc5Bn8Xj1Dg4Ys6Ue3Wa9Lo0Rt2Mf5Hp8IDAQAB" }],
        a: ["203.0.113.60"],
        asn: "AS64516 (Hostvex GmbH, DE)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "suspicious", note: "Newly registered; resembles medcorehealth.org" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Newly registered domain"],
        firstSeen: "2026-12-05",
        cert: {
          issuer: "Let's Encrypt R11",
          subject: "CN=login.medcorehealth-it.org",
          san: ["login.medcorehealth-it.org", "medcorehealth-it.org"],
          notBefore: "2026-12-04T19:22:07Z",
          notAfter: "2027-03-04T19:22:06Z",
          ctFirstSeen: "2026-12-04",
        },
      },
      {
        domain: "medcorehealth.org",
        registered: "2003-05-20",
        registrar: "MarkMonitor Inc.",
        registrant: "MedCore Regional Hospital",
        nameServers: ["ns1-07.azure-dns.com", "ns2-07.azure-dns.net"],
        mx: ["0 medcorehealth-org.mail.protection.outlook.com"],
        spf: "v=spf1 include:spf.protection.outlook.com -all",
        dmarc: "v=DMARC1; p=reject; pct=100; rua=mailto:dmarc-reports@medcorehealth.org",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Health"],
      },
    ],
    ips: [
      {
        ip: "203.0.113.60",
        asn: "AS64516 (Hostvex GmbH)",
        country: "Germany",
        rdns: "mail.medcorehealth-it.org",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
      {
        ip: "203.0.113.62",
        asn: "AS64516 (Hostvex GmbH)",
        country: "Germany",
        rdns: "login.medcorehealth-it.org",
        reputation: [
          { engine: "Arclight", verdict: "suspicious", note: "Answers with AD FS response headers for a host that is not an AD FS farm of record" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
    ],
    messageTrace: {
      recipients: 212,
      delivered: 212,
      note:
        "Delivered to 212 mailboxes (members of the nursing staff distribution lists) between 07:31 and 07:44 local time. There is no click data: the only link is inside the QR image, " +
        "so scans happen on phones, off the hospital proxy. The AD FS sign-in log shows two MedCore accounts signing in from 203.0.113.62 at 07:52 and 08:10.",
    },
  },
  skills: ["QR codes in email (quishing)", "Look-alike domains that pass SPF, DKIM and DMARC", "WHOIS and certificate age", "Scoping when the click happens on a phone"],
};
