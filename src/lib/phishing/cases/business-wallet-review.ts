import type { PhishCase } from "../types";

const BTN = "https://go.paylio-notices.com/r/br26?ref=BR-2026-IE-40917&t=Yk3qN8vR2pXw";
const REVIEW = "https://www.paylio.money/business/review?ref=BR-2026-IE-40917&utm_source=notice&utm_medium=email";
const LOGIN = "https://www.paylio.money/login?next=%2Fbusiness%2Freview%3Fref%3DBR-2026-IE-40917";

export const case_: PhishCase = {
  id: "business-wallet-review",
  title: "Business account review message",
  channel: "email",
  level: "intermediate",
  org: { name: "Rathmoy Ceramics", sector: "Ceramics studio and online shop", country: "Ireland", size: "about 30 staff", mailPlatform: "Exchange Online (EU region)", domain: "rathmoy-ceramics.ie" },
  brief:
    "o.keaveny (Operations and Finance Lead) reported this message with the Report button at 10:12, which moved it to her Deleted Items. Rathmoy Ceramics takes the card payments of its online shop through a Paylio Business account that she manages. " +
    "Her note: 'I have never had mail from this address before. Is this really Paylio?' Decide what it is, mark what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Paylio Business",
    fromAddress: "business@paylio-notices.com",
    fromSpot: "s1",
    avatar: "paylio",
    to: "o.keaveny@rathmoy-ceramics.ie",
    date: "Tue 08/12/2026 09:47",
    dateSpot: "s3",
    subject: "Your Paylio Business annual review is due by 31 December",
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s20", text: "[External] This email came from outside Rathmoy Ceramics. Take care with links and attachments from senders you do not know." },
    ],
    theme: { page: "#f5f7f6", card: "#ffffff", text: "#1a1a1a", muted: "#6b6b6b", link: "#05704F", font: "sans", width: 600, border: true },
    body: [
      { t: "brandmark", spot: "s4", brand: "paylio", size: 26 },
      { t: "h", inl: [{ t: "spot", spot: "s5", text: "It's time for your annual business review" }] },
      { t: "p", inl: [{ t: "spot", spot: "s6", text: "Hello Orla," }] },
      { t: "p", inl: [
        "Once a year we ask every business account to confirm its details, as the rules for payment institutions require. For ",
        { t: "spot", spot: "s7", text: "Rathmoy Ceramics Ltd" },
        " this covers your registered address, the people who own or control the business and the bank account we pay out to.",
      ] },
      { t: "p", inl: [
        { t: "spot", spot: "s8", text: "Please complete the review by 31 December 2026.", bold: true }, " ",
        { t: "spot", spot: "s9", text: "If it isn't complete by then, payouts to your bank account will pause until it is." },
      ] },
      { t: "button", spot: "s10", text: "Start the review", href: BTN, color: "#05704F", shape: "pill" },
      { t: "p", inl: [{ t: "spot", spot: "s11", text: "You can also open the Paylio app, or sign in at paylio.money yourself, and choose Business > Annual review." }] },
      { t: "p", inl: ["Review reference: ", { t: "spot", spot: "s12", text: "BR-2026-IE-40917" }] },
      { t: "p", inl: ["Thanks,", " ", { t: "spot", spot: "s13", text: "Paylio Business Support" }] },
      { t: "hr" },
      { t: "footerlinks", links: [
        { spot: "s14", text: "Help", href: "https://www.paylio.money/help" },
        { spot: "s15", text: "Security Centre", href: "https://www.paylio.money/security" },
        { spot: "s16", text: "Privacy", href: "https://www.paylio.money/legal/privacy" },
      ] },
      { t: "small", inl: [{ t: "spot", spot: "s17", text: "Paylio will never ask you for your password or full card number by email." }] },
      { t: "small", inl: [{ t: "spot", spot: "s18", text: "You are receiving this service notice because you hold a Paylio Business account." }] },
      { t: "small", inl: [{ t: "spot", spot: "s19", text: "Paylio Payments Europe S.A., 7 rue Lumen, L-1350 Luxembourg." }] },
    ],
    headerSpots: [
      { spot: "h5", header: "Authentication-Results", match: "spf=pass (sender IP is 192.0.2.141)" },
      { spot: "h1", header: "From", match: "business@paylio-notices.com" },
      { spot: "h2", header: "Return-Path", match: "bounce-r7k2m9@em.paylio-notices.com" },
      { spot: "h3", header: "DKIM-Signature", match: "d=paylio-notices.com" },
      { spot: "h4", header: "Received", match: "mta-21.em.paylio.money (192.0.2.141)" },
    ],
    reportedBy: "o.keaveny@rathmoy-ceramics.ie via the Report button in Outlook (moved to Deleted Items), Tue 08/12/2026 10:12",
    rawHeaders: `Received: from DB9PR03MB7409.eurprd03.prod.outlook.com (::1) by
 DB8PR03MB6170.eurprd03.prod.outlook.com with HTTPS; Tue, 8 Dec 2026 09:47:14
 +0000
Received: from AS8PR03CA0117.eurprd03.prod.outlook.com (2603:10a6:20b:4f1::22)
 by DB9PR03MB7409.eurprd03.prod.outlook.com (2603:10a6:10:2c4::14) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10405.11; Tue, 8 Dec
 2026 09:47:14 +0000
Received: from AM3PEPF0000A79B.eurprd03.prod.outlook.com
 (2603:10a6:20b:4f1:cafe::5c) by AS8PR03CA0117.outlook.office365.com
 (2603:10a6:20b:4f1::22) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10405.11 via Frontend Transport; Tue,
 8 Dec 2026 09:47:13 +0000
Received: from mta-21.em.paylio.money (192.0.2.141) by
 AM3PEPF0000A79B.mail.protection.outlook.com (10.167.16.42) with Microsoft
 SMTP Server (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id
 15.20.10405.11 via Frontend Transport; Tue, 8 Dec 2026 09:47:13 +0000
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=paylio-notices.com;
	s=pn2026; t=1796723231; h=from:to:subject:date:message-id:mime-version:
	content-type:feedback-id; bh=GkQ88Y2PhLEPntnjQZ913SdZn00CufDPEbLuhLVAuKI=;
	b=eQuX7Z95v06BrDwcRLBmOr+mRAago/CylFoGWnInR/L/QXp7ed5PGPS+Mpnq
	 9jn83xllg8XG7r1DApeIFVZq+Iq5ryUdaCpKHxq8bU7WnYkdKMC0aKw6DL0hIjUHzh19W5RN
	 6LB82nGgvDYm8UmblcEb34gRa1GdJIg8Zaa/oxeZfhtHhVo7VwoGMi6ua8ORHVvp2wE6YSEG
	 OKe4x8PstvCtFkzJMmdBfzte+4g3RzKZFDL3lyZak9uuaDRyeuE0JJ9RYadqbVAAzXQ1JOMq
	 B44ZNGNGaR6PRziV+MXazkJjxmfXV9WsWSg7+9Eu9FmUWL6RbUmLiZyc7+0jGZ8dfQ==;
Received: from pl-notify-09.int.paylio.money (pl-notify-09.int.paylio.money [10.62.4.9])
	by mta-21.em.paylio.money (Postfix) with ESMTP id 4jkDdq1LM9z3mKp
	for <o.keaveny@rathmoy-ceramics.ie>; Tue,  8 Dec 2026 09:47:11 +0000 (UTC)
From: Paylio Business <business@paylio-notices.com>
To: o.keaveny@rathmoy-ceramics.ie
Subject: Your Paylio Business annual review is due by 31 December
Date: Tue, 08 Dec 2026 09:47:11 +0000
Message-ID: <4jkDdq1LM9z3mKp@mta-21.em.paylio.money>
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="--=_pl_8e1c47a90b"
Feedback-ID: business.annual_review:paylio:pl
Return-Path: <bounce-r7k2m9@em.paylio-notices.com>
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 09:47:13.4127
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 67545f0b-c317-44d4-ad4c-08df55103c55
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: 42cc8d10-3b48-4fc5-8fbb-724c47a2b6a5:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 AM3PEPF0000A79B:EE_|DB9PR03MB7409:EE_|DB8PR03MB6170:EE_
X-MS-Exchange-Organization-AuthSource:
 AM3PEPF0000A79B.eurprd03.prod.outlook.com
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: 67545f0b-c317-44d4-ad4c-08df55103c55
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|376014|82310400026|1800799024;
X-Forefront-Antispam-Report:
 CIP:192.0.2.141;CTRY:LU;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mta-21.em.paylio.money;PTR:mta-21.em.paylio.money;CAT:NONE;SFS:(13230040)(376014)(82310400026)(1800799024);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 09:47:13.1906
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: 67545f0b-c317-44d4-ad4c-08df55103c55
X-MS-Exchange-CrossTenant-Id: 42cc8d10-3b48-4fc5-8fbb-724c47a2b6a5
X-MS-Exchange-CrossTenant-AuthSource:
 AM3PEPF0000A79B.eurprd03.prod.outlook.com
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: DB9PR03MB7409
X-MS-Exchange-Transport-EndToEndLatency: 00:00:01.2214093
X-MS-Exchange-Processed-By-BccFoldering: 15.20.10405.011`,
    gateway: {
      mxHop: "AM3PEPF0000A79B.mail.protection.outlook.com",
      stamp: `Authentication-Results: spf=pass (sender IP is 192.0.2.141)
 smtp.mailfrom=em.paylio-notices.com; dkim=pass (signature was verified)
 header.d=paylio-notices.com;dmarc=pass action=none
 header.from=paylio-notices.com;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of em.paylio-notices.com
 designates 192.0.2.141 as permitted sender) receiver=protection.outlook.com;
 client-ip=192.0.2.141; helo=mta-21.em.paylio.money; pr=C`,
    },
  },
  tools: {
    // Wave O (R9 playtest): the staff directory, reporter first.
    people: [
      { user: "o.keaveny", role: "Operations and finance lead, manages the Paylio Business account (reported the message)" },
    ],
    urls: [
      {
        url: BTN,
        redirects: [
          { url: BTN, status: 302 },
          { url: REVIEW, status: 302 },
          { url: LOGIN, status: 200 },
        ],
        finalUrl: LOGIN,
        finalTitle: "Log in to your Paylio account",
        httpRequests: [
          { method: "GET", url: BTN, status: 302, note: "Location: https://www.paylio.money/business/review?ref=BR-2026-IE-40917&utm_source=notice&utm_medium=email; Server: pl-edge" },
          { method: "GET", url: REVIEW, status: 302, note: "No session cookie; Location: /login?next=%2Fbusiness%2Freview%3Fref%3DBR-2026-IE-40917" },
          { method: "GET", url: LOGIN, status: 200, note: "text/html, 31 KB" },
          { method: "GET", url: "https://static.paylio.money/web/login.8c21f0.js", status: 200, note: "application/javascript, 188 KB" },
        ],
        formAction: "https://www.paylio.money/api/auth/login",
        screenshotNote: "The Paylio login page on www.paylio.money: email box, 'Next' pill button, passkey option. After the first redirect every request goes to paylio.money hosts.",
      },
      {
        url: "https://www.paylio.money/help",
        finalUrl: "https://www.paylio.money/help",
        finalTitle: "Paylio Help",
        httpRequests: [
          { method: "GET", url: "https://www.paylio.money/help", status: 200, note: "text/html, 52 KB; Strict-Transport-Security: max-age=31536000" },
          { method: "GET", url: "https://static.paylio.money/web/help.2d71aa.js", status: 200, note: "application/javascript, 96 KB" },
        ],
        screenshotNote: "Paylio Help on the green-and-white site layout: 'Payments', 'Account limits', 'Report a problem'. A banner reads 'Got a message about your account? Open the Paylio app or type paylio.money yourself and look under Activity.'",
      },
      {
        url: "https://www.paylio.money/security",
        redirects: [
          { url: "https://www.paylio.money/security", status: 301 },
          { url: "https://www.paylio.money/security-centre", status: 200 },
        ],
        finalUrl: "https://www.paylio.money/security-centre",
        finalTitle: "Security Centre | Paylio",
        httpRequests: [
          { method: "GET", url: "https://www.paylio.money/security", status: 301, note: "Location: https://www.paylio.money/security-centre" },
          { method: "GET", url: "https://www.paylio.money/security-centre", status: 200, note: "text/html, 46 KB" },
        ],
        screenshotNote: "The Paylio Security Centre with an article 'Recognise messages that pretend to be from us' and a forward address for mail customers want checked.",
      },
      {
        url: "https://www.paylio.money/legal/privacy",
        finalUrl: "https://www.paylio.money/legal/privacy",
        finalTitle: "Privacy Statement | Paylio",
        httpRequests: [
          { method: "GET", url: "https://www.paylio.money/legal/privacy", status: 200, note: "text/html, 104 KB" },
        ],
        screenshotNote: "The Paylio Payments Europe S.A. privacy statement, Luxembourg address in the header. No form.",
      },
    ],
    domains: [
      {
        domain: "paylio-notices.com",
        registered: "2026-11-17",
        registrar: "MarkMonitor Inc.",
        registrant: "Paylio Payments Europe S.A.",
        nameServers: ["ns1.paylio.money", "ns2.paylio.money", "ns3.paylio.money"],
        mx: ["10 mx1.paylio.money", "20 mx2.paylio.money"],
        spf: "v=spf1 include:em.paylio.money -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@paylio.money",
        dkim: [{ selector: "pn2026", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAnCmg2o3bzYK1PSVU/BO1WjE+SyVGLnO+GspGRTWQ4RMuSHlv4tfh45XBd3FfFg8DEvPqOciGLrjnm3ajF1cOBrd0ldnkk+p+/WtFAl6wH36bOn4NDHcOq4S1Sl8LoBz0aj6/4J4JNbczXpjTOBdKBhoF/xnBxJ12nA/SsWfsJwNN+jJD0zmM7xIpycF2xuXpV0yc1DE3IRy1UbylxuLSlU23O+bsmmGwYliHZAW6S5MN46nr+IdRUN6OJxhPeXXE2Q9G58oXUbBIgRIn5TK5vXKdoWAOap1tD7vyaWqY3lGrPjuNSMHFx3EQ/QdqKa6s59bCNAdGja+aNNxXPuYuywIDAQAB" }],
        a: ["192.0.2.215"],
        asn: "AS64626 (Paylio Payments Europe S.A., LU)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "suspicious", note: "Registered 2026-11-17" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Finance"],
        firstSeen: "2026-11-24",
        cert: {
          issuer: "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
          subject: "CN=paylio-notices.com, O=Paylio Payments Europe S.A., C=LU",
          san: ["paylio-notices.com", "*.paylio-notices.com"],
          notBefore: "2026-11-18",
          notAfter: "2027-06-05",
          ctFirstSeen: "2026-11-18",
        },
      },
      {
        domain: "em.paylio-notices.com",
        mx: ["10 mta-20.em.paylio.money", "10 mta-21.em.paylio.money"],
        spf: "v=spf1 include:em.paylio.money -all",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Transactional email"],
      },
      {
        domain: "em.paylio.money",
        mx: ["10 mta-20.em.paylio.money", "10 mta-21.em.paylio.money"],
        spf: "v=spf1 ip4:192.0.2.136/29 -all",
        a: ["192.0.2.141"],
        asn: "AS64626 (Paylio Payments Europe S.A., LU)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Finance", "Transactional email"],
      },
      {
        domain: "www.paylio.money",
        nameServers: ["ns1.paylio.money", "ns2.paylio.money", "ns3.paylio.money"],
        a: ["192.0.2.130"],
        asn: "AS64626 (Paylio Payments Europe S.A., LU)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Finance", "Online payments"],
        cert: {
          issuer: "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
          subject: "CN=*.paylio.money, O=Paylio Payments Europe S.A., C=LU",
          san: ["*.paylio.money", "paylio.money"],
          notBefore: "2026-11-03",
          notAfter: "2027-05-21",
          ctFirstSeen: "2026-11-03",
        },
      },
    ],
    ips: [
      {
        ip: "192.0.2.141",
        asn: "AS64626 (Paylio Payments Europe S.A.)",
        country: "Luxembourg",
        rdns: "mta-21.em.paylio.money",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
      {
        ip: "192.0.2.215",
        asn: "AS64626 (Paylio Payments Europe S.A.)",
        country: "Luxembourg",
        rdns: "go.paylio-notices.com",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
    ],
    messageTrace: { recipients: 1, delivered: 1 },
    mailboxSearch: {
      tz: "GMT (UTC+0)",
      rows: [
        { spot: "e1", time: "2026-12-08 09:47:13", recipient: "o.keaveny@rathmoy-ceramics.ie", sender: "business@paylio-notices.com", subject: "Your Paylio Business annual review is due by 31 December", status: "Delivered (Inbox); reported 10:12, moved to Deleted Items", messageId: "<4jkDdq1LM9z3mKp@mta-21.em.paylio.money>" },
        { spot: "e2", time: "2026-12-01 06:02:10", recipient: "o.keaveny@rathmoy-ceramics.ie", sender: "service@paylio.money", subject: "Your November business wallet statement", status: "Delivered (Inbox)", messageId: "<4dJ3Sk5yHqz1vNc@mta-22.em.paylio.money>" },
        { spot: "e3", time: "2026-11-24 10:05:44", recipient: "o.keaveny@rathmoy-ceramics.ie", sender: "business@paylio-notices.com", subject: "Changes to the Paylio Business terms from 1 February 2027", status: "Delivered (Inbox)", messageId: "<4dDw7c0LmPz8qRf@mta-20.em.paylio.money>" },
        { spot: "e4", time: "2026-11-02 06:01:37", recipient: "o.keaveny@rathmoy-ceramics.ie", sender: "service@paylio.money", subject: "Your October business wallet statement", status: "Delivered (Inbox)", messageId: "<4cZp2Lw9Tkz5mRb@mta-21.em.paylio.money>" },
      ],
    },
    businessRecords: [
      {
        spot: "e5",
        system: "Finance register (Rathmoy Ceramics, payment providers)",
        title: "Paylio Business account",
        fields: [
          { k: "Account", v: "Paylio Business, Rathmoy Ceramics Ltd" },
          { k: "Account owner", v: "o.keaveny@rathmoy-ceramics.ie" },
          { k: "Opened", v: "2024-02-12" },
          { k: "Used for", v: "Card payments of the online shop; weekly payouts to the company's current account (EUR)" },
          { k: "Last payout", v: "2026-12-07, EUR 3,412.60" },
        ],
      },
    ],
  },
};
