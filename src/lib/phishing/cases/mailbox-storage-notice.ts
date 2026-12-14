import type { PhishCase } from "../types";

const HOST = "https://portal.fenmarrow-itdesk.com";
const LINK = `${HOST}/mailbox/storage?u=r.ashworth%40fenmarrow-water.co.uk`;
const SIGNIN = `${HOST}/mailbox/signin?u=r.ashworth%40fenmarrow-water.co.uk`;

export const case_: PhishCase = {
  id: "mailbox-storage-notice",
  title: "Mailbox storage notice",
  channel: "email",
  level: "beginner",
  org: { name: "Fenmarrow Water", sector: "Water utility", country: "United Kingdom", size: "about 1,400 staff", mailPlatform: "Exchange Online (UK region)", domain: "fenmarrow-water.co.uk" },
  brief:
    "r.ashworth (Finance Analyst) used the Report button in her mail client at 07:12 on a message about her mailbox storage. " +
    "Work the report: decide what it is, mark what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Fenmarrow IT Service Desk",
    fromAddress: "it-servicedesk@fenmarrow-itdesk.com",
    fromSpot: "s1",
    to: "r.ashworth@fenmarrow-water.co.uk",
    date: "Tue 08/12/2026 06:47",
    dateSpot: "s3",
    subject: "Your mailbox is almost full",
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "CAUTION: This email came from outside Fenmarrow Water. Do not click links or open attachments unless you recognise the sender and know the content is safe." },
      { spot: "s5", text: "You don't often get email from it-servicedesk@fenmarrow-itdesk.com. Learn why this is important" },
    ],
    theme: { page: "#f3f5f8", card: "#ffffff", text: "#1f2937", muted: "#6b7280", link: "#1e40af", font: "system", width: 600, border: true },
    body: [
      { t: "logo", spot: "s6", brand: "Fenmarrow Water", color: "#1e40af", sub: "IT Service Desk" },
      { t: "hero", spot: "s18", bg: "#1e40af", color: "#ffffff", inl: ["Mailbox storage"], sub: ["IT Service Desk notification"] },
      { t: "p", inl: [{ t: "spot", spot: "s7", text: "Hello Rachel," }] },
      { t: "p", inl: [
        "Your mailbox ", { t: "b", text: "r.ashworth@fenmarrow-water.co.uk" }, " is using ",
        { t: "spot", spot: "s8", text: "49.8 GB of its 50 GB limit" },
        ". ",
        { t: "spot", spot: "s10", text: "When it is full, new messages to you will be returned to their senders." },
      ] },
      { t: "p", inl: [
        "You can move older mail to your online archive and raise the limit yourself on the storage page. ",
        { t: "spot", spot: "s9", text: "Please do this by Thursday 10 December", bold: true },
        " so that the change is in place before the holiday change freeze.",
      ] },
      { t: "p", inl: [
        "Storage page: ",
        { t: "link", spot: "s11", text: `${HOST}/mailbox/storage`, href: LINK },
      ] },
      { t: "button", spot: "s12", text: "Manage mailbox storage", href: LINK, color: "#1e40af", shape: "rect" },
      { t: "p", inl: [{ t: "spot", spot: "s13", text: "If you have already archived older mail this week, you can ignore this message." }] },
      { t: "p", inl: [{ t: "spot", spot: "s19", text: "Thank you," }, " ", { t: "spot", spot: "s14", text: "Fenmarrow IT Service Desk", bold: true }] },
      { t: "hr" },
      { t: "small", inl: [{ t: "spot", spot: "s15", text: "IT Service Desk | ext. 2250 | Monday to Friday 07:00 to 19:00" }] },
      { t: "small", inl: [{ t: "spot", spot: "s20", text: "Ticket reference: INC0048213" }] },
      { t: "small", inl: [{ t: "spot", spot: "s16", text: "Fenmarrow Water Ltd. | Information Technology | Peterborough" }] },
      { t: "small", inl: [{ t: "spot", spot: "s17", text: "This is an automated message. Replies to this address are not monitored." }] },
    ],
    headerSpots: [
      { spot: "h6", header: "Authentication-Results", match: "spf=pass (sender IP is 203.0.113.41)" },
      { spot: "h1", header: "Return-Path", match: "it-servicedesk@fenmarrow-itdesk.com" },
      { spot: "h2", header: "X-MS-Exchange-Organization-AuthAs", match: "Anonymous" },
      { spot: "h3", header: "X-Mailer", match: "PHPMailer 6.9.1" },
      { spot: "h4", header: "Received", match: "mail.fenmarrow-itdesk.com (203.0.113.41)" },
      { spot: "h5", header: "X-Forefront-Antispam-Report", match: "SFV:NSPM" },
    ],
    reportedBy: "r.ashworth@fenmarrow-water.co.uk via the Report button, Tue 08/12/2026 07:12",
    rawHeaders: `Received: from LO4P265MB6331.GBRP265.PROD.OUTLOOK.COM (::1) by
 CWLP265MB5129.GBRP265.PROD.OUTLOOK.COM with HTTPS; Tue, 8 Dec 2026 06:47:21
 +0000
Received: from LO2P265CA0418.GBRP265.PROD.OUTLOOK.COM (2603:10a6:600:1a0::22)
 by LO4P265MB6331.GBRP265.PROD.OUTLOOK.COM (2603:10a6:600:2a7::9) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10409.23; Tue, 8 Dec
 2026 06:47:20 +0000
Received: from LO1PEPF000027B4.GBRP265.PROD.OUTLOOK.COM
 (2603:10a6:600:1a0:cafe::6e) by LO2P265CA0418.outlook.office365.com
 (2603:10a6:600:1a0::22) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10409.23 via Frontend Transport; Tue,
 8 Dec 2026 06:47:20 +0000
Received: from mail.fenmarrow-itdesk.com (203.0.113.41) by
 LO1PEPF000027B4.mail.protection.outlook.com (10.167.242.36) with Microsoft
 SMTP Server (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id
 15.20.10409.23 via Frontend Transport; Tue, 8 Dec 2026 06:47:19 +0000
Received: from localhost (localhost [127.0.0.1])
	by mail.fenmarrow-itdesk.com (Postfix) with ESMTPSA id 4jk8fF56PHz9sWx
	for <r.ashworth@fenmarrow-water.co.uk>; Tue,  8 Dec 2026 06:47:17 +0000 (UTC)
Date: Tue, 8 Dec 2026 06:47:17 +0000
To: r.ashworth@fenmarrow-water.co.uk
From: "Fenmarrow IT Service Desk" <it-servicedesk@fenmarrow-itdesk.com>
Subject: Your mailbox is almost full
Message-ID: <q7Xv2LmB9tRk4WzN0cHs8YpE3uJf6aDg1nKoVi5bQ@mail.fenmarrow-itdesk.com>
X-Mailer: PHPMailer 6.9.1 (https://github.com/PHPMailer/PHPMailer)
MIME-Version: 1.0
Content-Type: multipart/alternative;
	boundary="b1=_q7Xv2LmB9tRk4WzN0cHs8YpE3uJf6aDg1nKoVi5bQ"
Return-Path: <it-servicedesk@fenmarrow-itdesk.com>
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 06:47:20.1184
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 5f0c2b7e-91d4-4a3e-6c18-08df54f71a9c
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: cfb53888-97c5-4db5-948d-090231f8830c:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 LO1PEPF000027B4:EE_|LO4P265MB6331:EE_|CWLP265MB5129:EE_
X-MS-Exchange-Organization-AuthSource:
 LO1PEPF000027B4.GBRP265.PROD.OUTLOOK.COM
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: 5f0c2b7e-91d4-4a3e-6c18-08df54f71a9c
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|82310400026|376014|61400799027;
X-Forefront-Antispam-Report:
 CIP:203.0.113.41;CTRY:NL;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mail.fenmarrow-itdesk.com;PTR:mail.fenmarrow-itdesk.com;CAT:NONE;SFS:(13230040)(82310400026)(376014)(61400799027);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 06:47:19.8832
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: 5f0c2b7e-91d4-4a3e-6c18-08df54f71a9c
X-MS-Exchange-CrossTenant-Id: cfb53888-97c5-4db5-948d-090231f8830c
X-MS-Exchange-CrossTenant-AuthSource:
 LO1PEPF000027B4.GBRP265.PROD.OUTLOOK.COM
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: LO4P265MB6331
X-MS-Exchange-Transport-EndToEndLatency: 00:00:02.1047316
X-MS-Exchange-Processed-By-BccFoldering: 15.20.10409.023
X-Microsoft-Antispam-Mailbox-Delivery:
 ucf:0;jmr:0;auth:0;dest:I;ENG:(910001)(944506478)(944626604)(920097)(930097)(3100021)(140003);`,
    gateway: {
      mxHop: "LO1PEPF000027B4.mail.protection.outlook.com",
      stamp: `Authentication-Results: spf=pass (sender IP is 203.0.113.41)
 smtp.mailfrom=fenmarrow-itdesk.com; dkim=none (message not signed)
 header.d=none;dmarc=bestguesspass action=none
 header.from=fenmarrow-itdesk.com;compauth=pass reason=109
Received-SPF: Pass (protection.outlook.com: domain of fenmarrow-itdesk.com
 designates 203.0.113.41 as permitted sender) receiver=protection.outlook.com;
 client-ip=203.0.113.41; helo=mail.fenmarrow-itdesk.com; pr=C`,
    },
  },
  tools: {
    people: [
      { user: "r.ashworth", role: "Finance analyst (reported the message)" },
      { user: "d.mensah", role: "Network control engineer" },
      { user: "k.oyelaran", role: "Water quality scientist" },
      { user: "p.whitcombe", role: "Customer billing officer" },
    ],
    urls: [
      {
        url: LINK,
        redirects: [
          { url: LINK, status: 302 },
          { url: SIGNIN, status: 200 },
        ],
        finalUrl: SIGNIN,
        finalTitle: "Sign in | Fenmarrow Water",
        httpRequests: [
          { method: "GET", url: LINK, status: 302, note: "Location: /mailbox/signin?u=r.ashworth%40fenmarrow-water.co.uk" },
          { method: "GET", url: SIGNIN, status: 200, note: "text/html, 6.1 KB, Server: Apache/2.4.58 (Ubuntu), X-Powered-By: PHP/8.1.2" },
          { method: "GET", url: `${HOST}/mailbox/assets/fw-logo.png`, status: 200, note: "image/png, 9.4 KB" },
          { method: "GET", url: `${HOST}/mailbox/assets/style.css`, status: 200, note: "text/css, 3.2 KB" },
        ],
        formAction: `${HOST}/mailbox/auth.php`,
        screenshotNote:
          "A white sign-in card with a blue Fenmarrow logo image and the heading 'Sign in to Fenmarrow Water'. The email box holds r.ashworth@fenmarrow-water.co.uk (taken from the u= parameter); " +
          "the password box is empty; the form posts to portal.fenmarrow-itdesk.com/mailbox/auth.php. Requests: 4, all to portal.fenmarrow-itdesk.com. Downloads: none.",
      },
    ],
    domains: [
      {
        domain: "fenmarrow-itdesk.com",
        registered: "2026-12-05",
        registrar: "NameSilo, LLC",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.dnsowl.com", "ns2.dnsowl.com", "ns3.dnsowl.com"],
        mx: ["10 mail.fenmarrow-itdesk.com"],
        spf: "v=spf1 ip4:203.0.113.41 -all",
        a: ["203.0.113.41"],
        asn: "AS64512 (Veloxa Hosting B.V., NL)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Information technology"],
        firstSeen: "2026-12-06",
        cert: {
          issuer: "Let's Encrypt YR1",
          subject: "CN=fenmarrow-itdesk.com",
          san: ["fenmarrow-itdesk.com", "portal.fenmarrow-itdesk.com", "mail.fenmarrow-itdesk.com"],
          notBefore: "2026-12-06T10:22:41Z",
          notAfter: "2027-03-06T10:22:40Z",
          ctFirstSeen: "2026-12-06",
        },
      },
      {
        domain: "portal.fenmarrow-itdesk.com",
        a: ["203.0.113.42"],
        asn: "AS64512 (Veloxa Hosting B.V., NL)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Information technology"],
        firstSeen: "2026-12-07",
      },
      {
        domain: "fenmarrow-servicedesk.co.uk",
        registered: "2021-03-29",
        registrar: "Brackenmoor IT Services Ltd [Tag = BRACKENMOOR]",
        registrant: "Brackenmoor IT Services Ltd",
        nameServers: ["ns1.brackenmoor-it.co.uk", "ns2.brackenmoor-it.co.uk"],
        mx: ["10 mx.brackenmoor-it.co.uk"],
        spf: "v=spf1 ip4:198.51.100.224/28 -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@brackenmoor-it.co.uk",
        a: ["198.51.100.227"],
        asn: "AS64826 (Brackenmoor IT Services Ltd, GB)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Information technology"],
      },
      {
        domain: "fenmarrow-water.co.uk",
        registered: "2001-06-19",
        a: ["198.51.100.251"],
        asn: "AS64812 (Thornwick Hosting Ltd, GB)",
        registrar: "Nominet UK registrar member",
        registrant: "Fenmarrow Water Ltd.",
        nameServers: ["ns1-07.azure-dns.com", "ns2-07.azure-dns.net", "ns3-07.azure-dns.org", "ns4-07.azure-dns.info"],
        mx: ["0 fenmarrow-water-co-uk.mail.protection.outlook.com"],
        spf: "v=spf1 include:spf.protection.outlook.com -all",
        dmarc: "v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc-reports@fenmarrow-water.co.uk",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Utilities"],
      },
    ],
    ips: [
      {
        ip: "203.0.113.41",
        asn: "AS64512 (Veloxa Hosting B.V.)",
        country: "Netherlands",
        rdns: "mail.fenmarrow-itdesk.com",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "suspicious", note: "Mail to 61 receiving domains on 2026-12-08" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
      {
        ip: "203.0.113.42",
        asn: "AS64512 (Veloxa Hosting B.V.)",
        country: "Netherlands",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated", note: "Hosts five domains registered in December 2026" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
    ],
    messageTrace: { recipients: 46, delivered: 46 },
    // Wave Q (Tal 2026-12-14): the real desk is outsourced and mails from outside, so the banner and an outside domain are normal here.
    businessRecords: [
      {
        system: "Supplier register (Procurement)",
        title: "SUP-0217: Brackenmoor IT Services Ltd",
        fields: [
          { k: "Service", v: "IT Service Desk and end-user support for all Fenmarrow Water staff, since April 2021" },
          { k: "Mail to staff", v: "Sent from servicedesk@fenmarrow-servicedesk.co.uk, a domain Brackenmoor registered and runs for us; it arrives from outside, so it carries the CAUTION banner" },
          { k: "Self-service portal", v: "https://portal.fenmarrow-servicedesk.co.uk (staff sign in with their Fenmarrow Water account)" },
          { k: "Ticket numbers", v: "INC followed by seven digits" },
          { k: "Contract end", v: "2027-03-31" },
        ],
      },
      {
        system: "IT Service Desk knowledge article (intranet)",
        title: "KB-1024: Mailbox full",
        fields: [
          { k: "What you see", v: "Outlook shows a 'mailbox almost full' notice at 49 GB; Exchange sends its own quota warning from the Microsoft Outlook system sender inside our tenant" },
          { k: "What to do", v: "Turn on the online archive in Outlook (File, Tools, Mailbox Cleanup), or raise a 'Mailbox size' ticket in the self-service portal and the desk raises the quota for you" },
          { k: "Last update", v: "2026-06-15" },
        ],
      },
    ],
    mailboxSearch: {
      tz: "GMT (UTC+0)",
      total: 46,
      rows: [
        { spot: "e1", time: "2026-12-08 06:47:19", recipient: "r.ashworth@fenmarrow-water.co.uk", sender: "it-servicedesk@fenmarrow-itdesk.com", subject: "Your mailbox is almost full", status: "Delivered", messageId: "<q7Xv2LmB9tRk4WzN0cHs8YpE3uJf6aDg1nKoVi5bQ@mail.fenmarrow-itdesk.com>" },
        { spot: "e2", time: "2026-12-08 06:47:21", recipient: "d.mensah@fenmarrow-water.co.uk", sender: "it-servicedesk@fenmarrow-itdesk.com", subject: "Your mailbox is almost full", status: "Delivered", messageId: "<Zr4kWb8NnT1qXe6Lc0VyH3sDm9GpJu2fAo7iRt5EkY@mail.fenmarrow-itdesk.com>" },
        { spot: "e3", time: "2026-12-08 06:47:24", recipient: "k.oyelaran@fenmarrow-water.co.uk", sender: "it-servicedesk@fenmarrow-itdesk.com", subject: "Your mailbox is almost full", status: "Delivered", messageId: "<Hc6Qv1aYt9KxP3oWm7JdS0bLz5Ue2nFg8RkNi4TrBw@mail.fenmarrow-itdesk.com>" },
        { time: "2026-12-08 06:48:02", recipient: "p.whitcombe@fenmarrow-water.co.uk", sender: "it-servicedesk@fenmarrow-itdesk.com", subject: "Your mailbox is almost full", status: "Delivered", messageId: "<Ty3Mf8LwQ0jVs5Xb2KoHe9RnD6cPa1Gu4ZiEk7NqCm@mail.fenmarrow-itdesk.com>" },
        { time: "2026-12-08 06:49:37", recipient: "servicedesk@fenmarrow-water.co.uk", sender: "it-servicedesk@fenmarrow-itdesk.com", subject: "Your mailbox is almost full", status: "Delivered", messageId: "<Bn5Rd0XkE7wJq2YtL9cFa4HsV1mUo6Pg3ZiTe8KyWj@mail.fenmarrow-itdesk.com>" },
        { spot: "e4", time: "2026-12-07 16:02:11", recipient: "r.ashworth@fenmarrow-water.co.uk", sender: "servicedesk@fenmarrow-servicedesk.co.uk", subject: "INC0048126 resolved: printer on floor 2", status: "Delivered", messageId: "<INC0048126.4f2a91c07e@notify.fenmarrow-servicedesk.co.uk>" },
      ],
    },
    proxyTz: "GMT (UTC+0)",
    proxyLogs: [
      { spot: "e5", time: "2026-12-08 06:58:40", user: "d.mensah", host: "FW-LT-0412", clientIp: "10.14.4.12", method: "GET", url: LINK.replace("r.ashworth", "d.mensah"), status: 302, location: "/mailbox/signin?u=d.mensah%40fenmarrow-water.co.uk", bytes: 408, action: "allowed", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0", category: "Information Technology" },
      { time: "2026-12-08 06:58:41", user: "d.mensah", host: "FW-LT-0412", clientIp: "10.14.4.12", method: "GET", url: SIGNIN.replace("r.ashworth", "d.mensah"), status: 200, bytes: 6239, action: "allowed", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0", category: "Information Technology" },
      { spot: "e6", time: "2026-12-08 07:03:15", user: "k.oyelaran", host: "FW-LT-0388", clientIp: "10.14.3.88", method: "GET", url: LINK.replace("r.ashworth", "k.oyelaran"), status: 302, location: "/mailbox/signin?u=k.oyelaran%40fenmarrow-water.co.uk", bytes: 412, action: "allowed", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0", category: "Information Technology" },
      { time: "2026-12-08 07:03:16", user: "k.oyelaran", host: "FW-LT-0388", clientIp: "10.14.3.88", method: "GET", url: SIGNIN.replace("r.ashworth", "k.oyelaran"), status: 200, bytes: 6251, action: "allowed", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0", category: "Information Technology" },
      { spot: "e7", time: "2026-12-08 07:09:52", user: "r.ashworth", host: "FW-LT-0517", clientIp: "10.14.5.17", method: "GET", url: LINK, status: 302, location: "/mailbox/signin?u=r.ashworth%40fenmarrow-water.co.uk", bytes: 413, action: "allowed", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0", category: "Information Technology" },
      { time: "2026-12-08 07:09:53", user: "r.ashworth", host: "FW-LT-0517", clientIp: "10.14.5.17", method: "GET", url: SIGNIN, status: 200, bytes: 6246, action: "allowed", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0", category: "Information Technology" },
      { time: "2026-12-08 07:10:30", user: "r.ashworth", host: "FW-LT-0517", clientIp: "10.14.5.17", method: "GET", url: "https://intranet.fenmarrow-water.co.uk/it/service-desk", status: 200, bytes: 48113, action: "allowed", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0", category: "Business" },
    ],
  },
};
