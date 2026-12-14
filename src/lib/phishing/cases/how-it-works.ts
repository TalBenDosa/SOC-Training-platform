import type { PhishCase } from "../types";

/**
 * The practice case (tutorial.ts): used by the guided tour, the "How it works" menu and the demo
 * film. Never listed, never scored. It also sets how a Tripsela mail looks (teal header bar
 * and hero, orange pill button, two muted footer links): the kit below copies that look.
 */
const LINK = "https://tripsella-booking.com/r/TS44710938?e=h.kestley%40quaystead-events.co.uk";
const SIGNIN = "https://tripsella-booking.com/account/signin?ref=TS-4471-0938&e=h.kestley%40quaystead-events.co.uk";
const HELP = "https://help.tripsela.com/";
const NOTIFY = "https://www.tripsela.com/account/notifications";
const NOTIFY_SIGNIN = "https://www.tripsela.com/signin?next=%2Faccount%2Fnotifications";
const SUBJECT = "Action required: confirm your reservation within 12 hours";

export const case_: PhishCase = {
  id: "how-it-works",
  title: "Hotel booking message",
  channel: "email",
  level: "beginner",
  org: { name: "Quaystead Events", sector: "Corporate events and conference organiser", country: "United Kingdom", size: "about 120 staff", mailPlatform: "Exchange Online (UK region)", domain: "quaystead-events.co.uk" },
  brief:
    "h.kestley (Travel and Events Coordinator) pressed the Report button in her mail client at 09:18 on a message about a hotel booking. " +
    "Investigate the message, mark what supports your decision and pick the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Tripsella",
    fromAddress: "reservations@tripsella-booking.com",
    fromSpot: "s1",
    to: "h.kestley@quaystead-events.co.uk",
    date: "Tue 08/12/2026 06:52",
    dateSpot: "s3",
    subject: SUBJECT,
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "Notice: sent from outside Quaystead Events. Pause and confirm the sender address before you follow a link or download a file." },
    ],
    theme: { page: "#EAF4F6", card: "#FFFFFF", text: "#12313A", muted: "#5E7881", link: "#0E7490", font: "sans", width: 580, headerBar: "#0E7490" },
    body: [
      { t: "brandmark", spot: "s5", brand: "tripsela", text: "Tripsella", size: 26, align: "left" },
      { t: "hero", spot: "s6", bg: "#0E7490", color: "#FFFFFF", align: "left", inl: ["Your reservation is on hold"], sub: ["Booking TS-4471-0938 | Check-in Mon 14 Dec"] },
      { t: "p", inl: [{ t: "spot", spot: "s7", text: "Dear Guest," }] },
      { t: "p", inl: ["The payment card linked to your upcoming stay could not be verified, so the property has placed your reservation on hold."] },
      { t: "p", inl: [
        { t: "spot", spot: "s8", text: "Please confirm your booking within 12 hours", bold: true },
        ", otherwise ",
        { t: "spot", spot: "s9", text: "the room will be released and your deposit will not be refunded" },
        ".",
      ] },
      { t: "button", spot: "s10", text: "Confirm my booking", href: LINK, color: "#FB923C", textColor: "#2A1606", shape: "pill" },
      { t: "p", inl: [
        "You can also open ",
        { t: "link", spot: "s11", text: "www.tripsela.com/trips", href: LINK },
        " and sign in to review your trip.",
      ] },
      { t: "p", inl: [{ t: "spot", spot: "s12", text: "Safe travels, the Tripsela Reservations Team" }] },
      { t: "hr" },
      { t: "footerlinks", links: [
        { spot: "s13", text: "Help Centre", href: HELP },
        { spot: "s14", text: "Manage notifications", href: NOTIFY },
      ] },
      { t: "small", inl: [{ t: "spot", spot: "s15", text: "Tripsela Travel AB, Stockholm, Sweden. You are receiving this message because you have a Tripsela account." }] },
    ],
    headerSpots: [
      { spot: "h1", header: "Authentication-Results", match: "spf=pass (sender IP is 203.0.113.188)" },
      { spot: "h2", header: "Return-Path", match: "reservations@tripsella-booking.com" },
      { spot: "h3", header: "Received", match: "mail.tripsella-booking.com (203.0.113.188)" },
      { spot: "h4", header: "X-Forefront-Antispam-Report", match: "SFV:NSPM" },
    ],
    reportedBy: "h.kestley@quaystead-events.co.uk via the Report button, Tue 08/12/2026 09:18",
    rawHeaders: `Received: from CWXP265MB3815.GBRP265.PROD.OUTLOOK.COM (::1) by
 LO0P265MB6044.GBRP265.PROD.OUTLOOK.COM with HTTPS; Tue, 8 Dec 2026 06:52:14
 +0000
Received: from LO6P265CA0027.GBRP265.PROD.OUTLOOK.COM (2603:10a6:600:337::14)
 by CWXP265MB3815.GBRP265.PROD.OUTLOOK.COM (2603:10a6:400:dc::11) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10433.9; Tue, 8 Dec
 2026 06:52:14 +0000
Received: from LO3PEPF00003A6C.GBRP265.PROD.OUTLOOK.COM
 (2603:10a6:600:337:cafe::4b) by LO6P265CA0027.outlook.office365.com
 (2603:10a6:600:337::14) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10433.9 via Frontend Transport; Tue,
 8 Dec 2026 06:52:13 +0000
Received: from mail.tripsella-booking.com (203.0.113.188) by
 LO3PEPF00003A6C.mail.protection.outlook.com (10.167.248.71) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.10433.9
 via Frontend Transport; Tue, 8 Dec 2026 06:52:13 +0000
Received: from localhost (localhost [127.0.0.1])
	by mail.tripsella-booking.com (Postfix) with ESMTPSA id 4jk8lv507GzPCHK
	for <h.kestley@quaystead-events.co.uk>; Tue,  8 Dec 2026 06:52:11 +0000 (UTC)
From: "Tripsella" <reservations@tripsella-booking.com>
To: h.kestley@quaystead-events.co.uk
Subject: ${SUBJECT}
Date: Tue, 8 Dec 2026 06:52:11 +0000
Message-ID: <4128e2a0f8d4e90b10871f7350950c6a@tripsella-booking.com>
MIME-Version: 1.0
Content-Type: multipart/alternative;
	boundary="=_mp_7d41c9a0b2e8f365"
Return-Path: <reservations@tripsella-booking.com>
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 06:52:13.6402
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 c41a7e92-3b05-4d8f-9e27-08df54f7c9d9
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: 9502b3aa-ce4e-496d-9ea9-121b38db5874:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 LO3PEPF00003A6C:EE_|CWXP265MB3815:EE_|LO0P265MB6044:EE_
X-MS-Exchange-Organization-AuthSource:
 LO3PEPF00003A6C.GBRP265.PROD.OUTLOOK.COM
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: c41a7e92-3b05-4d8f-9e27-08df54f7c9d9
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|1800799024|69100299015|376014;
X-Forefront-Antispam-Report:
 CIP:203.0.113.188;CTRY:LV;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mail.tripsella-booking.com;PTR:mail.tripsella-booking.com;CAT:NONE;SFS:(13230040)(1800799024)(69100299015)(376014);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 06:52:13.4175
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: c41a7e92-3b05-4d8f-9e27-08df54f7c9d9
X-MS-Exchange-CrossTenant-Id: 9502b3aa-ce4e-496d-9ea9-121b38db5874
X-MS-Exchange-CrossTenant-AuthSource:
 LO3PEPF00003A6C.GBRP265.PROD.OUTLOOK.COM
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: CWXP265MB3815
X-MS-Exchange-Transport-EndToEndLatency: 00:00:01.0573982
X-MS-Exchange-Processed-By-BccFoldering: 15.20.10433.009
X-Microsoft-Antispam-Mailbox-Delivery:
 ucf:0;jmr:0;auth:0;dest:I;ENG:(910001)(944506478)(944626604)(920097)(930097)(3100021)(140003);`,
    gateway: {
      mxHop: "LO3PEPF00003A6C.mail.protection.outlook.com",
      stamp: `Authentication-Results: spf=pass (sender IP is 203.0.113.188)
 smtp.mailfrom=tripsella-booking.com; dkim=none (message not signed)
 header.d=none;dmarc=none action=none
 header.from=tripsella-booking.com;compauth=pass reason=105
Received-SPF: Pass (protection.outlook.com: domain of tripsella-booking.com
 designates 203.0.113.188 as permitted sender)
 receiver=protection.outlook.com; client-ip=203.0.113.188;
 helo=mail.tripsella-booking.com; pr=C`,
    },
  },
  tools: {
    people: [
      { user: "h.kestley", role: "Travel and events coordinator (reported the message)" },
      { user: "j.penhallow", role: "Event coordinator" },
      { user: "r.amberley", role: "Venue sales manager" },
    ],
    urls: [
      {
        url: LINK,
        redirects: [
          { url: LINK, status: 302 },
          { url: SIGNIN, status: 200 },
        ],
        finalUrl: SIGNIN,
        finalTitle: "Sign in | Tripsela",
        httpRequests: [
          { method: "GET", url: LINK, status: 302, note: "Location: /account/signin?ref=TS-4471-0938&e=h.kestley%40quaystead-events.co.uk" },
          { method: "GET", url: SIGNIN, status: 200, note: "text/html, 6.8 KB, Server: nginx/1.26.2" },
          { method: "GET", url: "https://tripsella-booking.com/account/static/ts.css", status: 200, note: "text/css, 3.1 KB" },
          { method: "GET", url: "https://tripsella-booking.com/account/static/ts-logo.svg", status: 200, note: "image/svg+xml, 2.4 KB" },
        ],
        formAction: "https://tripsella-booking.com/account/verify.php",
        screenshotNote:
          "A white sign-in card under a teal bar with the word 'Tripsella'. Heading: 'Sign in to confirm your booking'. The 'Email address' box holds h.kestley@quaystead-events.co.uk (from the e= parameter); the 'Password' box is empty; button 'Sign in and confirm'. " +
          "The address bar shows a padlock and tripsella-booking.com. Requests: 4, all to tripsella-booking.com. Files downloaded: 0.",
      },
      {
        url: HELP,
        finalUrl: HELP,
        finalTitle: "Tripsela Help Centre",
        httpRequests: [
          { method: "GET", url: HELP, status: 200, note: "text/html, 58 KB, Server: envoy" },
          { method: "GET", url: "https://static.tripsela.com/help/hc-main.4e1a.css", status: 200, note: "text/css, 14 KB" },
        ],
        screenshotNote: "Tripsela help page with a teal search bar and the sections 'Bookings', 'Payments' and 'Account and sign-in'. A pinned article reads 'We will never ask you to confirm a card or a password through a link in an email'.",
      },
      {
        url: NOTIFY,
        redirects: [
          { url: NOTIFY, status: 302 },
          { url: NOTIFY_SIGNIN, status: 200 },
        ],
        finalUrl: NOTIFY_SIGNIN,
        finalTitle: "Sign in | Tripsela",
        httpRequests: [
          { method: "GET", url: NOTIFY, status: 302, note: "Location: /signin?next=%2Faccount%2Fnotifications" },
          { method: "GET", url: NOTIFY_SIGNIN, status: 200, note: "text/html, 41 KB, Server: envoy" },
        ],
        screenshotNote: "The Tripsela sign-in page with empty 'Email address' and 'Password' boxes. The address bar shows a padlock and www.tripsela.com. The form posts to https://www.tripsela.com/signin.",
      },
    ],
    domains: [
      {
        domain: "tripsella-booking.com",
        registered: "2026-12-05",
        registrar: "Dynadot Inc",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.dyna-ns.net", "ns2.dyna-ns.net"],
        mx: ["10 mail.tripsella-booking.com"],
        spf: "v=spf1 ip4:203.0.113.188 -all",
        a: ["203.0.113.188"],
        asn: "AS64722 (Drusvale Hosting SIA, LV)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "suspicious", note: "Newly registered" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Newly registered domain"],
        firstSeen: "2026-12-06",
        cert: {
          issuer: "Let's Encrypt YR2",
          subject: "CN=tripsella-booking.com",
          san: ["tripsella-booking.com", "mail.tripsella-booking.com"],
          notBefore: "2026-12-06T04:18:37Z",
          notAfter: "2027-03-06T04:18:36Z",
          ctFirstSeen: "2026-12-06",
        },
      },
      {
        domain: "tripsela.com",
        registered: "2011-04-12",
        registrar: "CSC Corporate Domains, Inc.",
        registrant: "Tripsela Travel AB",
        nameServers: ["ns-a1.tripsela.com", "ns-a2.tripsela.com"],
        mx: ["10 mx1.tripsela.com", "20 mx2.tripsela.com"],
        spf: "v=spf1 include:_spf.tripsela.com -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc-reports@tripsela.com",
        a: ["192.0.2.172"],
        asn: "AS64723 (Tripsela Travel AB, SE)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Travel"],
        cert: {
          issuer: "Sectigo Public Server Authentication CA OV R36",
          subject: "CN=*.tripsela.com, O=Tripsela Travel AB, C=SE",
          san: ["*.tripsela.com", "tripsela.com"],
          notBefore: "2026-10-19",
          notAfter: "2027-05-06",
          ctFirstSeen: "2026-10-19",
        },
      },
      {
        domain: "quaystead-events.co.uk",
        registered: "2009-03-23",
        registrar: "Namesco Limited",
        registrant: "Quaystead Events Ltd.",
        nameServers: ["ns1-04.azure-dns.com", "ns2-04.azure-dns.net", "ns3-04.azure-dns.org", "ns4-04.azure-dns.info"],
        mx: ["0 quaystead-events-co-uk.mail.protection.outlook.com"],
        spf: "v=spf1 include:spf.protection.outlook.com -all",
        dmarc: "v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@quaystead-events.co.uk",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Business"],
      },
    ],
    ips: [
      {
        ip: "203.0.113.188",
        asn: "AS64722 (Drusvale Hosting SIA)",
        country: "Latvia",
        rdns: "mail.tripsella-booking.com",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "suspicious", note: "Mail and web on one address; first seen 2026-12-06" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
    ],
    messageTrace: { recipients: 9, delivered: 9 },
    mailboxSearch: {
      tz: "GMT (UTC+0)",
      total: 9,
      rows: [
        { spot: "e1", time: "2026-12-08 06:52:13", recipient: "h.kestley@quaystead-events.co.uk", sender: "reservations@tripsella-booking.com", subject: SUBJECT, status: "Delivered", messageId: "<4128e2a0f8d4e90b10871f7350950c6a@tripsella-booking.com>" },
        { spot: "e2", time: "2026-12-08 06:52:15", recipient: "j.penhallow@quaystead-events.co.uk", sender: "reservations@tripsella-booking.com", subject: SUBJECT, status: "Delivered", messageId: "<1256180a00d01218a0bdc9af0e23994b@tripsella-booking.com>" },
        { spot: "e3", time: "2026-12-08 06:52:18", recipient: "events@quaystead-events.co.uk", sender: "reservations@tripsella-booking.com", subject: SUBJECT, status: "Delivered", messageId: "<232207ccebc03c32828286c1f88fe0d7@tripsella-booking.com>" },
        { spot: "e4", time: "2026-12-08 06:53:02", recipient: "r.amberley@quaystead-events.co.uk", sender: "reservations@tripsella-booking.com", subject: SUBJECT, status: "Delivered", messageId: "<1468759fe73e284b0e9d3820013c4cad@tripsella-booking.com>" },
        { spot: "e5", time: "2026-12-02 10:14:36", recipient: "h.kestley@quaystead-events.co.uk", sender: "bookings@tripsela.com", subject: "Booking confirmed: TS-8820-1456, Lisbon, 15 to 17 Dec", status: "Delivered", messageId: "<tsb.8820145615.d6dc23e4715c@mail.tripsela.com>" },
      ],
    },
  },
};
