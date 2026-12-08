import type { PhishCase } from "../types";

const BTN = "https://plusrenew-uk.com/cartwell/membership/payment?acct=CW-UK-5520913";
const TXT = "https://plusrenew-uk.com/cartwell/plus?acct=CW-UK-5520913";
const PAGE = "https://plusrenew-uk.com/cartwell/membership/signin?acct=CW-UK-5520913";

export const case_: PhishCase = {
  id: "membership-renewal-hold",
  title: "Held membership message",
  channel: "email",
  level: "advanced",
  company: "nexacorp",
  brief:
    "m.torres (Office Manager) asked for this message to be released from quarantine: she buys office supplies through the company's Cartwell Plus business membership and says it looks like Cartwell's normal mail. " +
    "Decide whether to release it, flag what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Quarantine",
    fromName: "Cartwell",
    fromAddress: "membership@cartwell.co.uk",
    fromSpot: "s1",
    avatar: "cartwell",
    to: "m.torres@nexacorp.com",
    date: "Tue 08/12/2026 07:36",
    dateSpot: "s3",
    subject: "Action needed: your Cartwell Plus renewal didn't go through",
    subjectSpot: "s2",
    theme: { page: "#eaeded", card: "#ffffff", text: "#111111", muted: "#565959", link: "#0a6b8a", font: "sans", width: 600, headerBar: "#1F2937" },
    body: [
      { t: "brandmark", spot: "s4", brand: "cartwell", size: 26 },
      { t: "h", inl: [{ t: "spot", spot: "s5", text: "Your Cartwell Plus membership is on hold" }] },
      { t: "p", inl: [{ t: "spot", spot: "s6", text: "Hello," }] },
      { t: "p", inl: [
        "We tried to renew your ", { t: "spot", spot: "s7", text: "Cartwell Plus Business membership (GBP 119.00 a year)" },
        " but ", { t: "spot", spot: "s8", text: "the payment card on file was declined" },
        ". Your free next-day delivery and business pricing are paused until the payment is updated.",
      ] },
      { t: "p", inl: [
        { t: "spot", spot: "s9", text: "Please update your payment method by 10 December" },
        " to keep your benefits and your saved order history.",
      ] },
      { t: "button", spot: "s10", text: "Update payment method", href: BTN, color: "#E2571B", shape: "rect" },
      { t: "p", inl: [
        "You can also manage your membership at ", { t: "link", spot: "s11", text: "cartwell.co.uk/plus", href: TXT }, ".",
      ] },
      { t: "p", inl: ["Thanks for shopping with us.", " ", { t: "spot", spot: "s12", text: "Cartwell Customer Service" }] },
      { t: "hr" },
      { t: "footerlinks", links: [
        { spot: "s13", text: "Your orders", href: "https://www.cartwell.co.uk/orders" },
        { spot: "s14", text: "Your account", href: "https://www.cartwell.co.uk/account" },
        { spot: "s15", text: "Help", href: "https://www.cartwell.co.uk/help" },
      ] },
      { t: "small", inl: [{ t: "spot", spot: "s16", text: "This email was sent from a notification-only address that cannot accept incoming email. Please do not reply to this message." }] },
      { t: "small", inl: [{ t: "spot", spot: "s17", text: "Cartwell UK Ltd., 3 Ferrymead Way, Leeds LS1 4DY, United Kingdom." }] },
    ],
    headerSpots: [
      { spot: "h1", header: "From", match: "membership@cartwell.co.uk" },
      { spot: "h2", header: "Return-Path", match: "bounce-71k3@trivanto-mail.com" },
      { spot: "h3", header: "Received", match: "mta2.trivanto-mail.com (203.0.113.94)" },
      { spot: "h4", header: "X-Forefront-Antispam-Report", match: "CAT:SPOOF" },
      { spot: "h5", header: "Message-ID", match: "@mta2.trivanto-mail.com" },
    ],
    reportedBy: "m.torres@nexacorp.com, release request from the quarantine notification, Tue 08/12/2026 08:02",
    rawHeaders: `Received: from LO4P265MB6331.GBRP265.PROD.OUTLOOK.COM (::1) by
 CWLP265MB5129.GBRP265.PROD.OUTLOOK.COM with HTTPS; Tue, 8 Dec 2026 07:36:44
 +0000
Received: from LO2P265CA0377.GBRP265.PROD.OUTLOOK.COM (2603:10a6:600:1a0::1b)
 by LO4P265MB6331.GBRP265.PROD.OUTLOOK.COM (2603:10a6:600:2a7::9) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.8293.22; Tue, 8 Dec
 2026 07:36:43 +0000
Received: from LO1PEPF000027B4.GBRP265.PROD.OUTLOOK.COM
 (2603:10a6:600:1a0:cafe::6e) by LO2P265CA0377.outlook.office365.com
 (2603:10a6:600:1a0::1b) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.8293.22 via Frontend Transport; Tue,
 8 Dec 2026 07:36:43 +0000
Received: from mta2.trivanto-mail.com (203.0.113.94) by
 LO1PEPF000027B4.mail.protection.outlook.com (10.167.242.36) with Microsoft
 SMTP Server (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id
 15.20.8293.22 via Frontend Transport; Tue, 8 Dec 2026 07:36:42 +0000
Received: by mta2.trivanto-mail.com (Postfix, from userid 1004)
	id 4dQBz81TmLz7wPq; Tue,  8 Dec 2026 07:36:40 +0000 (UTC)
From: "Cartwell" <membership@cartwell.co.uk>
To: m.torres@nexacorp.com
Subject: Action needed: your Cartwell Plus renewal didn't go through
Date: Tue, 8 Dec 2026 07:36:40 +0000
Message-ID: <4dQBz81TmLz7wPq@mta2.trivanto-mail.com>
MIME-Version: 1.0
Content-Type: multipart/alternative;
	boundary="----=_Part_88213_19044762.1796715400"
Return-Path: bounce-71k3@trivanto-mail.com
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 07:36:43.0915
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 71b3e0d9-2c84-4a57-9e10-08dd17aa5f07
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: 66cda393-3e02-4c3c-ba9c-3a922c5b1602:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 LO1PEPF000027B4:EE_|LO4P265MB6331:EE_|CWLP265MB5129:EE_
X-MS-Exchange-Organization-AuthSource:
 LO1PEPF000027B4.GBRP265.PROD.OUTLOOK.COM
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: 71b3e0d9-2c84-4a57-9e10-08dd17aa5f07
X-MS-Exchange-Organization-SCL: 5
X-Microsoft-Antispam: BCL:0;ARA:13230040|376014|82310400026|1800799024;
X-Forefront-Antispam-Report:
 CIP:203.0.113.94;CTRY:MD;LANG:en;SCL:5;SRV:;IPV:NLI;SFV:SPM;H:mta2.trivanto-mail.com;PTR:mta2.trivanto-mail.com;CAT:SPOOF;SFS:(13230040)(376014)(82310400026)(1800799024);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 07:36:42.6610
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: 71b3e0d9-2c84-4a57-9e10-08dd17aa5f07
X-MS-Exchange-CrossTenant-Id: 66cda393-3e02-4c3c-ba9c-3a922c5b1602
X-MS-Exchange-CrossTenant-AuthSource:
 LO1PEPF000027B4.GBRP265.PROD.OUTLOOK.COM
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: LO4P265MB6331
X-MS-Exchange-Transport-EndToEndLatency: 00:00:01.9930418`,
  },
  tools: {
    urls: [
      {
        url: BTN,
        redirects: [
          { url: BTN, status: 302 },
          { url: PAGE, status: 200 },
        ],
        finalUrl: PAGE,
        finalTitle: "Cartwell Sign-In",
        httpRequests: [
          { method: "GET", url: BTN, status: 302, note: "Location: /cartwell/membership/signin?acct=CW-UK-5520913" },
          { method: "GET", url: PAGE, status: 200, note: "text/html, 12.7 KB, Server: nginx" },
          { method: "GET", url: "https://plusrenew-uk.com/cartwell/static/cw.css", status: 200, note: "text/css, 6.0 KB" },
          { method: "POST", url: "https://plusrenew-uk.com/cartwell/api/login", status: 302, note: "Sandbox test values email=test@example.org, password=Test1234; Location: /cartwell/membership/card" },
          { method: "GET", url: "https://plusrenew-uk.com/cartwell/membership/card", status: 200, note: "text/html, 8.1 KB: card number, expiry, CVV, billing postcode" },
        ],
        formAction: "https://plusrenew-uk.com/cartwell/api/login",
        screenshotNote:
          "A grey and white page with an orange and dark 'Cartwell' wordmark asks for the account email and password, then for a payment card with CVV and billing postcode. " +
          "All requests stay on plusrenew-uk.com.",
      },
      {
        url: TXT,
        redirects: [
          { url: TXT, status: 302 },
          { url: PAGE, status: 200 },
        ],
        finalUrl: PAGE,
        finalTitle: "Cartwell Sign-In",
        httpRequests: [
          { method: "GET", url: TXT, status: 302, note: "Location: /cartwell/membership/signin?acct=CW-UK-5520913" },
          { method: "GET", url: PAGE, status: 200, note: "text/html, 12.7 KB, the same page as the button" },
        ],
        formAction: "https://plusrenew-uk.com/cartwell/api/login",
        screenshotNote: "The same sign-in page as the button.",
      },
      {
        url: "https://www.cartwell.co.uk/orders",
        redirects: [
          { url: "https://www.cartwell.co.uk/orders", status: 302 },
          { url: "https://www.cartwell.co.uk/signin?return_to=%2Forders", status: 200 },
        ],
        finalUrl: "https://www.cartwell.co.uk/signin?return_to=%2Forders",
        finalTitle: "Cartwell Sign-In",
        httpRequests: [
          { method: "GET", url: "https://www.cartwell.co.uk/orders", status: 302, note: "No session cookie; Location: /signin?return_to=%2Forders" },
          { method: "GET", url: "https://www.cartwell.co.uk/signin?return_to=%2Forders", status: 200, note: "text/html, 33 KB" },
        ],
        screenshotNote: "The genuine Cartwell sign-in page on www.cartwell.co.uk with the dark header bar and the orange 'Continue' button.",
      },
      {
        url: "https://www.cartwell.co.uk/account",
        redirects: [
          { url: "https://www.cartwell.co.uk/account", status: 302 },
          { url: "https://www.cartwell.co.uk/signin?return_to=%2Faccount", status: 200 },
        ],
        finalUrl: "https://www.cartwell.co.uk/signin?return_to=%2Faccount",
        finalTitle: "Cartwell Sign-In",
        httpRequests: [
          { method: "GET", url: "https://www.cartwell.co.uk/account", status: 302, note: "No session cookie; Location: /signin?return_to=%2Faccount" },
          { method: "GET", url: "https://www.cartwell.co.uk/signin?return_to=%2Faccount", status: 200, note: "text/html, 33 KB" },
        ],
        screenshotNote: "The same genuine Cartwell sign-in page, this time returning to the account page after sign-in.",
      },
      {
        url: "https://www.cartwell.co.uk/help",
        finalUrl: "https://www.cartwell.co.uk/help",
        finalTitle: "Help and Customer Service | Cartwell",
        httpRequests: [
          { method: "GET", url: "https://www.cartwell.co.uk/help", status: 200, note: "text/html, 61 KB; x-cache: Hit from edge" },
        ],
        screenshotNote: "Cartwell Help: 'Where is my order?', 'Cartwell Plus membership', 'Report a suspicious message'. The Plus article says membership payments are only managed under Your account, never through a link in an email.",
      },
    ],
    domains: [
      {
        domain: "cartwell.co.uk",
        registered: "1999-09-14",
        registrar: "Nominet UK (registry), via MarkMonitor Inc.",
        registrant: "Cartwell UK Ltd.",
        nameServers: ["ns1.cartwell.co.uk", "ns2.cartwell.co.uk"],
        mx: ["10 inbound.cartwell.co.uk"],
        spf: "v=spf1 include:_spf.cartwell.co.uk -all",
        dmarc: "v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@cartwell.co.uk",
        dkim: [{ selector: "cw2026", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAr8Nm3Lp5Qw1Sz7Uv2Oy9Tc4Fd7Vi1Kb5Hp8Lj3Gm0Rw6Uy2Oz9Nq4Sx7Zt1Ce5Fv8Id3Kh6Bp0Lj4Gm9QIDAQAB" }],
        a: ["192.0.2.160"],
        asn: "AS64630 (Cartwell UK Ltd., GB)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Shopping", "Online marketplace"],
      },
      {
        domain: "_spf.cartwell.co.uk",
        registrant: "Cartwell UK Ltd. (SPF include)",
        spf: "v=spf1 ip4:192.0.2.160/28 -all",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
      {
        domain: "trivanto-mail.com",
        registered: "2026-11-19",
        registrar: "PDR Ltd. d/b/a PublicDomainRegistry.com",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.prutline-dns.net", "ns2.prutline-dns.net"],
        mx: ["10 mta2.trivanto-mail.com"],
        spf: "v=spf1 ip4:203.0.113.94 ip4:203.0.113.95 -all",
        a: ["203.0.113.94"],
        asn: "AS64537 (Prutline Hosting SRL, MD)",
        reputation: [
          { engine: "Arclight", verdict: "suspicious", note: "Bulk sender seen with many unrelated From domains" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "suspicious" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Newly registered domain", "Bulk mail"],
        firstSeen: "2026-11-21",
      },
      {
        domain: "plusrenew-uk.com",
        registered: "2026-12-06",
        registrar: "PDR Ltd. d/b/a PublicDomainRegistry.com",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.prutline-dns.net", "ns2.prutline-dns.net"],
        a: ["203.0.113.96"],
        asn: "AS64537 (Prutline Hosting SRL, MD)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "suspicious", note: "Newly registered; path names a marketplace brand" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Newly registered domain"],
        firstSeen: "2026-12-07",
        cert: {
          issuer: "Let's Encrypt R10",
          subject: "CN=plusrenew-uk.com",
          san: ["plusrenew-uk.com", "www.plusrenew-uk.com"],
          notBefore: "2026-12-06T16:20:41Z",
          notAfter: "2027-03-06T16:20:40Z",
          ctFirstSeen: "2026-12-06",
        },
      },
    ],
    ips: [
      {
        ip: "203.0.113.94",
        asn: "AS64537 (Prutline Hosting SRL)",
        country: "Moldova",
        rdns: "mta2.trivanto-mail.com",
        reputation: [
          { engine: "Arclight", verdict: "suspicious", note: "Sends with From domains it is not authorised for" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "malicious", note: "Seen in exact-domain spoofing of retail brands in December 2026" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
    ],
    messageTrace: {
      recipients: 31,
      delivered: 0,
      note: "31 NexaCorp recipients, all 31 copies quarantined on arrival. Two release requests so far (m.torres, s.patel). Genuine Cartwell mail last month to m.torres arrived from 192.0.2.166 (mx-out6.cartwell.co.uk) with DKIM d=cartwell.co.uk s=cw2026.",
    },
  },
  skills: ["Exact-domain spoofing and DMARC", "Return-Path versus From", "Deciding on quarantine release requests", "Comparing with the brand's real sending infrastructure"],
};
