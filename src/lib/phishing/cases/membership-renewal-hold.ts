import type { PhishCase } from "../types";

const BTN = "https://e.postwyn.net/c/7Hq2vXk9/l1?r=cw-plus-renewal&u=Nz2pW8rTq4mB";
const TXT = "https://e.postwyn.net/c/7Hq2vXk9/l2?r=cw-plus-renewal&u=Nz2pW8rTq4mB";
const F1 = "https://e.postwyn.net/c/7Hq2vXk9/l3?r=cw-plus-renewal&u=Nz2pW8rTq4mB";
const F2 = "https://e.postwyn.net/c/7Hq2vXk9/l4?r=cw-plus-renewal&u=Nz2pW8rTq4mB";
const F3 = "https://e.postwyn.net/c/7Hq2vXk9/l5?r=cw-plus-renewal&u=Nz2pW8rTq4mB";
const LAND = "https://plusrenew-uk.com/cartwell/membership/payment?acct=CW-UK-5520913";
const PAGE = "https://plusrenew-uk.com/cartwell/membership/signin?acct=CW-UK-5520913";

export const case_: PhishCase = {
  id: "membership-renewal-hold",
  title: "Held membership message",
  channel: "email",
  level: "intermediate",
  org: { name: "Tollmere Shipping", sector: "Shipping agent (port agency)", country: "United Kingdom", size: "about 70 staff", mailPlatform: "Exchange Online (UK region)", domain: "tollmere-shipping.co.uk" },
  brief:
    "j.pengelly (Office Manager) asked for this message to be released from quarantine: she buys office supplies through the company's Cartwell Plus business membership and says it looks like Cartwell's normal mail. " +
    "Decide whether to release it, mark what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Quarantine",
    fromName: "Cartwell",
    fromAddress: "membership@cartwell.co.uk",
    fromSpot: "s1",
    avatar: "cartwell",
    to: "j.pengelly@tollmere-shipping.co.uk",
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
        "We tried to renew your ", { t: "spot", spot: "s7", text: "Cartwell Plus Business membership (GBP 89.00 a year)" },
        " but ", { t: "spot", spot: "s8", text: "the payment card on file was declined" },
        ". Your free next-day delivery and business pricing are paused until the payment is updated.",
      ] },
      { t: "p", inl: [
        { t: "spot", spot: "s9", text: "Please update your payment method by 10 December" },
        " to keep your benefits and your saved order history.",
      ] },
      { t: "button", spot: "s10", text: "Update payment method", href: BTN, color: "#E2571B", shape: "rect" },
      { t: "p", inl: [
        "You can also ", { t: "link", spot: "s11", text: "manage your membership", href: TXT }, " in your account.",
      ] },
      { t: "p", inl: ["Thanks for shopping with us.", " ", { t: "spot", spot: "s12", text: "Cartwell Customer Service" }] },
      { t: "hr" },
      { t: "footerlinks", links: [
        { spot: "s13", text: "Your orders", href: F1 },
        { spot: "s14", text: "Your account", href: F2 },
        { spot: "s15", text: "Help", href: F3 },
      ] },
      { t: "small", inl: [{ t: "spot", spot: "s16", text: "Replies to this address are not read. For help with your membership, go to Help in your Cartwell account." }] },
      { t: "small", inl: [{ t: "spot", spot: "s17", text: "Cartwell UK Ltd., 3 Ferrymead Way, Leeds LS1 4DY, United Kingdom." }] },
    ],
    headerSpots: [
      { spot: "h8", header: "Authentication-Results", match: "spf=pass (sender IP is 203.0.113.94)" },
      { spot: "h1", header: "From", match: "membership@cartwell.co.uk" },
      { spot: "h2", header: "Return-Path", match: "bounce-71k3@trivanto-mail.com" },
      { spot: "h3", header: "Received", match: "mta2.trivanto-mail.com (203.0.113.94)" },
      { spot: "h4", header: "X-Forefront-Antispam-Report", match: "CAT:SPOOF" },
      { spot: "h5", header: "Message-ID", match: "@mta2.trivanto-mail.com" },
      { spot: "h6", header: "To", match: "j.pengelly@tollmere-shipping.co.uk" },
      { spot: "h7", header: "Date", match: "Tue, 8 Dec 2026 07:36:40 +0000" },
    ],
    reportedBy: "j.pengelly@tollmere-shipping.co.uk, release request from the quarantine notification, Tue 08/12/2026 08:02",
    rawHeaders: `Received: from LO2P265CA0377.GBRP265.PROD.OUTLOOK.COM (2603:10a6:600:1a0::1b)
 by LO4P265MB6331.GBRP265.PROD.OUTLOOK.COM (2603:10a6:600:2a7::9) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10430.5; Tue, 8 Dec
 2026 07:36:43 +0000
Received: from LO1PEPF000027B4.GBRP265.PROD.OUTLOOK.COM
 (2603:10a6:600:1a0:cafe::6e) by LO2P265CA0377.outlook.office365.com
 (2603:10a6:600:1a0::1b) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10430.5 via Frontend Transport; Tue,
 8 Dec 2026 07:36:43 +0000
Received: from mta2.trivanto-mail.com (203.0.113.94) by
 LO1PEPF000027B4.mail.protection.outlook.com (10.167.242.36) with Microsoft
 SMTP Server (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id
 15.20.10430.5 via Frontend Transport; Tue, 8 Dec 2026 07:36:42 +0000
Received: by mta2.trivanto-mail.com (Postfix, from userid 1004)
	id 4dQBz81TmLz7wPq; Tue,  8 Dec 2026 07:36:40 +0000 (UTC)
From: "Cartwell" <membership@cartwell.co.uk>
To: j.pengelly@tollmere-shipping.co.uk
Subject: Action needed: your Cartwell Plus renewal didn't go through
Date: Tue, 8 Dec 2026 07:36:40 +0000
Message-ID: <4dQBz81TmLz7wPq@mta2.trivanto-mail.com>
MIME-Version: 1.0
Content-Type: multipart/alternative;
	boundary="==Multipart_Boundary_x11685e578e68cf000b57ba04d6f1a71dx"
Return-Path: <bounce-71k3@trivanto-mail.com>
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 07:36:43.0915
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 71b3e0d9-2c84-4a57-9e10-08df54fe00b2
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: ff8677bf-8a61-4578-a7dc-a223bdae5e52:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 LO1PEPF000027B4:EE_|LO4P265MB6331:EE_|CWLP265MB5129:EE_
X-MS-Exchange-Organization-AuthSource:
 LO1PEPF000027B4.GBRP265.PROD.OUTLOOK.COM
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: 71b3e0d9-2c84-4a57-9e10-08df54fe00b2
X-MS-Exchange-Organization-SCL: 5
X-Microsoft-Antispam: BCL:0;ARA:13230040|376014|82310400026|1800799024;
X-Forefront-Antispam-Report:
 CIP:203.0.113.94;CTRY:MD;LANG:en;SCL:5;SRV:;IPV:NLI;SFV:SPM;H:mta2.trivanto-mail.com;PTR:mta2.trivanto-mail.com;CAT:SPOOF;SFS:(13230040)(376014)(82310400026)(1800799024);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 07:36:42.6610
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: 71b3e0d9-2c84-4a57-9e10-08df54fe00b2
X-MS-Exchange-CrossTenant-Id: ff8677bf-8a61-4578-a7dc-a223bdae5e52
X-MS-Exchange-CrossTenant-AuthSource:
 LO1PEPF000027B4.GBRP265.PROD.OUTLOOK.COM
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: LO4P265MB6331`,
    gateway: {
      mxHop: "LO1PEPF000027B4.mail.protection.outlook.com",
      stamp: `Authentication-Results: spf=pass (sender IP is 203.0.113.94)
 smtp.mailfrom=trivanto-mail.com; dkim=none (message not signed)
 header.d=none;dmarc=fail action=quarantine
 header.from=cartwell.co.uk;compauth=fail reason=000
Received-SPF: Pass (protection.outlook.com: domain of trivanto-mail.com
 designates 203.0.113.94 as permitted sender) receiver=protection.outlook.com;
 client-ip=203.0.113.94; helo=mta2.trivanto-mail.com; pr=C`,
    },
  },
  tools: {
    people: [
      { user: "j.pengelly", role: "Office manager, buys office supplies through Cartwell Plus (asked for the release)" },
      { user: "r.mcbride", role: "Port operations coordinator" },
    ],
    urls: [
      {
        url: BTN,
        redirects: [
          { url: BTN, status: 302 },
          { url: LAND, status: 302 },
          { url: PAGE, status: 200 },
        ],
        finalUrl: PAGE,
        finalTitle: "Cartwell Sign-In",
        httpRequests: [
          { method: "GET", url: BTN, status: 302, note: "Location: https://plusrenew-uk.com/cartwell/membership/payment?acct=CW-UK-5520913; Server: pw-click" },
          { method: "GET", url: LAND, status: 302, note: "Location: /cartwell/membership/signin?acct=CW-UK-5520913; Server: nginx" },
          { method: "GET", url: PAGE, status: 200, note: "text/html, 12.7 KB, Server: nginx" },
          { method: "GET", url: "https://plusrenew-uk.com/cartwell/static/cw.css", status: 200, note: "text/css, 6.0 KB" },
          { method: "POST", url: "https://plusrenew-uk.com/cartwell/api/login", status: 302, note: "Sandbox test values email=test@example.org, password=Test1234; Location: /cartwell/membership/card" },
          { method: "GET", url: "https://plusrenew-uk.com/cartwell/membership/card", status: 200, note: "text/html, 8.1 KB: card number, expiry, CVV, billing postcode" },
        ],
        formAction: "https://plusrenew-uk.com/cartwell/api/login",
        screenshotNote:
          "A grey and white page with an orange and dark 'Cartwell' wordmark asks for the account email and password, then for a payment card with CVV and billing postcode. " +
          "Hosts requested after the first redirect: plusrenew-uk.com.",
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
          { method: "GET", url: TXT, status: 302, note: "Location: https://plusrenew-uk.com/cartwell/membership/signin?acct=CW-UK-5520913; Server: pw-click" },
          { method: "GET", url: PAGE, status: 200, note: "text/html, 12.7 KB, the same page as the button" },
        ],
        formAction: "https://plusrenew-uk.com/cartwell/api/login",
        screenshotNote: "The same sign-in page as the button.",
      },
      {
        url: F1,
        redirects: [
          { url: F1, status: 302 },
          { url: "https://www.cartwell.co.uk/orders", status: 302 },
          { url: "https://www.cartwell.co.uk/signin?return_to=%2Forders", status: 200 },
        ],
        finalUrl: "https://www.cartwell.co.uk/signin?return_to=%2Forders",
        finalTitle: "Cartwell Sign-In",
        httpRequests: [
          { method: "GET", url: F1, status: 302, note: "Location: https://www.cartwell.co.uk/orders; Server: pw-click" },
          { method: "GET", url: "https://www.cartwell.co.uk/orders", status: 302, note: "No session cookie; Location: /signin?return_to=%2Forders" },
          { method: "GET", url: "https://www.cartwell.co.uk/signin?return_to=%2Forders", status: 200, note: "text/html, 33 KB" },
        ],
        formAction: "https://www.cartwell.co.uk/signin",
        screenshotNote: "A Cartwell sign-in page on www.cartwell.co.uk with the dark header bar and the orange 'Continue' button.",
      },
      {
        url: F2,
        redirects: [
          { url: F2, status: 302 },
          { url: "https://www.cartwell.co.uk/account", status: 302 },
          { url: "https://www.cartwell.co.uk/signin?return_to=%2Faccount", status: 200 },
        ],
        finalUrl: "https://www.cartwell.co.uk/signin?return_to=%2Faccount",
        finalTitle: "Cartwell Sign-In",
        httpRequests: [
          { method: "GET", url: F2, status: 302, note: "Location: https://www.cartwell.co.uk/account; Server: pw-click" },
          { method: "GET", url: "https://www.cartwell.co.uk/account", status: 302, note: "No session cookie; Location: /signin?return_to=%2Faccount" },
          { method: "GET", url: "https://www.cartwell.co.uk/signin?return_to=%2Faccount", status: 200, note: "text/html, 33 KB" },
        ],
        formAction: "https://www.cartwell.co.uk/signin",
        screenshotNote: "The same Cartwell sign-in page on www.cartwell.co.uk, this time returning to the account page after sign-in.",
      },
      {
        url: F3,
        redirects: [
          { url: F3, status: 302 },
          { url: "https://www.cartwell.co.uk/help", status: 200 },
        ],
        finalUrl: "https://www.cartwell.co.uk/help",
        finalTitle: "Help and Customer Service | Cartwell",
        httpRequests: [
          { method: "GET", url: F3, status: 302, note: "Location: https://www.cartwell.co.uk/help; Server: pw-click" },
          { method: "GET", url: "https://www.cartwell.co.uk/help", status: 200, note: "text/html, 61 KB; x-cache: Hit from edge" },
        ],
        screenshotNote: "Cartwell Help: 'Where is my order?', 'Cartwell Plus membership', 'Report a suspicious message'. The Plus article says: 'Your membership renews each year with the card saved in Your account. To change the card, go to Your account, then Cartwell Plus.'",
      },
    ],
    domains: [
      {
        domain: "cartwell.co.uk",
        registered: "1999-09-14",
        registrar: "MarkMonitor Inc.",
        registrant: "Cartwell UK Ltd.",
        nameServers: ["ns1.cartwell.co.uk", "ns2.cartwell.co.uk"],
        mx: ["10 inbound.cartwell.co.uk"],
        spf: "v=spf1 include:_spf.cartwell.co.uk -all",
        dmarc: "v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@cartwell.co.uk",
        dkim: [{ selector: "cw2026", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA8TnJhWNliKi/Wlj+CEsOtlAhRrgOlS0NmQjsx3heq0jOOCOhArPNliz+gldKb3VWIfXzKo4O7npmjUy5kWV6+665dmFeRQFqc+SDr8XtJL/v6398GDsEApChwsSCeT+lotxZ+UjONYcwlxneXZgxY+rc+tWUgVlr5o/r5CcijJ4+dWgXDlllzJWik14qupL/7sN3Bllh+16dj1hsxL17897YFRHXnwZCXfNBJNJEA25LG4G69mzJbIhf8R2WYe2Xdpx7nrub4i7wbzTkdOTSTdOuihrjl7LR9Yz60Opw8ZgwjW+1d3RnUPN9bZWAf/eL99FdhPfBBfsG8KozLk8MtQIDAQAB" }],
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
        domain: "postwyn.net",
        registered: "2012-05-09",
        registrar: "Gandi SAS",
        registrant: "Postwyn B.V.",
        nameServers: ["ns1.postwyn.net", "ns2.postwyn.net"],
        mx: ["10 mx1.postwyn.net", "20 mx2.postwyn.net"],
        spf: "v=spf1 ip4:203.0.113.178/31 -all",
        a: ["203.0.113.177"],
        asn: "AS64657 (Postwyn B.V., NL)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean", note: "Click-tracking host of an email marketing service, used by many senders" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Email marketing", "Web analytics"],
        firstSeen: "2012-06-14",
        cert: {
          issuer: "Sectigo RSA Domain Validation Secure Server CA",
          subject: "CN=*.postwyn.net",
          san: ["*.postwyn.net", "postwyn.net"],
          notBefore: "2026-09-21",
          notAfter: "2027-04-08",
          ctFirstSeen: "2026-09-21",
        },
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
          { engine: "Arclight", verdict: "suspicious", note: "Seen with 40 different From domains since 2026-11-30" },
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
          { engine: "Northwatch", verdict: "suspicious", note: "Newly registered" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Newly registered domain"],
        firstSeen: "2026-12-07",
        cert: {
          issuer: "Let's Encrypt YR1",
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
          { engine: "Arclight", verdict: "suspicious", note: "Sent mail with 40 different From domains since 2026-11-30" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "malicious", note: "Listed 2026-12-08 after spam-trap hits" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
      {
        ip: "203.0.113.177",
        asn: "AS64657 (Postwyn B.V.)",
        country: "Netherlands",
        rdns: "e.postwyn.net",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
    ],
    messageTrace: { recipients: 31, delivered: 0 },
    mailboxSearch: {
      tz: "GMT (UTC+0)",
      total: 31,
      rows: [
        { spot: "e1", time: "2026-12-08 07:36:42", recipient: "j.pengelly@tollmere-shipping.co.uk", sender: "membership@cartwell.co.uk", subject: "Action needed: your Cartwell Plus renewal didn't go through", status: "Quarantined; release requested 08:02", messageId: "<4dQBz81TmLz7wPq@mta2.trivanto-mail.com>" },
        { spot: "e2", time: "2026-12-08 07:36:44", recipient: "r.mcbride@tollmere-shipping.co.uk", sender: "membership@cartwell.co.uk", subject: "Action needed: your Cartwell Plus renewal didn't go through", status: "Quarantined; release requested 07:58", messageId: "<4dQBz83RkNz2xLm@mta2.trivanto-mail.com>" },
        { time: "2026-12-08 07:37:05", recipient: "accounts@tollmere-shipping.co.uk", sender: "membership@cartwell.co.uk", subject: "Action needed: your Cartwell Plus renewal didn't go through", status: "Quarantined", messageId: "<4dQBz9Fq0Wz5nTb@mta2.trivanto-mail.com>" },
        { spot: "e3", time: "2026-11-09 10:12:31", recipient: "j.pengelly@tollmere-shipping.co.uk", sender: "membership@cartwell.co.uk", subject: "Your Cartwell Plus receipt for November", status: "Delivered", messageId: "<20261109101229.cw.5f1e02a7c4@mx-out6.cartwell.co.uk>", open: "m1" },
      ],
      messages: [
        {
          id: "m1",
          from: "Cartwell <membership@cartwell.co.uk>",
          to: "j.pengelly@tollmere-shipping.co.uk",
          date: "Mon, 9 Nov 2026 10:12:29 +0000",
          subject: "Your Cartwell Plus receipt for November",
          rawHeaders: `Received: from LO2P265CA0311.GBRP265.PROD.OUTLOOK.COM (2603:10a6:600:a5::14)
 by LO4P265MB6331.GBRP265.PROD.OUTLOOK.COM (2603:10a6:600:2a7::9) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10297.9; Mon, 9 Nov
 2026 10:12:31 +0000
Received: from LO1PEPF00002A2E.GBRP265.PROD.OUTLOOK.COM
 (2603:10a6:600:a5:cafe::31) by LO2P265CA0311.outlook.office365.com
 (2603:10a6:600:a5::14) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10297.9 via Frontend Transport; Mon,
 9 Nov 2026 10:12:31 +0000
Authentication-Results: spf=pass (sender IP is 192.0.2.166)
 smtp.mailfrom=cartwell.co.uk; dkim=pass (signature was verified)
 header.d=cartwell.co.uk;dmarc=pass action=none
 header.from=cartwell.co.uk;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of cartwell.co.uk designates
 192.0.2.166 as permitted sender) receiver=protection.outlook.com;
 client-ip=192.0.2.166; helo=mx-out6.cartwell.co.uk; pr=C
Received: from mx-out6.cartwell.co.uk (192.0.2.166) by
 LO1PEPF00002A2E.mail.protection.outlook.com (10.167.242.52) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.10297.9
 via Frontend Transport; Mon, 9 Nov 2026 10:12:30 +0000
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=cartwell.co.uk;
	s=cw2026; t=1794219149; h=from:to:subject:date:message-id:mime-version:
	content-type; bh=oD2VWG/6yObz/0A2xCKM/P6PriFRMVwzhR9LtBr5ZvY=;
	b=7gn1zgrBMLy5CEgTXnQ/llJcbLOIhe+pfuyFT52yB7A13ZN6VJKJEadEPgg4
	 BRFcd7YrGC2xxGTfH833jGwiX5EO4H5dIP4SD0jfQKB6eKzEI8qyaZaprPMyAKIiH0uAtbMe
	 fS+wpuCVKlZXF0TOkvAQrKvVZrtOKJvszBFLQR5f+ReyfOde0ggf+kTjVIPlnMaXd22lay2R
	 OJEbs2ZmaBfWv/sboDP8acOQ/vp6zKEuM8yiIWTUlQ8R8zR8isDZ2Y2bdc2g0ZRaJdXsCkev
	 2+TRlmG3GXtELPzKzY7cMtkO4oczmjMZ9s0ijTptbizAsbgzhjQYRwR/zDJoNhVMlg==
From: Cartwell <membership@cartwell.co.uk>
To: j.pengelly@tollmere-shipping.co.uk
Subject: Your Cartwell Plus receipt for November
Date: Mon, 9 Nov 2026 10:12:29 +0000
Message-ID: <20261109101229.cw.5f1e02a7c4@mx-out6.cartwell.co.uk>
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="cw_b_5f1e02"
Return-Path: <bounces+cw-uk@cartwell.co.uk>
X-Microsoft-Antispam: BCL:0;ARA:13230040|376014;
X-Forefront-Antispam-Report:
 CIP:192.0.2.166;CTRY:GB;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mx-out6.cartwell.co.uk;PTR:mx-out6.cartwell.co.uk;CAT:NONE;SFS:(13230040)(376014);DIR:INB;
X-MS-Exchange-CrossTenant-Id: ff8677bf-8a61-4578-a7dc-a223bdae5e52`,
          body: "Hello Jenna,\n\nThank you for being a Cartwell Plus Business member. We charged GBP 89.00 to the card ending 3306 for your membership year from 9 November 2026.\n\nYour receipt is in Your account > Memberships.\n\nCartwell UK Ltd., 3 Ferrymead Way, Leeds LS1 4DY",
        },
      ],
    },
  },
};
