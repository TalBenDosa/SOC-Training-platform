import type { PhishCase } from "../types";

const BTN = "https://click.paylio.money/ls/click?upn=u001.c2VjX2FjdGl2aXR5X2RfMjAyNjEyMDg-2FqLz9vT3xNa7cR1mWe4sYb0Ku2hJg8Do6iFl3nQ";
const HELP = "https://click.paylio.money/ls/click?upn=u001.aGVscF9uZXdfbG9naW5fMjAyNg-2Bk7Rz1pM4vX8tWq0nB3sYe6Ld9Hc2Jf5Gu1oA";

export const case_: PhishCase = {
  id: "wallet-sign-in-notice",
  title: "Wallet sign-in message",
  channel: "email",
  level: "intermediate",
  org: { name: "Mercavia", sector: "Retail chain", country: "Switzerland", size: "about 20,000 staff", mailPlatform: "Exchange Online (Switzerland region)", domain: "mercavia.ch" },
  brief:
    "s.roth (Treasury) reported this message at 08:20. He administers the Paylio Business wallet that Treasury uses for small vendor refunds. " +
    "Decide, mark what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Paylio",
    fromAddress: "service@paylio.money",
    fromSpot: "s1",
    avatar: "paylio",
    to: "s.roth@mercavia.ch",
    date: "Tue 08/12/2026 08:05",
    dateSpot: "s3",
    subject: "New login to your Paylio account",
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s21", text: "EXTERNAL SENDER: This email comes from outside Mercavia. Do not click links or open attachments unless you recognise the sender and know the content is safe." },
    ],
    theme: { page: "#f5f7f6", card: "#ffffff", text: "#1a1a1a", muted: "#6b6b6b", link: "#05704F", font: "sans", width: 600, border: true },
    body: [
      { t: "brandmark", spot: "s4", brand: "paylio", size: 26 },
      { t: "h", inl: [{ t: "spot", spot: "s5", text: "New login to your account" }] },
      { t: "p", inl: [{ t: "spot", spot: "s6", text: "Hello Mercavia Treasury," }] },
      { t: "p", inl: ["We noticed a login to your Paylio Business account from a device we haven't seen before."] },
      { t: "table", rows: [
        [["Device"], [{ t: "spot", spot: "s7", text: "Paylio app on Android" }]],
        [["Location"], [{ t: "spot", spot: "s8", text: "Zurich, Switzerland (approximate)" }]],
        [["Time"], [{ t: "spot", spot: "s9", text: "8 December 2026, 08:04 CET" }]],
        [["User"], [{ t: "spot", spot: "s10", text: "s.roth@mercavia.ch (admin)" }]],
      ] },
      { t: "p", inl: [
        { t: "spot", spot: "s11", text: "If this was you, there's nothing else to do." },
        " If it wasn't, ", { t: "spot", spot: "s12", text: "change your password right away and review your recent activity", bold: true }, ".",
      ] },
      { t: "button", spot: "s13", text: "Review activity", href: BTN, color: "#05704F", shape: "pill" },
      { t: "p", inl: [
        "Not sure why you got this? ", { t: "link", spot: "s14", text: "Learn about login alerts", href: HELP }, ".",
      ] },
      { t: "p", inl: ["Thanks,", " ", { t: "spot", spot: "s15", text: "Paylio Account Security" }] },
      { t: "hr" },
      { t: "footerlinks", links: [
        { spot: "s16", text: "Help", href: "https://www.paylio.money/help" },
        { spot: "s17", text: "Security Centre", href: "https://www.paylio.money/security" },
        { spot: "s18", text: "Privacy", href: "https://www.paylio.money/legal/privacy" },
      ] },
      { t: "small", inl: [{ t: "spot", spot: "s19", text: "Paylio will never ask you for your password or full card number by email." }] },
      { t: "small", inl: [{ t: "spot", spot: "s20", text: "Paylio Payments Europe S.A., 7 rue Lumen, L-1350 Luxembourg." }] },
    ],
    headerSpots: [
      { spot: "h5", header: "Authentication-Results", match: "spf=pass (sender IP is 192.0.2.141)" },
      { spot: "h1", header: "From", match: "service@paylio.money" },
      { spot: "h2", header: "Return-Path", match: "bounce-q8f2k1@em.paylio.money" },
      { spot: "h3", header: "DKIM-Signature", match: "d=paylio.money" },
      { spot: "h4", header: "Received", match: "mta-21.em.paylio.money (192.0.2.141)" },
    ],
    reportedBy: "s.roth@mercavia.ch via the Report button in the mail client, Tue 08/12/2026 08:20",
    rawHeaders: `Received: from GV0P278MB0384.CHEP278.PROD.OUTLOOK.COM (::1) by
 ZR0P278MB0712.CHEP278.PROD.OUTLOOK.COM with HTTPS; Tue, 8 Dec 2026 07:05:19
 +0000
Received: from ZR0P278CA0102.CHEP278.PROD.OUTLOOK.COM (2603:10a6:910:22::2a)
 by GV0P278MB0384.CHEP278.PROD.OUTLOOK.COM (2603:10a6:710:3e::7) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10426.12; Tue, 8 Dec
 2026 07:05:18 +0000
Received: from ZR1PEPF0000A2C1.CHEP278.PROD.OUTLOOK.COM
 (2603:10a6:910:22:cafe::4d) by ZR0P278CA0102.outlook.office365.com
 (2603:10a6:910:22::2a) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10426.12 via Frontend Transport; Tue,
 8 Dec 2026 07:05:18 +0000
Received: from mta-21.em.paylio.money (192.0.2.141) by
 ZR1PEPF0000A2C1.mail.protection.outlook.com (10.167.247.20) with Microsoft
 SMTP Server (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id
 15.20.10426.12 via Frontend Transport; Tue, 8 Dec 2026 07:05:17 +0000
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=paylio.money;
	s=pl2026; t=1796713515; h=from:to:subject:date:message-id:mime-version:
	content-type:feedback-id; bh=dSRon+E0dUEj364aN+nAwIORwHvBmd5CfAP/eBAUEOs=;
	b=LwQ0z2sMvmfQoiW9eFlAPSjL9fGELpXzHz+tGolIu6/ELxVlUOg/lukpCryZ
	 92178bbeUSlxnw8giaeXHC7jDSpRuUYuJbLpOGSbRzztRhhOgXd3W4U84OxkS/4b91KzDreF
	 6BVoD3j0MA7L4y/ueMHP4HdStdQmtLC6Nd96C/Q93wNQBc4rbdod6l19cdmQ1c+tK1XG2Khp
	 4+j76YKkDvZG3FQryU+C3x2hyek8/fqZimoH+6OOPMgBsokEnN6L1Ey2bW+WpYJl+3guUmVP
	 O2ZtPAvC9pFEQ/xGiICQWq6FwwF0F0xh0T78D4+lcjPqces0gTyZfHgAap1MsAruJA==
Received: from pl-notify-14.int.paylio.money (pl-notify-14.int.paylio.money [10.62.4.14])
	by mta-21.em.paylio.money (Postfix) with ESMTP id 4jk92z3rPKz9xRt
	for <s.roth@mercavia.ch>; Tue,  8 Dec 2026 07:05:15 +0000 (UTC)
From: Paylio <service@paylio.money>
To: s.roth@mercavia.ch
Subject: New login to your Paylio account
Date: Tue, 08 Dec 2026 07:05:15 +0000
Message-ID: <4jk92z3rPKz9xRt@mta-21.em.paylio.money>
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="--=_pl_3b7e91c0d2"
Feedback-ID: security.new_login:paylio:pl
Return-Path: <bounce-q8f2k1@em.paylio.money>
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 07:05:18.0612
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 3fa0d6c1-8e27-4b95-5c02-08df54f99d25
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: 374f469f-e3e0-4eda-9a6b-b5639dfcfbd4:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 ZR1PEPF0000A2C1:EE_|GV0P278MB0384:EE_|ZR0P278MB0712:EE_
X-MS-Exchange-Organization-AuthSource:
 ZR1PEPF0000A2C1.CHEP278.PROD.OUTLOOK.COM
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: 3fa0d6c1-8e27-4b95-5c02-08df54f99d25
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|376014|82310400026|1800799024;
X-Forefront-Antispam-Report:
 CIP:192.0.2.141;CTRY:LU;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mta-21.em.paylio.money;PTR:mta-21.em.paylio.money;CAT:NONE;SFS:(13230040)(376014)(82310400026)(1800799024);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 07:05:17.7734
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: 3fa0d6c1-8e27-4b95-5c02-08df54f99d25
X-MS-Exchange-CrossTenant-Id: 374f469f-e3e0-4eda-9a6b-b5639dfcfbd4
X-MS-Exchange-CrossTenant-AuthSource:
 ZR1PEPF0000A2C1.CHEP278.PROD.OUTLOOK.COM
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: GV0P278MB0384
X-MS-Exchange-Transport-EndToEndLatency: 00:00:01.4407713
X-MS-Exchange-Processed-By-BccFoldering: 15.20.10426.012`,
    gateway: {
      mxHop: "ZR1PEPF0000A2C1.mail.protection.outlook.com",
      stamp: `Authentication-Results: spf=pass (sender IP is 192.0.2.141)
 smtp.mailfrom=em.paylio.money; dkim=pass (signature was verified)
 header.d=paylio.money;dmarc=pass action=none
 header.from=paylio.money;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of em.paylio.money designates
 192.0.2.141 as permitted sender) receiver=protection.outlook.com;
 client-ip=192.0.2.141; helo=mta-21.em.paylio.money; pr=C`,
    },
  },
  tools: {
    // Wave O (R9 playtest): the staff directory, reporter first.
    people: [
      { user: "s.roth", role: "Treasury, administers the Paylio Business wallet (reported the message)" },
    ],
    urls: [
      {
        url: BTN,
        redirects: [
          { url: BTN, status: 302 },
          { url: "https://www.paylio.money/security/activity?utm_source=email&utm_medium=security", status: 302 },
          { url: "https://www.paylio.money/login?next=%2Fsecurity%2Factivity", status: 200 },
        ],
        finalUrl: "https://www.paylio.money/login?next=%2Fsecurity%2Factivity",
        finalTitle: "Log in | Paylio",
        httpRequests: [
          { method: "GET", url: BTN, status: 302, note: "Location: https://www.paylio.money/security/activity?utm_source=email&utm_medium=security" },
          { method: "GET", url: "https://www.paylio.money/security/activity?utm_source=email&utm_medium=security", status: 302, note: "No session cookie; Location: /login?next=%2Fsecurity%2Factivity" },
          { method: "GET", url: "https://www.paylio.money/login?next=%2Fsecurity%2Factivity", status: 200, note: "text/html, 31 KB" },
          { method: "GET", url: "https://static.paylio.money/web/login.8c21f0.js", status: 200, note: "application/javascript, 188 KB" },
        ],
        formAction: "https://www.paylio.money/api/auth/login",
        screenshotNote: "The Paylio login page on www.paylio.money: email box, 'Next' pill button, passkey option. All requests went to paylio.money hosts.",
      },
      {
        url: HELP,
        redirects: [
          { url: HELP, status: 302 },
          { url: "https://www.paylio.money/help/articles/login-alerts", status: 200 },
        ],
        finalUrl: "https://www.paylio.money/help/articles/login-alerts",
        finalTitle: "Why did I get a login alert? | Paylio Help",
        httpRequests: [
          { method: "GET", url: HELP, status: 302, note: "Location on www.paylio.money" },
          { method: "GET", url: "https://www.paylio.money/help/articles/login-alerts", status: 200, note: "text/html, 44 KB" },
        ],
        screenshotNote: "Help article: Paylio sends a login alert whenever a new device or app installation signs in to an account.",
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
        domain: "paylio.money",
        registered: "2015-03-02",
        registrar: "MarkMonitor Inc.",
        registrant: "Paylio Payments Europe S.A.",
        nameServers: ["ns1.paylio.money", "ns2.paylio.money", "ns3.paylio.money"],
        mx: ["10 mx1.paylio.money", "20 mx2.paylio.money"],
        spf: "v=spf1 include:em.paylio.money -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@paylio.money",
        dkim: [{ selector: "pl2026", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0nGrS5IA/BHyHDQLMjVrVlm2DhS7a3XVgelawqKO0qUYSIBmzAZAfqpI03fJxiSMDf3QliC3HSWtj57J/LKfQus1jkJdog0fMQkHsLKrP3dkb8vBvOAx/y+EQq3KGWTjMmHKDlkAQGHVlYoMB5e+DQ8UIAKprSzBjCjEnaOLQZEtkH9vx0qT9nNGYSaiJOoiqsbeISNtd6QwXP64GPLp5Q3aSiC8IeecSt6/Gq5KEVfPKNVN12Buu9MyPOF/MI2ILMbqXKkN8YdGPafMb6uOwbg2KDf+RftF9kHHaT2tTHzFwowCrccGQ+70GcHxDtsRNAWJYOU7HO9Oo3MReTNwrQIDAQAB" }],
        a: ["192.0.2.130"],
        asn: "AS64626 (Paylio Payments Europe S.A., LU)",
        firstSeen: "2015-03-05", lastSeen: "2026-12-08", reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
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
      {
        domain: "em.paylio.money",
        mx: ["10 mta-20.em.paylio.money", "10 mta-21.em.paylio.money"],
        spf: "v=spf1 ip4:192.0.2.136/29 -all",
        a: ["192.0.2.141"],
        asn: "AS64626 (Paylio Payments Europe S.A., LU)",
        firstSeen: "2015-03-05", lastSeen: "2026-12-08", reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
        categories: ["Finance", "Transactional email"],
      },
    ],
    ips: [
      {
        ip: "192.0.2.141",
        asn: "AS64626 (Paylio Payments Europe S.A.)",
        country: "Luxembourg",
        rdns: "mta-21.em.paylio.money",
        category: "Email (transactional)", sharedDomains: 1, reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
      },
    ],
    messageTrace: { recipients: 1, delivered: 1 },
    mailboxSearch: {
      tz: "CET/CEST (Europe/Zurich)",
      rows: [
        { spot: "e1", time: "2026-12-08 08:05:17", recipient: "s.roth@mercavia.ch", sender: "service@paylio.money", subject: "New login to your Paylio account", status: "Delivered (Inbox); reported 08:20", messageId: "<4jk92z3rPKz9xRt@mta-21.em.paylio.money>" },
        { time: "2026-12-01 06:00:41", recipient: "treasury@mercavia.ch", sender: "service@paylio.money", subject: "Your November business wallet statement", status: "Delivered (Inbox)", messageId: "<4dJ3Rp0wXnz2kTb@mta-22.em.paylio.money>" },
        { time: "2026-11-19 14:12:09", recipient: "s.roth@mercavia.ch", sender: "service@paylio.money", subject: "You sent a refund of CHF 84.90", status: "Delivered (Inbox)", messageId: "<4dC8Vw3hMqz6pLs@mta-21.em.paylio.money>" },
        { time: "2026-09-22 10:31:55", recipient: "s.roth@mercavia.ch", sender: "service@paylio.money", subject: "New login to your Paylio account", status: "Delivered (Inbox)", messageId: "<4cT1Hn7bGkz9rWd@mta-23.em.paylio.money>" },
      ],
    },
    businessRecords: [
      {
        spot: "e2",
        system: "Intune device record",
        title: "MV-MOB-0447",
        fields: [
          { k: "Primary user", v: "s.roth@mercavia.ch" },
          { k: "Model / OS", v: "Samsung SM-A566B / Android 16" },
          { k: "Enrolled", v: "2026-12-08 07:41 CET (replaces MV-MOB-0312, retired 2026-12-07)" },
          { k: "Managed apps", v: "Outlook, Teams, Authenticator (installed 07:45; accounts restored from the company backup 07:48), Paylio Business (installed 2026-12-08 07:52 from the managed store)" },
          { k: "Compliance", v: "Compliant" },
          { k: "Last IP address (company Wi-Fi)", v: "10.84.30.47" },
        ],
      },
      {
        // Wave R (R11 playtest, tier2): the provider's own record, opened by typing paylio.money, so the alert's login is tied by value.
        spot: "e4",
        system: "Paylio Business console (www.paylio.money, typed by hand; Settings, Security, Login history)",
        title: "Login history: s.roth@mercavia.ch, last 90 days",
        fields: [
          { k: "2026-12-08 08:04:09 CET", v: "Paylio Business app 7.38.0, Android 16, Samsung SM-A566B; device ID and-5f2c91e0b7d4; IP 198.51.100.214 (Zurich, CH); password and authenticator code; success; new device, login alert sent 08:05" },
          { k: "2026-12-07 08:12:40 CET", v: "Paylio Business app 7.37.1, Android 15, Samsung SM-A546B; device ID and-9a03e6c1f258; IP 198.51.100.214 (Zurich, CH); trusted device; success" },
          { k: "2026-12-05 16:40:11 CET", v: "Web, Edge 159 on Windows; IP 198.51.100.214 (Zurich, CH); password and authenticator code; success" },
          { k: "2026-11-19 14:10:52 CET", v: "Paylio Business app 7.36.0, Android 15, Samsung SM-A546B; device ID and-9a03e6c1f258; IP 198.51.100.214 (Zurich, CH); trusted device; success" },
          { k: "2026-09-22 10:31:20 CEST", v: "Paylio Business app 7.21.2, Android 15, Samsung SM-A546B; device ID and-9a03e6c1f258; IP 198.51.100.214 (Zurich, CH); password and authenticator code; success; new device, login alert sent 10:31" },
          { k: "Other logins in the period", v: "None" },
          { k: "Two-step sign-in", v: "Authenticator app codes; authenticator key unchanged since 2025-03-04" },
        ],
      },
    ],
    proxyTz: "CET (UTC+1)",
    // Wave O (specialist R9): one proxy mode for this company. Managed phones use an explicit proxy, so the app itself
    // sends CONNECT with its own User-Agent header, and the tunnel is not decrypted (one row per tunnel).
    proxySource: "Web proxy: company web gateway, explicit proxy set by device management on every managed phone (each app sends CONNECT host:443 with its own user agent; app tunnels are not decrypted, so the gateway logs one row per tunnel with its byte counts). Traffic from managed devices leaves the company through 198.51.100.214",
    proxyLogs: [
      { time: "2026-12-08 08:03:31", user: "s.roth", host: "MV-MOB-0447", clientIp: "10.84.30.47", method: "CONNECT", url: "api.paylio.money:443", status: 200, bytes: 6418, requestBytes: 2304, action: "allowed", userAgent: "okhttp/4.12.0", category: "Finance" },
      { spot: "e3", time: "2026-12-08 08:04:04", user: "s.roth", host: "MV-MOB-0447", clientIp: "10.84.30.47", method: "CONNECT", url: "api.paylio.money:443", status: 200, bytes: 11872, requestBytes: 4196, action: "allowed", userAgent: "okhttp/4.12.0", category: "Finance" },
    ],
  },
};
