import type { PhishCase } from "../types";

export const case_: PhishCase = {
  id: "sign-in-app-activation",
  title: "Two-step sign-in activation notice",
  channel: "email",
  level: "intermediate",
  org: { name: "Waterschap Lindemaas", sector: "Regional water authority", country: "Netherlands", size: "about 1,100 staff", mailPlatform: "Exchange Online (EU region) with AD FS", domain: "lindemaas.nl" },
  brief:
    "e.vermeulen (Hydrologist) used the Report button in the mail client at 09:12 on a message about her two-step sign-in app. Her note: \"Is this really from Loqvane? Several of us got it, and I don't want to scan a code from an email.\" " +
    "Work the report: decide what it is, mark what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Loqvane",
    fromAddress: "no-reply@notify.loqvane.io",
    fromSpot: "s1",
    to: "e.vermeulen@lindemaas.nl",
    date: "Tue 08/12/2026 08:47",
    dateSpot: "s3",
    subject: "Re-activate Loqvane on your phone by 17 December",
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "[EXTERNAL] This message came from outside Waterschap Lindemaas. Do not click links or open attachments unless you recognise the sender." },
      { spot: "s5", text: "You don't often get email from no-reply@notify.loqvane.io. Learn why this is important" },
    ],
    avatar: "loqvane",
    theme: { page: "#eef0f8", card: "#ffffff", text: "#1f2340", muted: "#6b7094", link: "#3730A3", font: "sans", width: 560, headerBar: "#3730A3" },
    body: [
      { t: "brandmark", spot: "s6", brand: "loqvane", size: 24 },
      { t: "h", inl: [{ t: "spot", spot: "s7", text: "Re-activate two-step sign-in" }] },
      { t: "p", inl: [{ t: "spot", spot: "s8", text: "Hello E. Vermeulen," }] },
      { t: "p", inl: [
        "Waterschap Lindemaas is moving to a new Loqvane configuration as part of its ",
        { t: "spot", spot: "s9", text: "NIS2 information security audit" },
        ". Every account needs to be activated again on the phone you use to sign in.",
      ] },
      { t: "p", inl: ["Scan the code below with your phone to start."] },
      { t: "qr", spot: "s10", payload: "loqvane://activate?org=lindemaas&c=H8RW-3TNE-61VK", caption: "Activation code for e.vermeulen@lindemaas.nl" },
      { t: "p", inl: [{ t: "spot", spot: "s11", text: "Accounts that are not re-activated by Thursday 17 December 17:00 will be locked by your organisation's administrator.", bold: true }] },
      { t: "p", inl: [{ t: "spot", spot: "s12", text: "Keep your phone with the Loqvane app at hand when you start." }] },
      { t: "p", inl: ["Reference: ", { t: "spot", spot: "s13", text: "ICT-SEC-2026-0937" }] },
      { t: "hr" },
      { t: "small", inl: [{ t: "spot", spot: "s14", text: "Sent by Loqvane on behalf of Waterschap Lindemaas." }] },
      { t: "small", inl: [{ t: "spot", spot: "s15", text: "Loqvane B.V., Utrecht. You receive this message because your organisation uses Loqvane for two-step sign-in." }, " ", { t: "link", spot: "s17", text: "Privacy statement", href: "https://www.loqvane.io/privacy" }] },
      { t: "small", inl: [{ t: "spot", spot: "s16", text: "Questions? Contact your organisation's ICT Service Desk (ext. 2400)." }, " ", { t: "link", spot: "s18", text: "Service Desk page", href: "https://www.lindemaas.nl/ict/servicedesk" }] },
    ],
    headerSpots: [
      { spot: "h5", header: "Authentication-Results", match: "spf=pass (sender IP is 192.0.2.163)" },
      { spot: "h1", header: "Return-Path", match: "bounce-r7k2m9@notify.loqvane.io" },
      { spot: "h2", header: "X-MS-Exchange-Organization-AuthAs", match: "Anonymous" },
      { spot: "h3", header: "Received", match: "mta-03.notify.loqvane.io (192.0.2.163)" },
      { spot: "h4", header: "DKIM-Signature", match: "d=loqvane.io" },
    ],
    reportedBy: "e.vermeulen@lindemaas.nl via the Report button in the mail client, Tue 08/12/2026 09:12",
    rawHeaders: `Received: from AM9PR07MB7186.eurprd07.prod.outlook.com (::1) by
 DU0PR07MB9241.eurprd07.prod.outlook.com with HTTPS; Tue, 8 Dec 2026 07:47:22
 +0000
Received: from DB8PR04CA0021.eurprd04.prod.outlook.com (2603:10a6:10:110::31)
 by AM9PR07MB7186.eurprd07.prod.outlook.com (2603:10a6:20b:2d7::14) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10418.9; Tue, 8 Dec
 2026 07:47:21 +0000
Received: from DB1PEPF000509E8.eurprd03.prod.outlook.com
 (2603:10a6:10:110:cafe::2c) by DB8PR04CA0021.outlook.office365.com
 (2603:10a6:10:110::31) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10418.9 via Frontend Transport; Tue,
 8 Dec 2026 07:47:21 +0000
Received: from mta-03.notify.loqvane.io (192.0.2.163) by
 DB1PEPF000509E8.mail.protection.outlook.com (10.167.242.72) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id
 15.20.10418.9 via Frontend Transport; Tue, 8 Dec 2026 07:47:20 +0000
Received: from notifier-2.int.loqvane.io (10.40.8.22) by mta-03.notify.loqvane.io
 with ESMTP id 5c1e8a3f40b2; Tue, 8 Dec 2026 07:47:19 +0000
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=loqvane.io;
	s=lq2026; t=1796716039;
	bh=G/BsiJw8tZ1md4eepHdKGqQzrdHecT3iryXo1Hmv8/s=;
	h=From:To:Subject:Date:Message-ID:MIME-Version:Content-Type;
	b=hOm8vsKFKvulCZFfPqEUh3H7OahW476lEtKDCU+qE7a4PUVD7h/FPlBYSXjqOTLq
	 2shb/6IMvPgcCQOLQORARtkfsbzTWRcFO+0GX3o3eF4GPUm8JtM0N+lo5ooAR8W9sTeRMNc
	 PoADt2YaAvutsW7KBGeI/SEjcYE0Qk3bR854+aqVwp1R6Dcc47PMkd1b61ibkXKnr99Eq5g
	 6XQzL5hCwww58zEi7xlo6sO+B2gHQ92boZuoBgjfyCFIEaIwS1OMchINAWLwDa89HfU67Z8
	 fKZDrimLWPa7oFjPvTwdH3SiIze1DUIG3xYNEfUoMVYWC6ralsM1aT0qJqz+9EC5A==
From: Loqvane <no-reply@notify.loqvane.io>
To: e.vermeulen@lindemaas.nl
Subject: Re-activate Loqvane on your phone by 17 December
Date: Tue, 8 Dec 2026 07:47:19 +0000
Message-ID: <rc-2026-12.e.vermeulen.5c1e8a3f@notify.loqvane.io>
MIME-Version: 1.0
Content-Type: multipart/related;
	boundary="lq-mixed-8d2f61c0a7e4"
Return-Path: <bounce-r7k2m9@notify.loqvane.io>
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 07:47:21.0934
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 5c1e8a3f-40b2-4d71-9e06-08df54ff7d47
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: 3b8d0f42-71c6-4e2a-9a15-c4e07d28b913:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 DB1PEPF000509E8:EE_|AM9PR07MB7186:EE_|DU0PR07MB9241:EE_
X-MS-Exchange-Organization-AuthSource:
 DB1PEPF000509E8.eurprd03.prod.outlook.com
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: 5c1e8a3f-40b2-4d71-9e06-08df54ff7d47
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|82310400026|376014|61400799027;
X-Forefront-Antispam-Report:
 CIP:192.0.2.163;CTRY:NL;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mta-03.notify.loqvane.io;PTR:mta-03.notify.loqvane.io;CAT:NONE;SFS:(13230040)(82310400026)(376014)(61400799027);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 07:47:20.7741
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: 5c1e8a3f-40b2-4d71-9e06-08df54ff7d47
X-MS-Exchange-CrossTenant-Id: 3b8d0f42-71c6-4e2a-9a15-c4e07d28b913
X-MS-Exchange-CrossTenant-AuthSource:
 DB1PEPF000509E8.eurprd03.prod.outlook.com
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: AM9PR07MB7186
X-MS-Exchange-Transport-EndToEndLatency: 00:00:02.6419085
X-MS-Exchange-Processed-By-BccFoldering: 15.20.10418.009
X-Microsoft-Antispam-Mailbox-Delivery:
 ucf:0;jmr:0;auth:0;dest:I;ENG:(910001)(944506478)(944626604)(920097)(930097)(3100021)(140003);`,
    gateway: {
      mxHop: "DB1PEPF000509E8.mail.protection.outlook.com",
      stamp: `Authentication-Results: spf=pass (sender IP is 192.0.2.163)
 smtp.mailfrom=notify.loqvane.io; dkim=pass (signature was verified)
 header.d=loqvane.io;dmarc=pass action=none
 header.from=notify.loqvane.io;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of notify.loqvane.io
 designates 192.0.2.163 as permitted sender) receiver=protection.outlook.com;
 client-ip=192.0.2.163; helo=mta-03.notify.loqvane.io; pr=C`,
    },
  },
  tools: {
    people: [
      { user: "e.vermeulen", role: "Hydrologist (reported the message)" },
      { user: "d.smit", role: "Dike inspector" },
      { user: "h.jansen", role: "Permit officer" },
      { user: "ict-beheer", role: "ICT administrators' shared account (Loqvane admin console)" },
    ],
    urls: [
      {
        url: "https://www.loqvane.io/privacy",
        redirects: [{ url: "https://www.loqvane.io/privacy", status: 200 }],
        finalUrl: "https://www.loqvane.io/privacy",
        finalTitle: "Privacy statement | Loqvane",
        httpRequests: [{ method: "GET", url: "https://www.loqvane.io/privacy", status: 200, note: "text/html, 38 KB" }],
        screenshotNote: "Loqvane's own privacy statement on www.loqvane.io. All requests went to loqvane.io hosts.",
      },
      {
        url: "https://www.lindemaas.nl/ict/servicedesk",
        redirects: [{ url: "https://www.lindemaas.nl/ict/servicedesk", status: 200 }],
        finalUrl: "https://www.lindemaas.nl/ict/servicedesk",
        finalTitle: "ICT Service Desk | Waterschap Lindemaas",
        httpRequests: [{ method: "GET", url: "https://www.lindemaas.nl/ict/servicedesk", status: 200, note: "text/html, 24 KB" }],
        screenshotNote: "The authority's own Service Desk page on www.lindemaas.nl: opening hours, ext. 2400, and a notice about the Loqvane re-activation until 17 December.",
      },
    ],
    domains: [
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
      {
        domain: "lindemaas.nl",
        registered: "2001-09-14",
        registrar: "Hostnet B.V.",
        registrant: "Waterschap Lindemaas",
        nameServers: ["ns1-04.azure-dns.com", "ns2-04.azure-dns.net"],
        mx: ["0 lindemaas-nl.mail.protection.outlook.com"],
        spf: "v=spf1 include:spf.protection.outlook.com -all",
        dmarc: "v=DMARC1; p=reject; pct=100; rua=mailto:dmarc-reports@lindemaas.nl",
        a: ["198.51.100.40"],
        asn: "AS64581 (Waterschap Lindemaas)",
        firstSeen: "2001-09-20", lastSeen: "2026-12-08", reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
        categories: ["Government"],
      },
      {
        domain: "notify.loqvane.io",
        mx: ["10 mx1.loqvane.io"],
        spf: "v=spf1 ip4:192.0.2.160/28 -all",
        a: ["192.0.2.163"],
        asn: "AS64639 (Loqvane B.V., NL)",
        firstSeen: "2015-06-02", lastSeen: "2026-12-08", reputation: [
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
        ip: "192.0.2.163",
        asn: "AS64639 (Loqvane B.V.)",
        country: "Netherlands",
        rdns: "mta-03.notify.loqvane.io",
        category: "Email (transactional)", sharedDomains: 1, firstSeen: "2016-03-01", lastSeen: "2026-12-08", reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
      },
    ],
    messageTrace: { recipients: 1086, delivered: 1086 },
    businessRecords: [
      {
        spot: "e10",
        system: "ICT change management (change record)",
        title: "ICT-SEC-2026-0937: Move two-step sign-in to the new Loqvane configuration",
        fields: [
          { k: "Reason", v: "NIS2 audit action 14: number matching on every push and a new Loqvane tenant in the EU region" },
          { k: "Status", v: "Approved by the change board 2026-11-24; in progress" },
          { k: "Window", v: "2026-12-08 08:45 to 2026-12-17 17:00" },
          { k: "How", v: "Loqvane mails every user an activation code from no-reply@notify.loqvane.io on 8 December. Users scan it inside the Loqvane app on the phone they already use. Accounts not re-activated by 17 December 17:00 are locked until the Service Desk resets them." },
          { k: "Owner", v: "ICT security officer" },
        ],
      },
      {
        spot: "e11",
        system: "Intranet news (published 2026-12-03 by ICT)",
        title: "Two-step sign-in: re-activate Loqvane between 8 and 17 December",
        fields: [
          { k: "What you get", v: "On Tuesday 8 December a mail from Loqvane (no-reply@notify.loqvane.io) with a QR code. It shows the [EXTERNAL] banner like all outside mail." },
          { k: "What you do", v: "Open the Loqvane app on your phone, choose 'Re-activate' and scan the code from inside the app. Your phone camera alone will not open it." },
          { k: "Deadline", v: "Thursday 17 December 17:00; after that the Service Desk (ext. 2400) resets your account" },
          { k: "Reference", v: "Change ICT-SEC-2026-0937" },
        ],
      },
      {
        spot: "e12",
        system: "Loqvane admin console, Campaigns (opened by typing the console address)",
        title: "Re-activation campaign RC-2026-12",
        fields: [
          { k: "Started", v: "2026-12-08 08:45 by ict-beheer@lindemaas.nl" },
          { k: "Linked change", v: "ICT-SEC-2026-0937" },
          { k: "Mails sent", v: "1,086 from no-reply@notify.loqvane.io, 08:46 to 08:52" },
          { k: "Re-activated so far", v: "214 of 1,086, all by app scan on a device already registered to the same user" },
          { k: "Activations from a web session", v: "0" },
        ],
      },
    ],
    mailboxSearch: {
      tz: "CET (UTC+1)",
      total: 1086,
      rows: [
        { spot: "e1", time: "2026-12-08 08:47:21", recipient: "e.vermeulen@lindemaas.nl", sender: "no-reply@notify.loqvane.io", subject: "Re-activate Loqvane on your phone by 17 December", status: "Delivered", messageId: "<rc-2026-12.e.vermeulen.5c1e8a3f@notify.loqvane.io>" },
        { spot: "e2", time: "2026-12-08 08:47:23", recipient: "d.smit@lindemaas.nl", sender: "no-reply@notify.loqvane.io", subject: "Re-activate Loqvane on your phone by 17 December", status: "Delivered", messageId: "<rc-2026-12.d.smit.5c1e8a41@notify.loqvane.io>" },
        { spot: "e3", time: "2026-12-08 08:47:26", recipient: "h.jansen@lindemaas.nl", sender: "no-reply@notify.loqvane.io", subject: "Re-activate Loqvane on your phone by 17 December", status: "Delivered", messageId: "<rc-2026-12.h.jansen.5c1e8a44@notify.loqvane.io>" },
        { spot: "e4", time: "2026-12-03 11:02:40", recipient: "allstaff@lindemaas.nl", sender: "ict@lindemaas.nl", subject: "Two-step sign-in: re-activate Loqvane between 8 and 17 December", status: "Delivered", messageId: "<7a3c91e0d5b84f62@lindemaas.nl>" },
      ],
    },
    signInLog: {
      source: "AD FS (events 1200 and 1203, session = the event's ActivityId; the MFA step is the Loqvane adapter) and the Loqvane admin console device log (session = Loqvane request ID)",
      tz: "CET (UTC+1)",
      rows: [
        { spot: "e5", time: "2026-12-08 08:58:12", user: "d.smit@lindemaas.nl", app: "Loqvane admin console (device log)", eventType: "Device re-activated: Android SM-A356B, Loqvane app 6.2 (same device, registered 2024-05-13); code scanned in the app", outcome: "Success", clientIp: "198.51.100.42", userAgent: "Loqvane/6.2.0 (Android 16; SM-A356B)", sessionId: "8b41d0e7-3c95-4a2f-b6d8-e07f19c5a243", asn: "AS64581 (Waterschap Lindemaas)", location: "Roermond, NL" },
        { spot: "e6", time: "2026-12-08 09:03:47", user: "h.jansen@lindemaas.nl", app: "Loqvane admin console (device log)", eventType: "Device re-activated: iPhone 14, Loqvane app 6.2 (same device, registered 2025-01-20); code scanned in the app", outcome: "Success", clientIp: "198.51.100.42", userAgent: "Loqvane/6.2.0 (iOS 18.6.2; iPhone14,7)", sessionId: "f0c27e95-6a14-4d8b-93e1-5b2d07a8c6f3", asn: "AS64581 (Waterschap Lindemaas)", location: "Roermond, NL" },
        { spot: "e7", time: "2026-12-08 09:05:27", user: "h.jansen@lindemaas.nl", app: "Loqvane admin console (device log)", eventType: "Push answered: sent to 1 device, iPhone 14 (registered 2025-01-20); approved with number match. Sign-in request from 198.51.100.42", outcome: "Approved", clientIp: "198.51.100.42", userAgent: "Loqvane/6.2.0 (iOS 18.6.2; iPhone14,7)", sessionId: "4e7a2c90-1b6d-48f3-a5e9-d83f20b6c17e", asn: "AS64581 (Waterschap Lindemaas)", location: "Roermond, NL" },
        { spot: "e8", time: "2026-12-08 09:05:30", user: "h.jansen@lindemaas.nl", app: "Microsoft 365 (relying party urn:federation:MicrosoftOnline)", eventType: "Token issued (1200)", outcome: "Success; MFA performed: Loqvane adapter (push, number matched)", clientIp: "198.51.100.42", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0", sessionId: "2d9e6b04-a7c1-4f35-8e20-c6b391f0d7a8", asn: "AS64581 (Waterschap Lindemaas)", location: "Roermond, NL" },
        { spot: "e9", time: "2026-12-08 09:08:52", user: "e.vermeulen@lindemaas.nl", app: "Loqvane admin console (device log)", eventType: "Push answered: sent to 1 device, Android SM-S921B (registered 2024-11-04); approved on SM-S921B. Sign-in request from 198.51.100.42", outcome: "Approved", clientIp: "198.51.100.42", userAgent: "Loqvane/6.2.0 (Android 16; SM-S921B)", sessionId: "6c0d8f31-e2a7-45b9-9f14-7a3e5c02d8b6", asn: "AS64581 (Waterschap Lindemaas)", location: "Roermond, NL" },
        { spot: "e13", time: "2026-12-08 09:08:55", user: "e.vermeulen@lindemaas.nl", app: "Microsoft 365 (relying party urn:federation:MicrosoftOnline)", eventType: "Token issued (1200)", outcome: "Success; MFA performed: Loqvane adapter (push)", clientIp: "198.51.100.42", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0", sessionId: "a5f3d817-90e2-4c6b-b74a-1e08c9d26f5b", asn: "AS64581 (Waterschap Lindemaas)", location: "Roermond, NL" },
      ],
    },
  },
};
