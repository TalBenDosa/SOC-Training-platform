import type { PhishCase } from "../types";

const SHOP = "https://click.kadeo-supply.com/c/eJxNjrEOgjAQhl-l6U5bSqH0IS?u=8f2kq7";
const QUOTE = "https://click.kadeo-supply.com/c/eJxNjrEOgjAQhl-l6U5bSqH0IT?u=8f2kq7";
/** The same button in t.wagenknecht's copy: every recipient gets an own click token. */
const SHOP_TW = "https://click.kadeo-supply.com/c/eJxNjrEOgjAQhl-p4Q7dNqUwRMf?u=3vr6wd";
const UNSUB = "https://unsub.sendrift.net/u/8f2kq7?e=f.brenner%40kessring-ingenieure.de";
const PRIVACY = "https://kadeo-supply.com/privacy";

export const case_: PhishCase = {
  id: "ergonomic-chair-sale",
  title: "Office furniture offer",
  channel: "email",
  level: "intermediate",
  org: { name: "Kessring Ingenieure", sector: "Engineering consultancy (building services)", country: "Germany", size: "about 220 staff", mailPlatform: "Exchange Online (Germany region)", domain: "kessring-ingenieure.de" },
  brief:
    "f.brenner (Project Engineer) used the Report button in the mail client at 10:20 on a message offering office chairs. " +
    "Work the report: decide what it is, mark what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Kadeo Office Supply",
    fromAddress: "deals@kadeo-supply.com",
    fromSpot: "s1",
    to: "f.brenner@kessring-ingenieure.de",
    date: "Tue 08/12/2026 10:02",
    dateSpot: "s3",
    subject: "Winter Office Sale: up to 60% off ergonomic chairs, this week only",
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "EXTERNAL EMAIL: This message was sent from outside Kessring Ingenieure. Treat links and attachments with care." },
      { spot: "s5", text: "You don't often get email from deals@kadeo-supply.com. Learn why this is important" },
    ],
    body: [
      { t: "logo", spot: "s6", brand: "Kadeo", color: "#e4572e", sub: "Office Supply" },
      { t: "h", inl: [{ t: "spot", spot: "s7", text: "Winter Office Sale: up to 60% off ergonomic chairs" }] },
      { t: "p", inl: [{ t: "spot", spot: "s8", text: "Hello," }] },
      { t: "p", inl: [
        "Give your team a better working day. This week we are clearing our warehouse stock of ergonomic office chairs, standing desks and monitor arms, with ",
        { t: "spot", spot: "s9", text: "up to 60% off list prices", bold: true },
        " and free delivery across Germany on orders over EUR 300.",
      ] },
      { t: "table", rows: [
        [[{ t: "b", text: "Model" }], [{ t: "b", text: "List price" }], [{ t: "b", text: "Sale price" }]],
        [["ErgoFlex Pro mesh chair"], ["EUR 549"], [{ t: "spot", spot: "s10", text: "EUR 219" }]],
        [["Kadeo Task 300 chair"], ["EUR 289"], ["EUR 149"]],
        [["SitStand Duo desk frame"], ["EUR 699"], ["EUR 389"]],
        [["Dual monitor arm"], ["EUR 159"], ["EUR 69"]],
      ] },
      { t: "button", spot: "s11", text: "Shop the sale", href: SHOP, color: "#e4572e" },
      { t: "p", inl: [{ t: "spot", spot: "s12", text: "Offer ends Sunday 13 December at midnight or while stock lasts." }] },
      { t: "p", inl: [
        "Need 20 chairs or more for a new site? ",
        { t: "link", spot: "s13", text: "Ask for a business quote", href: QUOTE },
        " and our team will call you back.",
      ] },
      { t: "p", inl: ["Kind regards,"] },
      { t: "p", inl: [{ t: "spot", spot: "s14", text: "The Kadeo Sales Team", bold: true }] },
      { t: "hr" },
      { t: "small", inl: [
        { t: "spot", spot: "s15", text: "You can stop Kadeo offers at any time." },
        " ",
        { t: "link", spot: "s16", text: "Unsubscribe", href: UNSUB },
        " | ",
        { t: "link", spot: "s17", text: "Privacy policy", href: PRIVACY },
      ] },
      { t: "small", inl: [{ t: "spot", spot: "s18", text: "Kadeo Supply GmbH, Hafenstrasse 12, 20457 Hamburg, Germany. Managing director: Lena Kadow. Register court Hamburg HRB 158822." }] },
    ],
    headerSpots: [
      { spot: "h6", header: "Authentication-Results", match: "spf=pass (sender IP is 198.51.100.202)" },
      { spot: "h1", header: "Received", match: "mta202.sendrift.net (198.51.100.202)" },
      { spot: "h2", header: "X-Microsoft-Antispam", match: "BCL:6" },
      { spot: "h3", header: "List-Unsubscribe", match: "<https://unsub.sendrift.net/u/8f2kq7" },
      { spot: "h4", header: "Precedence", match: "bulk" },
      { spot: "h5", header: "Return-Path", match: "bounce-8f2kq7@bounce.kadeo-supply.com" },
    ],
    reportedBy: "f.brenner@kessring-ingenieure.de via the Report button in the mail client, Tue 08/12/2026 10:20",
    rawHeaders: `Received: from FR2P281MB2563.DEUP281.PROD.OUTLOOK.COM (::1) by
 BEZP281MB3311.DEUP281.PROD.OUTLOOK.COM with HTTPS; Tue, 8 Dec 2026 09:02:14
 +0000
Received: from FR3P281CA0102.DEUP281.PROD.OUTLOOK.COM (2603:10a6:d10:7c::14)
 by FR2P281MB2563.DEUP281.PROD.OUTLOOK.COM (2603:10a6:d10:58::9) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10424.17; Tue, 8 Dec
 2026 09:02:13 +0000
Received: from FR2PEPF00000A3C.DEUP281.PROD.OUTLOOK.COM
 (2603:10a6:d10:7c:cafe::1f) by FR3P281CA0102.outlook.office365.com
 (2603:10a6:d10:7c::14) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10424.17 via Frontend Transport; Tue,
 8 Dec 2026 09:02:13 +0000
Received: from mta202.sendrift.net (198.51.100.202) by
 FR2PEPF00000A3C.mail.protection.outlook.com (10.167.243.12) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id
 15.20.10424.17 via Frontend Transport; Tue, 8 Dec 2026 09:02:12 +0000
Received: by mta202.sendrift.net id 7Kq2Hx0001Zb for <f.brenner@kessring-ingenieure.de>;
 Tue, 8 Dec 2026 09:02:09 +0000 (UTC)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=kadeo-supply.com;
	s=sr1; t=1796720529; h=from:to:subject:date:message-id:list-unsubscribe:
	list-unsubscribe-post:mime-version:content-type;
	bh=6rOJIId8y+W8DupSIEkicFbu4gP4q0owRU00/NqDvp0=;
	b=N15928sRnl1ughFJB/HDv01N3qP/xyr4RoUqfu7aCZ6Ka30gPv0Ctx+P56i9
	 BIFQoVAJi8YI5H+WbEBQuuubuTTmiTM9/9d6Ky9Lg84VETWu95+6wrqI4RDPcq/M9olU0Xgk
	 s0Rssnvpol76y0M/NKhFW0A87QAQo39KpcyYtC66HyPjgSDUAn4eDwYRfrIxF+ogi/OdiKkw
	 1T+SM5CVEimC8PnCbFb3EwvsY5HbM+2APDI0H8ajSJfyTO2s5+nTPKmSZhUVJKBqP71h3gmR
	 w0fScjS1eBrWhkzoKS5XDRiWRM1f+Ya4e9w+cU/yRzLq+E6LqPZkvTWifnBPLnBVWg==
From: Kadeo Office Supply <deals@kadeo-supply.com>
To: f.brenner@kessring-ingenieure.de
Subject: Winter Office Sale: up to 60% off ergonomic chairs, this week only
Date: Tue, 08 Dec 2026 09:02:09 +0000
Message-ID: <7Kq2Hx0001Zb.winter-sale-2026.a8f3@sendrift.net>
List-Unsubscribe: <https://unsub.sendrift.net/u/8f2kq7?e=f.brenner%40kessring-ingenieure.de>,
 <mailto:unsub-8f2kq7@bounce.kadeo-supply.com>
List-Unsubscribe-Post: List-Unsubscribe=One-Click
Precedence: bulk
Feedback-ID: winter-sale-2026:kadeo:sendrift
X-Sendrift-Campaign: winter-sale-2026
MIME-Version: 1.0
Content-Type: multipart/alternative;
	boundary="=_sr_4b1e0c77a2"
Return-Path: <bounce-8f2kq7@bounce.kadeo-supply.com>
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 09:02:13.1410
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 b2e7d410-6c3a-4f81-0e92-08df5509f26a
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: 212ea872-3788-4228-bd62-e8d735fc13b4:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 FR2PEPF00000A3C:EE_|FR2P281MB2563:EE_|BEZP281MB3311:EE_
X-MS-Exchange-Organization-AuthSource:
 FR2PEPF00000A3C.DEUP281.PROD.OUTLOOK.COM
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: b2e7d410-6c3a-4f81-0e92-08df5509f26a
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:6;ARA:13230040|1800799024|376014|69100299015;
X-Forefront-Antispam-Report:
 CIP:198.51.100.202;CTRY:IE;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mta202.sendrift.net;PTR:mta202.sendrift.net;CAT:NONE;SFS:(13230040)(1800799024)(376014)(69100299015);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 09:02:12.2127
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: b2e7d410-6c3a-4f81-0e92-08df5509f26a
X-MS-Exchange-CrossTenant-Id: 212ea872-3788-4228-bd62-e8d735fc13b4
X-MS-Exchange-CrossTenant-AuthSource:
 FR2PEPF00000A3C.DEUP281.PROD.OUTLOOK.COM
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: FR2P281MB2563
X-MS-Exchange-Transport-EndToEndLatency: 00:00:01.6620148
X-MS-Exchange-Processed-By-BccFoldering: 15.20.10424.017
X-Microsoft-Antispam-Mailbox-Delivery:
 ucf:0;jmr:0;auth:0;dest:I;ENG:(910001)(944506478)(944626604)(920097)(930097)(3100021)(140003);`,
    gateway: {
      mxHop: "FR2PEPF00000A3C.mail.protection.outlook.com",
      stamp: `Authentication-Results: spf=pass (sender IP is 198.51.100.202)
 smtp.mailfrom=bounce.kadeo-supply.com; dkim=pass (signature was verified)
 header.d=kadeo-supply.com;dmarc=pass action=none
 header.from=kadeo-supply.com;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of bounce.kadeo-supply.com
 designates 198.51.100.202 as permitted sender)
 receiver=protection.outlook.com; client-ip=198.51.100.202;
 helo=mta202.sendrift.net; pr=C`,
    },
  },
  tools: {
    people: [
      { user: "f.brenner", role: "Project engineer (reported the message)" },
      { user: "t.wagenknecht", role: "Building services design engineer" },
    ],
    urls: [
      {
        url: SHOP,
        redirects: [
          { url: SHOP, status: 302 },
          { url: "https://www.kadeo-supply.com/sale/office-chairs?utm_source=sendrift&utm_medium=email&utm_campaign=winter-sale-2026", status: 200 },
        ],
        finalUrl: "https://www.kadeo-supply.com/sale/office-chairs?utm_source=sendrift&utm_medium=email&utm_campaign=winter-sale-2026",
        finalTitle: "Office chairs sale | Kadeo Office Supply",
        httpRequests: [
          { method: "GET", url: SHOP, status: 302, note: "Server: sendrift-click; Location on www.kadeo-supply.com" },
          { method: "GET", url: "https://www.kadeo-supply.com/sale/office-chairs?utm_source=sendrift&utm_medium=email&utm_campaign=winter-sale-2026", status: 200, note: "text/html, 96 KB" },
          { method: "GET", url: "https://www.kadeo-supply.com/static/shop.js", status: 200, note: "application/javascript, 74 KB" },
        ],
        screenshotNote: "A web shop category page with chairs, prices and a basket button. Password fields: 0. Files downloaded: 0. Hosts requested: kadeo-supply.com hosts only.",
      },
      {
        url: QUOTE,
        redirects: [
          { url: QUOTE, status: 302 },
          { url: "https://www.kadeo-supply.com/business-quote?utm_source=sendrift&utm_medium=email&utm_campaign=winter-sale-2026", status: 200 },
        ],
        finalUrl: "https://www.kadeo-supply.com/business-quote?utm_source=sendrift&utm_medium=email&utm_campaign=winter-sale-2026",
        finalTitle: "Business quote | Kadeo Office Supply",
        httpRequests: [
          { method: "GET", url: QUOTE, status: 302, note: "Server: sendrift-click; Location on www.kadeo-supply.com" },
          { method: "GET", url: "https://www.kadeo-supply.com/business-quote?utm_source=sendrift&utm_medium=email&utm_campaign=winter-sale-2026", status: 200, note: "text/html, 31 KB" },
        ],
        formAction: "https://www.kadeo-supply.com/business-quote/send",
        screenshotNote: "A contact form for company name, number of seats and a phone number. No password field.",
      },
      {
        url: UNSUB,
        finalUrl: UNSUB,
        finalTitle: "You have been unsubscribed | Kadeo",
        httpRequests: [{ method: "GET", url: UNSUB, status: 200, note: "text/html, 4 KB" }],
        screenshotNote: "A plain confirmation page on unsub.sendrift.net with the Kadeo logo: 'f.brenner@kessring-ingenieure.de will no longer receive Kadeo offers.' Small print: 'Unsubscribe handled by Sendrift for Kadeo Supply GmbH.'",
      },
      {
        url: PRIVACY,
        finalUrl: PRIVACY,
        finalTitle: "Privacy policy | Kadeo Office Supply",
        httpRequests: [{ method: "GET", url: PRIVACY, status: 200, note: "text/html, 38 KB" }],
        screenshotNote: "The shop's privacy policy page, naming Sendrift as the email service provider.",
      },
    ],
    domains: [
      {
        domain: "kadeo-supply.com",
        registered: "2017-02-14",
        registrar: "Key-Systems GmbH",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.kadeo-supply.com", "ns2.kadeo-supply.com"],
        mx: ["10 mx1.kadeo-supply.com", "20 mx2.kadeo-supply.com"],
        spf: "v=spf1 mx include:_spf.sendrift.net -all",
        dmarc: "v=DMARC1; p=none; rua=mailto:dmarc@kadeo-supply.com",
        dkim: [{ selector: "sr1", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuBI6hsLHE4lgyD2C82P5GT3dxQAJc+ZWUMiLIWwYjofb7HVQBUFT1xZFRVVc2H/aChJ4R0jXSYky7DN2xG5UFsdFc0mvHYby0vZOuMSoeqCamhQmjOi86qRrltSUohahs9xZNSeoScOjsRnp8pspqgHfsmBjBXDqN+UeXzCQnsg4L6IqjGeyYILIunxcPhTgAo6Jw8nejsNlM81RUpY25EjwiOXBpL5fYjAa8wMzYVBp32BTR4+y8vhLYQLBV13U4YQm5EqJCYlG3OHNLcoQ3ITvLysUb6PkjSs3V859LDaTNUTbZlriTCwTiUyhRKBCdasa1G2bFSYco57kLVpEmQIDAQAB" }],
        a: ["198.51.100.18"],
        asn: "AS64515 (Nordwerk Hosting GmbH, DE)",
        lastSeen: "2026-12-08", reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo", note: "Bulk sender; recipient complaints since 2025" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
        categories: ["Shopping", "Bulk email"],
        firstSeen: "2017-03-01",
        cert: {
          issuer: "Let's Encrypt YR1",
          subject: "CN=kadeo-supply.com",
          san: ["kadeo-supply.com", "www.kadeo-supply.com", "click.kadeo-supply.com"],
          notBefore: "2026-10-20T08:14:02Z",
          notAfter: "2027-01-18T08:14:01Z",
        },
      },
      {
        domain: "bounce.kadeo-supply.com",
        mx: ["10 mx.bounce.sendrift.net"],
        spf: "v=spf1 include:_spf.sendrift.net -all",
        asn: "AS64600 (Sendrift Ltd., IE)",
        firstSeen: "2017-03-01", lastSeen: "2026-12-08", reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
        categories: ["Email service provider bounce domain"],
      },
      {
        domain: "sendrift.net",
        registered: "2013-07-22",
        registrar: "Gandi SAS",
        registrant: "Sendrift Ltd.",
        nameServers: ["ns1.sendrift.net", "ns2.sendrift.net"],
        mx: ["10 mx.bounce.sendrift.net"],
        spf: "v=spf1 include:_spf.sendrift.net -all",
        dkim: [{ selector: "esp1", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsGk0dRfXdCuFXwNuRd9WL25fCMaek+UCUWogGI/LNfuvGbaOSirm0xfWrviP6Cf8Ty4DbP12LmjQhtwF8ZakStbUikMDr1Xv+t6VjcZ6g+v6YCcqgingwDPdL1dxzWWBu9OeAkXbhysN2CMNHa5jz55oNomoXQAC3lA+QfpzZEEil3zVUH6sfMeltkQpomYYakHfexWwj5kUxaLaSHbcJ+2/ls/lU426Fb2fSuNEDmbRCoVLn6T0JRou5ScjXjaJDX5b+H/bkeulQEB8ds02JAhUx3BW2C7R3p81nNkzYqoRjt71dkmZ/kffZFuf9JxtthpRyYXrZVCTLVtf4kc5OQIDAQAB" }],
        asn: "AS64600 (Sendrift Ltd., IE)",
        firstSeen: "2013-07-25", lastSeen: "2026-12-08", reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
        categories: ["Email marketing service"],
      },
      {
        domain: "unsub.sendrift.net",
        a: ["198.51.100.196"],
        asn: "AS64600 (Sendrift Ltd., IE)",
        firstSeen: "2013-07-25", lastSeen: "2026-12-08",
        categories: ["Email marketing service"],
        cert: {
          issuer: "Sectigo RSA Domain Validation Secure Server CA",
          subject: "CN=unsub.sendrift.net",
          san: ["unsub.sendrift.net"],
          notBefore: "2026-09-14T00:00:00Z",
          notAfter: "2027-03-28T23:59:59Z",
        },
        reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
      },
      {
        domain: "_spf.sendrift.net",
        spf: "v=spf1 ip4:198.51.100.200/29 -all",
        lastSeen: "2026-12-08", reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
        categories: ["Email service provider"],
      },
    ],
    ips: [
      {
        ip: "198.51.100.202",
        asn: "AS64600 (Sendrift Ltd.)",
        country: "Ireland",
        rdns: "mta202.sendrift.net",
        category: "Email service provider", sharedDomains: 0, reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch", note: "Shared email service provider outbound pool" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
      },
    ],
    messageTrace: { recipients: 187, delivered: 187 },
    mailboxSearch: {
      tz: "CET (UTC+1)",
      total: 187,
      rows: [
        { spot: "e1", time: "2026-12-08 10:02:12", recipient: "f.brenner@kessring-ingenieure.de", sender: "deals@kadeo-supply.com", subject: "Winter Office Sale: up to 60% off ergonomic chairs, this week only", status: "Delivered", messageId: "<7Kq2Hx0001Zb.winter-sale-2026.a8f3@sendrift.net>" },
        { spot: "e2", time: "2026-12-08 10:02:15", recipient: "info@kessring-ingenieure.de", sender: "deals@kadeo-supply.com", subject: "Winter Office Sale: up to 60% off ergonomic chairs, this week only", status: "Delivered", messageId: "<7Kq2Hx0001Zc.winter-sale-2026.a8f3@sendrift.net>" },
        { spot: "e9", time: "2026-12-08 10:04:51", recipient: "einkauf@kessring-ingenieure.de", sender: "deals@kadeo-supply.com", subject: "Winter Office Sale: up to 60% off ergonomic chairs, this week only", status: "Delivered", messageId: "<7Kq2Hx0002Mf.winter-sale-2026.a8f3@sendrift.net>" },
        { spot: "e10", time: "2026-12-08 10:11:37", recipient: "t.wagenknecht@kessring-ingenieure.de", sender: "deals@kadeo-supply.com", subject: "Winter Office Sale: up to 60% off ergonomic chairs, this week only", status: "Delivered", messageId: "<7Kq2Hx0004Rw.winter-sale-2026.a8f3@sendrift.net>" },
        { spot: "e3", time: "2026-12-08 10:19:02", recipient: "karriere@kessring-ingenieure.de", sender: "deals@kadeo-supply.com", subject: "Winter Office Sale: up to 60% off ergonomic chairs, this week only", status: "Delivered", messageId: "<7Kq2Hx0007Bt.winter-sale-2026.a8f3@sendrift.net>" },
        { spot: "e4", time: "2026-11-10 09:47:33", recipient: "f.brenner@kessring-ingenieure.de", sender: "deals@kadeo-supply.com", subject: "Autumn clearance: monitor arms from EUR 49", status: "Delivered", messageId: "<5Hm1Pq0003Kd.autumn-clearance-2026.c17e@sendrift.net>" },
      ],
    },
    proxyTz: "CET (UTC+1)",
    proxyLogs: [
      { spot: "e7", time: "2026-12-08 10:12:09", user: "f.brenner", host: "KI-NB-0077", clientIp: "10.22.0.77", method: "GET", url: SHOP, status: 302, location: "https://www.kadeo-supply.com/sale/office-chairs?utm_source=sendrift&utm_medium=email&utm_campaign=winter-sale-2026", bytes: 388, action: "allowed", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0", category: "Shopping" },
      { spot: "e8", time: "2026-12-08 10:12:10", user: "f.brenner", host: "KI-NB-0077", clientIp: "10.22.0.77", method: "GET", url: "https://www.kadeo-supply.com/sale/office-chairs?utm_source=sendrift&utm_medium=email&utm_campaign=winter-sale-2026", status: 200, bytes: 97116, action: "allowed", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0", category: "Shopping" },
      { spot: "e5", time: "2026-12-08 10:14:52", user: "t.wagenknecht", host: "KI-NB-0141", clientIp: "10.22.1.41", method: "GET", url: SHOP_TW, status: 302, location: "https://www.kadeo-supply.com/sale/office-chairs?utm_source=sendrift&utm_medium=email&utm_campaign=winter-sale-2026", bytes: 391, action: "allowed", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0", category: "Shopping" },
      { spot: "e6", time: "2026-12-08 10:14:53", user: "t.wagenknecht", host: "KI-NB-0141", clientIp: "10.22.1.41", method: "GET", url: "https://www.kadeo-supply.com/sale/office-chairs?utm_source=sendrift&utm_medium=email&utm_campaign=winter-sale-2026", status: 200, bytes: 98642, action: "allowed", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0", category: "Shopping" },
    ],
    businessRecords: [
      {
        spot: "e11",
        system: "CRM (customers, prospects and contacts), search run 2026-12-08 10:31",
        title: "Search: \"Kadeo\" and the email domain kadeo-supply.com",
        fields: [
          { k: "Fields searched", v: "Company name, email domain, website, notes" },
          { k: "Companies found", v: "0" },
          { k: "Contacts found", v: "0" },
          { k: "Newsletter and event sign-ups logged for staff", v: "0 for kadeo-supply.com (the list holds 41 entries for other senders)" },
          { k: "Activities (calls, meetings, mails)", v: "0" },
        ],
      },
      {
        spot: "e12",
        system: "Purchasing (supplier master, orders and catalogue subscriptions), search run 2026-12-08 10:33",
        title: "Search: \"Kadeo\", kadeo-supply.com, Hafenstrasse 12",
        fields: [
          { k: "Suppliers found", v: "0" },
          { k: "Purchase orders and quotes", v: "0" },
          { k: "Catalogue and offer subscriptions registered by Purchasing", v: "0 for kadeo-supply.com" },
          { k: "Office furniture", v: "Framework agreement with supplier no. 70412, valid to 2027-06-30; order through Purchasing only" },
        ],
      },
    ],
  },
};
