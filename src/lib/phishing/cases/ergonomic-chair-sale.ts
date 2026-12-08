import type { PhishCase } from "../types";

const SHOP = "https://click.kadeo-supply.com/c/eJxNjrEOgjAQhl-l6U5bSqH0IS?u=8f2kq7";
const QUOTE = "https://click.kadeo-supply.com/c/eJxNjrEOgjAQhl-l6U5bSqH0IT?u=8f2kq7";
const UNSUB = "https://kadeo-supply.com/u/8f2kq7?e=a.weber%40gl-spedition.de";
const PRIVACY = "https://kadeo-supply.com/privacy";

export const case_: PhishCase = {
  id: "ergonomic-chair-sale",
  title: "Office furniture offer",
  channel: "email",
  level: "beginner",
  company: "globallogis",
  brief:
    "a.weber (Logistics) used the Report button in the mail client at 10:20 on a message offering office chairs. " +
    "Since the GL Spedition merger in 2025, the old @gl-spedition.de addresses still forward to the new mailboxes through the old mail host. " +
    "Work the report: decide what it is, flag what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Kadeo Office Supply",
    fromAddress: "deals@kadeo-supply.com",
    fromSpot: "s1",
    to: "a.weber@gl-spedition.de",
    date: "Tue 08/12/2026 10:02",
    dateSpot: "s3",
    subject: "Winter Office Sale: up to 60% off ergonomic chairs, this week only",
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "[EXTERNAL] This email originated outside GlobalLogis. Be careful with links and attachments." },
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
        { t: "spot", spot: "s15", text: "You are receiving this email because your business address is listed in a public company directory." },
        " ",
        { t: "link", spot: "s16", text: "Unsubscribe", href: UNSUB },
        " | ",
        { t: "link", spot: "s17", text: "Privacy policy", href: PRIVACY },
      ] },
      { t: "small", inl: [{ t: "spot", spot: "s18", text: "Kadeo Supply GmbH, Hafenstrasse 12, 20457 Hamburg, Germany. Managing director: Lena Kadow. Register court Hamburg HRB 158822." }] },
      { t: "small", inl: [{ t: "spot", spot: "s19", text: "-- Checked by Kornwerk MailGuard. Forwarded from a.weber@gl-spedition.de." }] },
    ],
    headerSpots: [
      { spot: "h1", header: "Received", match: "relay03.kornwerk-mail.de (192.0.2.47)" },
      { spot: "h2", header: "X-Microsoft-Antispam", match: "BCL:6" },
      { spot: "h3", header: "List-Unsubscribe", match: "<https://kadeo-supply.com/u/8f2kq7" },
      { spot: "h4", header: "Precedence", match: "bulk" },
      { spot: "h5", header: "Return-Path", match: "bounce-8f2kq7@bounce.kadeo-supply.com" },
      { spot: "h6", header: "X-Kornwerk-MailGuard", match: "footer=added" },
      { spot: "h7", header: "X-Original-To", match: "a.weber@gl-spedition.de" },
    ],
    reportedBy: "a.weber@globallogis.de via the Report button in the mail client, Tue 08/12/2026 10:20",
    rawHeaders: `Received: from FR2P281MB2563.DEUP281.PROD.OUTLOOK.COM (::1) by
 BEZP281MB3311.DEUP281.PROD.OUTLOOK.COM with HTTPS; Tue, 8 Dec 2026 09:02:14
 +0000
Received: from FR3P281CA0102.DEUP281.PROD.OUTLOOK.COM (2603:10a6:d10:7c::14)
 by FR2P281MB2563.DEUP281.PROD.OUTLOOK.COM (2603:10a6:d10:58::9) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.8293.22; Tue, 8 Dec
 2026 09:02:13 +0000
Received: from FR2PEPF00000A3C.DEUP281.PROD.OUTLOOK.COM
 (2603:10a6:d10:7c:cafe::1f) by FR3P281CA0102.outlook.office365.com
 (2603:10a6:d10:7c::14) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.8293.22 via Frontend Transport; Tue,
 8 Dec 2026 09:02:13 +0000
Received: from relay03.kornwerk-mail.de (192.0.2.47) by
 FR2PEPF00000A3C.mail.protection.outlook.com (10.167.243.12) with Microsoft
 SMTP Server (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id
 15.20.8293.22 via Frontend Transport; Tue, 8 Dec 2026 09:02:12 +0000
Received: from mx01.kornwerk-mail.de (mx01.kornwerk-mail.de [10.12.0.11])
	by relay03.kornwerk-mail.de (Postfix) with ESMTP id 4dR3Nf3Vxbz9sKt
	for <a.weber@globallogis.de>; Tue,  8 Dec 2026 10:02:11 +0100 (CET)
X-Kornwerk-MailGuard: clean; footer=added; action=forward;
 forward-to=a.weber@globallogis.de
X-Original-To: a.weber@gl-spedition.de
Delivered-To: a.weber@gl-spedition.de
Received: from mta202.sendrift.net (mta202.sendrift.net [198.51.100.202])
	(using TLSv1.3 with cipher TLS_AES_256_GCM_SHA384 (256/256 bits))
	by mx01.kornwerk-mail.de (Postfix) with ESMTPS id 4dR3Nf1Qz8z2Lmq
	for <a.weber@gl-spedition.de>; Tue,  8 Dec 2026 10:02:10 +0100 (CET)
Received: by mta202.sendrift.net id 7Kq2Hx0001Zb for <a.weber@gl-spedition.de>;
 Tue, 8 Dec 2026 09:02:09 +0000 (UTC)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=kadeo-supply.com;
	s=sr1; t=1796720529; h=from:to:subject:date:message-id:list-unsubscribe:
	list-unsubscribe-post:mime-version:content-type;
	bh=3sQyQk0p6Hk1u8x7Hn2bZ0T4wq9Ff2rJm1Ue5tL0aYc=;
	b=Vb2kT8mQ1xR0sZ4pJcL7eN3uA9yW6hF5gD2iK8oP1qS0tU4vX7zB3nM6cE9rT2yH
	 5wQ8jL1fK4aS7dG0hZ3xC6vB9nM2qW5eR8tY1uI4oP7aS0dF3gH6jK9lZ2xC5vB8n
From: Kadeo Office Supply <deals@kadeo-supply.com>
To: a.weber@gl-spedition.de
Subject: Winter Office Sale: up to 60% off ergonomic chairs, this week only
Date: Tue, 08 Dec 2026 09:02:09 +0000
Message-ID: <7Kq2Hx0001Zb.winter-sale-2026.a8f3@sendrift.net>
List-Unsubscribe: <https://kadeo-supply.com/u/8f2kq7?e=a.weber%40gl-spedition.de>,
 <mailto:unsub-8f2kq7@bounce.kadeo-supply.com>
List-Unsubscribe-Post: List-Unsubscribe=One-Click
Precedence: bulk
Feedback-ID: winter-sale-2026:kadeo:sendrift
X-Sendrift-Campaign: winter-sale-2026
MIME-Version: 1.0
Content-Type: multipart/alternative;
	boundary="=_sr_4b1e0c77a2"
Return-Path: bounce-8f2kq7@bounce.kadeo-supply.com
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 09:02:13.1410
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 b2e7d410-6c3a-4f81-0e92-08dd17b8a3c4
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: 062738da-ff32-4310-817a-678429717760:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 FR2PEPF00000A3C:EE_|FR2P281MB2563:EE_|BEZP281MB3311:EE_
X-MS-Exchange-Organization-AuthSource:
 FR2PEPF00000A3C.DEUP281.PROD.OUTLOOK.COM
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: b2e7d410-6c3a-4f81-0e92-08dd17b8a3c4
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:6;ARA:13230040|1800799024|376014|69100299015;
X-Forefront-Antispam-Report:
 CIP:192.0.2.47;CTRY:DE;LANG:en;SCL:1;SRV:BULK;IPV:NLI;SFV:NSPM;H:relay03.kornwerk-mail.de;PTR:relay03.kornwerk-mail.de;CAT:NONE;SFS:(13230040)(1800799024)(376014)(69100299015);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 09:02:12.2127
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: b2e7d410-6c3a-4f81-0e92-08dd17b8a3c4
X-MS-Exchange-CrossTenant-Id: 062738da-ff32-4310-817a-678429717760
X-MS-Exchange-CrossTenant-AuthSource:
 FR2PEPF00000A3C.DEUP281.PROD.OUTLOOK.COM
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: FR2P281MB2563
X-MS-Exchange-Transport-EndToEndLatency: 00:00:01.6620148
X-MS-Exchange-Processed-By-BccFoldering: 15.20.8293.020
X-Microsoft-Antispam-Mailbox-Delivery:
 ucf:0;jmr:0;auth:0;dest:I;ENG:(910001)(944506478)(944626604)(920097)(930097)(3100021)(140003);`,
  },
  tools: {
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
        screenshotNote: "A web shop category page with chairs, prices and a basket button. No sign-in box, no download. Requests went to kadeo-supply.com hosts only.",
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
        screenshotNote: "A confirmation page on kadeo-supply.com: 'a.weber@gl-spedition.de will no longer receive Kadeo offers.'",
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
        dkim: [{ selector: "sr1", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAv2kT8mQ1xR0sZ4pJcL7eN3uA9yW6hF5gD2iK8oP1qS0tU4vX7zB3nM6cE9rT2yH5wQ8jL1fK4aS7dG0hZ3xC6vB9nM2qQIDAQAB" }],
        a: ["198.51.100.18"],
        asn: "AS64515 (Nordwerk Hosting GmbH, DE)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "suspicious", note: "Bulk sender; recipient complaints about unsolicited offers since 2025" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Shopping", "Bulk email"],
        firstSeen: "2017-03-01",
        cert: {
          issuer: "Let's Encrypt R10",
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
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Email service provider bounce domain"],
      },
      {
        domain: "_spf.sendrift.net",
        registrant: "Sendrift Ltd. (SPF include for customer bounce domains)",
        spf: "v=spf1 ip4:198.51.100.200/29 -all",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Email service provider"],
      },
      {
        domain: "gl-spedition.de",
        registered: "2009-06-30",
        registrar: "DENIC eG (registry)",
        registrant: "GlobalLogis Distribution SA (formerly GL Spedition GmbH)",
        nameServers: ["ns1.kornwerk-mail.de", "ns2.kornwerk-mail.de"],
        mx: ["10 mx01.kornwerk-mail.de", "20 mx02.kornwerk-mail.de"],
        spf: "v=spf1 include:_spf.kornwerk-mail.de -all",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Transportation and logistics"],
      },
      {
        domain: "kornwerk-mail.de",
        registered: "2001-11-08",
        registrar: "DENIC eG (registry)",
        registrant: "Kornwerk GmbH",
        nameServers: ["ns1.kornwerk-mail.de", "ns2.kornwerk-mail.de"],
        mx: ["10 mx01.kornwerk-mail.de"],
        a: ["192.0.2.40"],
        asn: "AS64618 (Kornwerk GmbH, DE)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Web and email hosting"],
      },
    ],
    ips: [
      {
        ip: "192.0.2.47",
        asn: "AS64618 (Kornwerk GmbH)",
        country: "Germany",
        rdns: "relay03.kornwerk-mail.de",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean", note: "Outbound relay of a German hosting provider, shared by many customers" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
      {
        ip: "198.51.100.202",
        asn: "AS64600 (Sendrift Ltd.)",
        country: "Ireland",
        rdns: "mta202.sendrift.net",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "unrated", note: "Shared email service provider outbound pool" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
    ],
    messageTrace: {
      recipients: 312,
      delivered: 312,
      clicked: 4,
      note: "312 GlobalLogis mailboxes between 09:02 and 09:19 UTC, all addresses published on the company website or in trade directories. 297 copies were addressed to @globallogis.de and entered straight from mta202.sendrift.net (198.51.100.202); " +
        "15 were addressed to old @gl-spedition.de addresses and entered from relay03.kornwerk-mail.de (192.0.2.47) after the forward. 4 users opened the shop page; nothing was downloaded and no form was posted.",
    },
  },
  skills: ["Spam versus phishing", "Bulk complaint level (BCL)", "Email service provider tracking links", "List-Unsubscribe", "Proportionate response"],
};
