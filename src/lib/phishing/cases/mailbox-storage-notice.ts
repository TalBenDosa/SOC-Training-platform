import type { PhishCase } from "../types";

const LINK = "http://mail.nimbus365.net.mailquota-upgrade.top/owa/upgrade.php?u=j.chen%40nexacorp.com";
const SIGNIN = "http://mail.nimbus365.net.mailquota-upgrade.top/owa/signin.php?u=j.chen%40nexacorp.com";

export const case_: PhishCase = {
  id: "mailbox-storage-notice",
  title: "Mailbox storage notice",
  channel: "email",
  level: "beginner",
  company: "nexacorp",
  brief:
    "j.chen (Financial Analyst) used the Report button in her mail client at 07:12 on a message about her mailbox storage. " +
    "NexaCorp mail and files run on Nimbus 365. Work the report: decide what it is, flag what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Nimbos 365 Mail",
    fromAddress: "no-reply@nimbos365-mailcenter.com",
    fromSpot: "s1",
    avatar: "nimbus",
    to: "j.chen@nexacorp.com",
    date: "Tue 08/12/2026 06:47",
    dateSpot: "s3",
    subject: "Mailbox Storage Limit Reached - Action Required within 24hrs",
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "[EXTERNAL] This message came from outside NexaCorp. Do not click links or open attachments unless you know the sender." },
      { spot: "s5", text: "You don't often get email from no-reply@nimbos365-mailcenter.com. Learn why this is important" },
    ],
    theme: { page: "#eef2f7", card: "#ffffff", text: "#1f2937", muted: "#6b7280", link: "#1D4ED8", font: "system", width: 600 },
    body: [
      { t: "brandmark", spot: "s6", brand: "nimbus", text: "Nimbos 365", size: 22 },
      { t: "hero", spot: "s18", bg: "#1D4ED8", color: "#ffffff", inl: ["Mailbox Storage Alert"], sub: ["Mail | Storage"] },
      { t: "p", inl: [{ t: "spot", spot: "s7", text: "Dear User," }] },
      { t: "p", inl: [
        "Your mailbox ", { t: "b", text: "j.chen@nexacorp.com" }, " has reached ",
        { t: "spot", spot: "s8", text: "49.8 GB of its 50 GB storage limit" },
        ". New incoming emails are now being held and will be rejected.",
      ] },
      { t: "p", inl: [
        "Kindly upgrade your storage ",
        { t: "spot", spot: "s9", text: "within 24 hours", bold: true },
        " or ",
        { t: "spot", spot: "s10", text: "you will loose access to all your emails and your account will be suspended" },
        ".",
      ] },
      { t: "p", inl: [
        "To increase your mailbox quota for free, use the storage page: ",
        { t: "link", spot: "s11", text: "https://mail.nimbus365.net/settings/storage", href: LINK },
      ] },
      { t: "button", spot: "s12", text: "Increase Storage Now", href: LINK, color: "#1D4ED8", shape: "rect" },
      { t: "p", inl: [{ t: "spot", spot: "s13", text: "If you have already upgraded your mailbox, please ignore this message." }] },
      { t: "p", inl: [{ t: "spot", spot: "s19", text: "Thank you," }, " ", { t: "spot", spot: "s14", text: "The Nimbus 365 Team", bold: true }] },
      { t: "hr" },
      { t: "footerlinks", links: [
        { spot: "s15", text: "Privacy", href: "https://www.nimbus365.net/legal/privacy" },
        { spot: "s20", text: "Help Centre", href: "https://help.nimbus365.net/" },
      ] },
      { t: "small", inl: [{ t: "spot", spot: "s16", text: "Nimbus Software Ltd., 12 Larkfield Row, Dublin 2, Ireland" }] },
      { t: "small", inl: [{ t: "spot", spot: "s17", text: "This is an automated message. Please do not reply to this email." }] },
    ],
    headerSpots: [
      { spot: "h1", header: "Return-Path", match: "no-reply@nimbos365-mailcenter.com" },
      { spot: "h2", header: "X-MS-Exchange-Organization-AuthAs", match: "Anonymous" },
      { spot: "h3", header: "X-Mailer", match: "PHPMailer 6.9.1" },
      { spot: "h4", header: "Received", match: "mail.nimbos365-mailcenter.com (203.0.113.41)" },
      { spot: "h5", header: "X-Forefront-Antispam-Report", match: "SFV:NSPM" },
    ],
    reportedBy: "j.chen@nexacorp.com via the Report button, Tue 08/12/2026 07:12",
    rawHeaders: `Received: from LO4P265MB6331.GBRP265.PROD.OUTLOOK.COM (::1) by
 CWLP265MB5129.GBRP265.PROD.OUTLOOK.COM with HTTPS; Tue, 8 Dec 2026 06:47:21
 +0000
Received: from LO2P265CA0418.GBRP265.PROD.OUTLOOK.COM (2603:10a6:600:1a0::22)
 by LO4P265MB6331.GBRP265.PROD.OUTLOOK.COM (2603:10a6:600:2a7::9) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.8293.22; Tue, 8 Dec
 2026 06:47:20 +0000
Received: from LO1PEPF000027B4.GBRP265.PROD.OUTLOOK.COM
 (2603:10a6:600:1a0:cafe::6e) by LO2P265CA0418.outlook.office365.com
 (2603:10a6:600:1a0::22) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.8293.22 via Frontend Transport; Tue,
 8 Dec 2026 06:47:20 +0000
Received: from mail.nimbos365-mailcenter.com (203.0.113.41) by
 LO1PEPF000027B4.mail.protection.outlook.com (10.167.242.36) with Microsoft
 SMTP Server (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id
 15.20.8293.22 via Frontend Transport; Tue, 8 Dec 2026 06:47:19 +0000
Received: from localhost (localhost [127.0.0.1])
	by mail.nimbos365-mailcenter.com (Postfix) with ESMTPSA id 4dQ7Hk1Lm3z9sWx
	for <j.chen@nexacorp.com>; Tue,  8 Dec 2026 06:47:17 +0000 (UTC)
From: "Nimbos 365 Mail" <no-reply@nimbos365-mailcenter.com>
To: j.chen@nexacorp.com
Subject: Mailbox Storage Limit Reached - Action Required within 24hrs
Date: Tue, 8 Dec 2026 06:47:17 +0000
Message-ID: <a3f9c1e07b2d4e55b91c@nimbos365-mailcenter.com>
X-Mailer: PHPMailer 6.9.1 (https://github.com/PHPMailer/PHPMailer)
MIME-Version: 1.0
Content-Type: multipart/alternative;
	boundary="b1_Xq3vZ0aT9kLm2rN8"
Return-Path: no-reply@nimbos365-mailcenter.com
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 06:47:20.1184
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 5f0c2b7e-91d4-4a3e-6c18-08dd17a4c2f1
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: 66cda393-3e02-4c3c-ba9c-3a922c5b1602:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 LO1PEPF000027B4:EE_|LO4P265MB6331:EE_|CWLP265MB5129:EE_
X-MS-Exchange-Organization-AuthSource:
 LO1PEPF000027B4.GBRP265.PROD.OUTLOOK.COM
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: 5f0c2b7e-91d4-4a3e-6c18-08dd17a4c2f1
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|82310400026|376014|61400799027;
X-Forefront-Antispam-Report:
 CIP:203.0.113.41;CTRY:NL;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mail.nimbos365-mailcenter.com;PTR:mail.nimbos365-mailcenter.com;CAT:NONE;SFS:(13230040)(82310400026)(376014)(61400799027);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 06:47:19.8832
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: 5f0c2b7e-91d4-4a3e-6c18-08dd17a4c2f1
X-MS-Exchange-CrossTenant-Id: 66cda393-3e02-4c3c-ba9c-3a922c5b1602
X-MS-Exchange-CrossTenant-AuthSource:
 LO1PEPF000027B4.GBRP265.PROD.OUTLOOK.COM
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: LO4P265MB6331
X-MS-Exchange-Transport-EndToEndLatency: 00:00:02.1047316
X-MS-Exchange-Processed-By-BccFoldering: 15.20.8293.020
X-Microsoft-Antispam-Mailbox-Delivery:
 ucf:0;jmr:0;auth:0;dest:I;ENG:(910001)(944506478)(944626604)(920097)(930097)(3100021)(140003);`,
  },
  tools: {
    urls: [
      {
        url: LINK,
        redirects: [
          { url: LINK, status: 302 },
          { url: SIGNIN, status: 200 },
        ],
        finalUrl: SIGNIN,
        finalTitle: "Sign in | Nimbus 365",
        httpRequests: [
          { method: "GET", url: LINK, status: 302, note: "Location: /owa/signin.php?u=j.chen%40nexacorp.com" },
          { method: "GET", url: SIGNIN, status: 200, note: "text/html, 6.1 KB, Server: Apache/2.4.58 (Ubuntu), X-Powered-By: PHP/8.1.2" },
          { method: "GET", url: "http://mail.nimbus365.net.mailquota-upgrade.top/owa/assets/n365-logo.png", status: 200, note: "image/png, 9.4 KB" },
          { method: "GET", url: "http://mail.nimbus365.net.mailquota-upgrade.top/owa/assets/style.css", status: 200, note: "text/css, 3.2 KB" },
        ],
        formAction: "http://mail.nimbus365.net.mailquota-upgrade.top/owa/post.php",
        screenshotNote:
          "A white sign-in card with a blue 'N' logo image and the heading 'Sign in'. The email box holds j.chen@nexacorp.com (taken from the u= parameter); " +
          "the password box is empty. The address bar shows 'Not secure' (plain HTTP). All requests go to the same host; nothing was downloaded.",
      },
      {
        url: "https://www.nimbus365.net/legal/privacy",
        finalUrl: "https://www.nimbus365.net/legal/privacy",
        finalTitle: "Privacy statement | Nimbus 365",
        httpRequests: [
          { method: "GET", url: "https://www.nimbus365.net/legal/privacy", status: 200, note: "text/html, 58 KB; Strict-Transport-Security: max-age=63072000; includeSubDomains; served from 192.0.2.97" },
          { method: "GET", url: "https://static.nimbus365.net/web/legal.3f9a1c.css", status: 200, note: "text/css, 14 KB" },
        ],
        screenshotNote: "A long text page headed 'Nimbus 365 privacy statement', last updated 2 October 2026, with a cookie choice bar at the bottom. No form, no download.",
      },
      {
        url: "https://help.nimbus365.net/",
        redirects: [
          { url: "https://help.nimbus365.net/", status: 301 },
          { url: "https://help.nimbus365.net/en-gb/", status: 200 },
        ],
        finalUrl: "https://help.nimbus365.net/en-gb/",
        finalTitle: "Nimbus 365 Help Centre",
        httpRequests: [
          { method: "GET", url: "https://help.nimbus365.net/", status: 301, note: "Location: https://help.nimbus365.net/en-gb/ (chosen from Accept-Language en-GB)" },
          { method: "GET", url: "https://help.nimbus365.net/en-gb/", status: 200, note: "text/html, 77 KB" },
        ],
        screenshotNote: "The Nimbus 365 Help Centre start page: a search box and tiles for Mail, Files, Calendar and Account. The 'Storage' tile article says storage is managed by your organisation's administrator.",
      },
    ],
    domains: [
      {
        domain: "nimbos365-mailcenter.com",
        registered: "2026-12-05",
        registrar: "NameSilo, LLC",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.dnsowl.com", "ns2.dnsowl.com", "ns3.dnsowl.com"],
        mx: ["10 mail.nimbos365-mailcenter.com"],
        spf: "v=spf1 ip4:203.0.113.41 -all",
        a: ["203.0.113.41"],
        asn: "AS64512 (Veloxa Hosting B.V., NL)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "suspicious", note: "Newly registered; one letter from a work-suite brand" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Newly registered domain"],
        firstSeen: "2026-12-06",
      },
      {
        domain: "mailquota-upgrade.top",
        registered: "2026-12-06",
        registrar: "Gname.com Pte. Ltd.",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.gname-dns.com", "ns2.gname-dns.com"],
        a: ["203.0.113.42"],
        asn: "AS64512 (Veloxa Hosting B.V., NL)",
        reputation: [
          { engine: "Arclight", verdict: "malicious", note: "Listed 2026-12-07 after URL submissions for the path /owa/signin.php" },
          { engine: "Vigilo", verdict: "suspicious", note: "Newly registered" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Newly registered domain"],
        firstSeen: "2026-12-07",
      },
      {
        domain: "nimbus365.net",
        registered: "2011-04-12",
        registrar: "MarkMonitor Inc.",
        registrant: "Nimbus Software Ltd.",
        nameServers: ["ns1.nimbus365.net", "ns2.nimbus365.net", "ns3.nimbus365.net"],
        mx: ["10 inbound.nimbus365.net"],
        spf: "v=spf1 ip4:192.0.2.96/28 -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@nimbus365.net",
        a: ["192.0.2.97"],
        asn: "AS64620 (Nimbus Software Ltd., IE)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Business software", "Email and productivity"],
      },
      {
        domain: "nexacorp.com",
        registered: "1998-03-11",
        registrar: "MarkMonitor Inc.",
        registrant: "NexaCorp Financial Ltd.",
        nameServers: ["ns1-04.azure-dns.com", "ns2-04.azure-dns.net"],
        mx: ["0 nexacorp-com.mail.protection.outlook.com"],
        spf: "v=spf1 include:spf.protection.outlook.com -all",
        dmarc: "v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc-reports@nexacorp.com",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Finance"],
      },
    ],
    ips: [
      {
        ip: "203.0.113.41",
        asn: "AS64512 (Veloxa Hosting B.V.)",
        country: "Netherlands",
        rdns: "mail.nimbos365-mailcenter.com",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "suspicious", note: "Bulk sending to several tenants on 2026-12-08" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
      {
        ip: "203.0.113.42",
        asn: "AS64512 (Veloxa Hosting B.V.)",
        country: "Netherlands",
        reputation: [
          { engine: "Arclight", verdict: "malicious", note: "Hosts mailquota-upgrade.top and four other domains registered in December 2026" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "suspicious" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
    ],
    messageTrace: {
      recipients: 46,
      delivered: 46,
      clicked: 3,
      note: "Same sender and subject delivered to 46 NexaCorp mailboxes between 06:47 and 06:49. Palo Alto URL logs: 3 users opened the link (GET only); no POST to the form was seen.",
    },
  },
  skills: ["Misspelled brand names and wordmarks", "Link text versus real target", "Look-alike sender domains", "Plain HTTP sign-in pages", "SPF pass on an attacker domain"],
};
