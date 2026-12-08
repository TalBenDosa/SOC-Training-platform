import type { PhishCase } from "../types";

const LINK = "http://nexacorp-helpdesk.com.mailquota-upgrade.top/owa/upgrade.php?u=j.chen%40nexacorp.com";

export const case_: PhishCase = {
  id: "mailbox-storage-notice",
  title: "Mailbox storage notice",
  channel: "email",
  level: "beginner",
  company: "nexacorp",
  brief:
    "j.chen (Financial Analyst) used the Report button in Outlook at 07:12 on a message about her mailbox storage. " +
    "Work the report: decide what it is, flag what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "NexaCorp IT Helpdesk",
    fromAddress: "it-support@nexacorp-helpdesk.com",
    fromSpot: "s1",
    to: "j.chen@nexacorp.com",
    date: "Tue 08/12/2026 06:47",
    dateSpot: "s3",
    subject: "Mailbox Storage Limit Reached - Action Required within 24hrs",
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "[EXTERNAL] This message came from outside NexaCorp. Do not click links or open attachments unless you know the sender." },
      { spot: "s5", text: "You don't often get email from it-support@nexacorp-helpdesk.com. Learn why this is important" },
    ],
    body: [
      { t: "logo", spot: "s6", brand: "NexaCorp", color: "#0b5cab", sub: "IT Service Desk" },
      { t: "h", inl: [{ t: "spot", spot: "s18", text: "Mailbox Storage Alert" }] },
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
        "To increase your mailbox quota for free, use the self-service portal: ",
        { t: "link", spot: "s11", text: "https://portal.nexacorp.com/mailbox/upgrade", href: LINK },
      ] },
      { t: "button", spot: "s12", text: "Increase Storage Now", href: LINK, color: "#0b5cab" },
      { t: "p", inl: [{ t: "spot", spot: "s13", text: "If you have already upgraded your mailbox, please ignore this message." }] },
      { t: "p", inl: [{ t: "spot", spot: "s19", text: "Thank you," }] },
      { t: "p", inl: [{ t: "spot", spot: "s14", text: "NexaCorp IT Service Desk", bold: true }] },
      { t: "small", inl: [{ t: "spot", spot: "s15", text: "Service Desk: ext. 4400 | servicedesk@nexacorp.com | Monday to Friday, 07:00 to 19:00" }] },
      { t: "hr" },
      { t: "small", inl: [{ t: "spot", spot: "s16", text: "NexaCorp Financial Ltd., London. Registered in England and Wales." }] },
      { t: "small", inl: [{ t: "spot", spot: "s17", text: "This is an automated message from the IT Service Desk. Please do not reply to this email." }] },
    ],
    headerSpots: [
      { spot: "h1", header: "Return-Path", match: "it-support@nexacorp-helpdesk.com" },
      { spot: "h2", header: "X-MS-Exchange-Organization-AuthAs", match: "Anonymous" },
      { spot: "h3", header: "X-Mailer", match: "PHPMailer 6.9.1" },
      { spot: "h4", header: "Received", match: "mail.nexacorp-helpdesk.com (203.0.113.41)" },
      { spot: "h5", header: "X-Forefront-Antispam-Report", match: "SFV:NSPM" },
    ],
    reportedBy: "j.chen@nexacorp.com via the Outlook Report button, Tue 08/12/2026 07:12",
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
Received: from mail.nexacorp-helpdesk.com (203.0.113.41) by
 LO1PEPF000027B4.mail.protection.outlook.com (10.167.242.36) with Microsoft
 SMTP Server (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id
 15.20.8293.22 via Frontend Transport; Tue, 8 Dec 2026 06:47:19 +0000
Received: from localhost (localhost [127.0.0.1])
	by mail.nexacorp-helpdesk.com (Postfix) with ESMTPSA id 4dQ7Hk1Lm3z9sWx
	for <j.chen@nexacorp.com>; Tue,  8 Dec 2026 06:47:17 +0000 (UTC)
From: "NexaCorp IT Helpdesk" <it-support@nexacorp-helpdesk.com>
To: j.chen@nexacorp.com
Subject: Mailbox Storage Limit Reached - Action Required within 24hrs
Date: Tue, 8 Dec 2026 06:47:17 +0000
Message-ID: <a3f9c1e07b2d4e55b91c@nexacorp-helpdesk.com>
X-Mailer: PHPMailer 6.9.1 (https://github.com/PHPMailer/PHPMailer)
MIME-Version: 1.0
Content-Type: multipart/alternative;
	boundary="b1_Xq3vZ0aT9kLm2rN8"
Return-Path: it-support@nexacorp-helpdesk.com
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
 CIP:203.0.113.41;CTRY:NL;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mail.nexacorp-helpdesk.com;PTR:mail.nexacorp-helpdesk.com;CAT:NONE;SFS:(13230040)(82310400026)(376014)(61400799027);DIR:INB;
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
          { url: "http://nexacorp-helpdesk.com.mailquota-upgrade.top/owa/signin.php?u=j.chen%40nexacorp.com", status: 200 },
        ],
        finalUrl: "http://nexacorp-helpdesk.com.mailquota-upgrade.top/owa/signin.php?u=j.chen%40nexacorp.com",
        finalTitle: "Outlook - Sign in",
        httpRequests: [
          { method: "GET", url: LINK, status: 302, note: "Location: /owa/signin.php?u=j.chen%40nexacorp.com" },
          { method: "GET", url: "http://nexacorp-helpdesk.com.mailquota-upgrade.top/owa/signin.php?u=j.chen%40nexacorp.com", status: 200, note: "text/html, 6.1 KB, Server: Apache/2.4.58 (Ubuntu), X-Powered-By: PHP/8.1.2" },
          { method: "GET", url: "http://nexacorp-helpdesk.com.mailquota-upgrade.top/owa/assets/logo.png", status: 200, note: "image/png, 9.4 KB" },
          { method: "GET", url: "http://nexacorp-helpdesk.com.mailquota-upgrade.top/owa/assets/style.css", status: 200, note: "text/css, 3.2 KB" },
        ],
        formAction: "http://nexacorp-helpdesk.com.mailquota-upgrade.top/owa/post.php",
        screenshotNote:
          "A sign-in form titled 'Outlook - Sign in' with a NexaCorp logo image. The email box holds j.chen@nexacorp.com (taken from the u= parameter); " +
          "the password box is empty. The address bar shows 'Not secure' (plain HTTP). All requests go to the same host; nothing was downloaded.",
      },
      {
        url: "https://portal.nexacorp.com/mailbox/upgrade",
        finalUrl: "https://portal.nexacorp.com/mailbox/upgrade",
        finalTitle: "404 Not Found",
        httpRequests: [
          { method: "GET", url: "https://portal.nexacorp.com/mailbox/upgrade", status: 404, note: "text/html, 1.3 KB, NexaCorp intranet error page" },
        ],
        screenshotNote: "The NexaCorp intranet portal error page: 'The page you requested does not exist'. No form.",
      },
    ],
    domains: [
      {
        domain: "nexacorp-helpdesk.com",
        registered: "2026-12-05",
        registrar: "NameSilo, LLC",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.dnsowl.com", "ns2.dnsowl.com", "ns3.dnsowl.com"],
        mx: ["10 mail.nexacorp-helpdesk.com"],
        spf: "v=spf1 ip4:203.0.113.41 -all",
        a: ["203.0.113.41"],
        asn: "AS64512 (Veloxa Hosting B.V., NL)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "suspicious", note: "Newly registered; contains a customer brand name" },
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
        rdns: "mail.nexacorp-helpdesk.com",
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
  skills: ["Link text versus real target", "Look-alike sender domains", "External-sender banner", "Plain HTTP sign-in pages", "SPF pass on an attacker domain"],
};
