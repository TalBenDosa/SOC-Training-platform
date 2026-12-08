import type { PhishCase } from "../types";

const APPEAL = "https://cirlo-security.net/appeal/page/?pid=6158843021&lang=en";
const LOGIN = "https://cirlo-security.net/appeal/page/login.php?pid=6158843021";
const CODE = "https://cirlo-security.net/appeal/page/verify.php?pid=6158843021";

export const case_: PhishCase = {
  id: "social-page-notice",
  title: "Company page notice",
  channel: "email",
  level: "beginner",
  company: "globallogis",
  brief:
    "j.hoffmann (Marketing) runs the GlobalLogis company page on the circlo social network. She reported this message with the Report button at 10:41 and asks whether the page is really at risk. " +
    "Decide, flag what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "cirlo Page Support",
    fromAddress: "no-reply@cirlo-security.net",
    fromSpot: "s1",
    avatar: "circlo",
    to: "j.hoffmann@globallogis.de",
    date: "Tue 08/12/2026 10:26",
    dateSpot: "s3",
    subject: "Final warning: your Page will be disabled",
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "[EXTERNAL] This email originated outside GlobalLogis. Be careful with links and attachments." },
    ],
    theme: { page: "#f0f2f5", card: "#ffffff", text: "#1c1e21", muted: "#65676b", link: "#0E9F9A", font: "sans", width: 560, border: true, headerBar: "#0E9F9A" },
    body: [
      { t: "brandmark", spot: "s5", brand: "circlo", text: "cirlo", size: 24 },
      { t: "h", inl: [{ t: "spot", spot: "s6", text: "Your Page has been reported" }] },
      { t: "p", inl: [{ t: "spot", spot: "s7", text: "Hello Page Admin," }] },
      { t: "p", inl: [
        "We received several reports that your Page ", { t: "spot", spot: "s8", text: "GlobalLogis GmbH" },
        " ", { t: "spot", spot: "s9", text: "violates our Community Standards on intellectual property" }, ".",
      ] },
      { t: "p", inl: [
        { t: "spot", spot: "s10", text: "Your Page will be permanently disabled in 24 hours", bold: true },
        " unless you submit an appeal. ",
        { t: "spot", spot: "s11", text: "To confirm you are the owner, you will need to verify your login details and the security code we send you." },
      ] },
      { t: "button", spot: "s12", text: "Submit appeal", href: APPEAL, color: "#0E9F9A", shape: "pill" },
      { t: "p", inl: [
        "Or open ", { t: "link", spot: "s13", text: "circlo.network/help/appeals", href: APPEAL }, ".",
      ] },
      { t: "p", inl: [{ t: "spot", spot: "s14", text: "Thanks, The cirlo Page Support Team" }] },
      { t: "hr" },
      { t: "footerlinks", links: [
        { spot: "s15", text: "Help Centre", href: "https://help.circlo.network/" },
        { spot: "s16", text: "Privacy", href: "https://www.circlo.network/privacy" },
        { spot: "s17", text: "Unsubscribe", href: "https://www.circlo.network/settings/notifications" },
      ] },
      { t: "small", inl: [{ t: "spot", spot: "s18", text: "This message was sent to j.hoffmann@globallogis.de. circlo Inc., 500 Tidewater Lane, Austin, TX 78701, USA" }] },
    ],
    headerSpots: [
      { spot: "h1", header: "Return-Path", match: "no-reply@cirlo-security.net" },
      { spot: "h2", header: "DKIM-Signature", match: "d=cirlo-security.net" },
      { spot: "h3", header: "Received", match: "mail.cirlo-security.net (203.0.113.88)" },
    ],
    reportedBy: "j.hoffmann@globallogis.de via the Report button in the mail client, Tue 08/12/2026 10:41",
    rawHeaders: `Received: from FR2P281MB2563.DEUP281.PROD.OUTLOOK.COM (::1) by
 BEZP281MB3311.DEUP281.PROD.OUTLOOK.COM with HTTPS; Tue, 8 Dec 2026 09:26:37
 +0000
Received: from FR3P281CA0147.DEUP281.PROD.OUTLOOK.COM (2603:10a6:d10:7c::1e)
 by FR2P281MB2563.DEUP281.PROD.OUTLOOK.COM (2603:10a6:d10:58::9) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.8293.22; Tue, 8 Dec
 2026 09:26:36 +0000
Received: from FR2PEPF00000A3C.DEUP281.PROD.OUTLOOK.COM
 (2603:10a6:d10:7c:cafe::1f) by FR3P281CA0147.outlook.office365.com
 (2603:10a6:d10:7c::1e) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.8293.22 via Frontend Transport; Tue,
 8 Dec 2026 09:26:36 +0000
Received: from mail.cirlo-security.net (203.0.113.88) by
 FR2PEPF00000A3C.mail.protection.outlook.com (10.167.243.12) with Microsoft
 SMTP Server (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id
 15.20.8293.22 via Frontend Transport; Tue, 8 Dec 2026 09:26:35 +0000
Received: from [127.0.0.1] (localhost [127.0.0.1])
	by mail.cirlo-security.net (Postfix) with ESMTPSA id 4dR4Hs5kPzz3qLv
	for <j.hoffmann@globallogis.de>; Tue,  8 Dec 2026 09:26:33 +0000 (UTC)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=cirlo-security.net;
	s=default; t=1796721993; h=from:to:subject:date:message-id:mime-version:
	content-type; bh=P2xV8kQm4tR0zY6nWc1sJ9eL3uH7aG5dF2oK8iB0qTs=;
	b=Tk3mQ8vZ1rX6pL0wN4sY7cB2eH9uJ5gA1oD3iF8kR6tV0xM2zP4wQ7yS9bE1nC5h
	 J8gL2aO6iK0fQ3vT7xN1zM5pR9wY4sB8dE2uH6cJ0gA4oK1iF7lQ3vT9xN5zM2pR
From: cirlo Page Support <no-reply@cirlo-security.net>
To: j.hoffmann@globallogis.de
Subject: Final warning: your Page will be disabled
Date: Tue, 8 Dec 2026 09:26:33 +0000
Message-ID: <e5a90c3f71b24d6e8f12a4c7d09b3e65@cirlo-security.net>
MIME-Version: 1.0
Content-Type: multipart/alternative;
	boundary="=_cs_7d2b91e0f4"
Return-Path: no-reply@cirlo-security.net
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 09:26:36.2208
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 e4a0c7b2-5d19-4c6e-2f83-08dd17c2a9d1
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: 062738da-ff32-4310-817a-678429717760:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 FR2PEPF00000A3C:EE_|FR2P281MB2563:EE_|BEZP281MB3311:EE_
X-MS-Exchange-Organization-AuthSource:
 FR2PEPF00000A3C.DEUP281.PROD.OUTLOOK.COM
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: e4a0c7b2-5d19-4c6e-2f83-08dd17c2a9d1
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|1800799024|376014|69100299015;
X-Forefront-Antispam-Report:
 CIP:203.0.113.88;CTRY:VN;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mail.cirlo-security.net;PTR:mail.cirlo-security.net;CAT:NONE;SFS:(13230040)(1800799024)(376014)(69100299015);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 09:26:35.7731
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: e4a0c7b2-5d19-4c6e-2f83-08dd17c2a9d1
X-MS-Exchange-CrossTenant-Id: 062738da-ff32-4310-817a-678429717760
X-MS-Exchange-CrossTenant-AuthSource:
 FR2PEPF00000A3C.DEUP281.PROD.OUTLOOK.COM
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: FR2P281MB2563
X-MS-Exchange-Transport-EndToEndLatency: 00:00:01.6639021`,
  },
  tools: {
    urls: [
      {
        url: APPEAL,
        redirects: [
          { url: APPEAL, status: 302 },
          { url: LOGIN, status: 200 },
        ],
        finalUrl: LOGIN,
        finalTitle: "Appeal center | cirlo",
        httpRequests: [
          { method: "GET", url: APPEAL, status: 302, note: "Location: login.php?pid=6158843021" },
          { method: "GET", url: LOGIN, status: 200, note: "text/html, 11.2 KB, Server: LiteSpeed" },
          { method: "GET", url: "https://cirlo-security.net/appeal/page/static/app.css", status: 200, note: "text/css, 5.1 KB" },
          { method: "POST", url: LOGIN, status: 302, note: "Sandbox test values email=test@example.org, pass=Test1234; Location: verify.php?pid=6158843021" },
          { method: "GET", url: CODE, status: 200, note: "text/html, 4.0 KB: one 6-digit input 'Enter the code from your authenticator or text message'" },
        ],
        formAction: LOGIN,
        screenshotNote:
          "A teal and white page titled 'Appeal center' with a round 'c' logo asks for the page admin's email or phone and password, a 'reason for appeal' box, " +
          "then a second page asks for a 6-digit login code. Nothing on the page is served from circlo.network.",
      },
      {
        url: "https://help.circlo.network/",
        finalUrl: "https://help.circlo.network/",
        finalTitle: "circlo Help Centre",
        httpRequests: [
          { method: "GET", url: "https://help.circlo.network/", status: 200, note: "text/html, 49 KB; Content-Security-Policy present; set-cookie: cl_locale=en_US" },
        ],
        screenshotNote: "The circlo Help Centre: a teal header, a search box and topics including 'Pages and business tools' and 'Appeals'. The Appeals article says appeals are made only from the Account Status screen inside the circlo app.",
      },
      {
        url: "https://www.circlo.network/privacy",
        finalUrl: "https://www.circlo.network/privacy",
        finalTitle: "Privacy Policy | circlo",
        httpRequests: [
          { method: "GET", url: "https://www.circlo.network/privacy", status: 200, note: "text/html, 83 KB" },
          { method: "GET", url: "https://static.circlo.network/rsrc/privacy.5e02.js", status: 200, note: "application/javascript, 37 KB" },
        ],
        screenshotNote: "The circlo Privacy Policy with a contents list on the left. No sign-in box.",
      },
      {
        url: "https://www.circlo.network/settings/notifications",
        redirects: [
          { url: "https://www.circlo.network/settings/notifications", status: 302 },
          { url: "https://www.circlo.network/login?next=%2Fsettings%2Fnotifications", status: 200 },
        ],
        finalUrl: "https://www.circlo.network/login?next=%2Fsettings%2Fnotifications",
        finalTitle: "Log in | circlo",
        httpRequests: [
          { method: "GET", url: "https://www.circlo.network/settings/notifications", status: 302, note: "No session cookie; Location: /login?next=%2Fsettings%2Fnotifications" },
          { method: "GET", url: "https://www.circlo.network/login?next=%2Fsettings%2Fnotifications", status: 200, note: "text/html, 29 KB" },
        ],
        screenshotNote: "The genuine circlo log-in page on www.circlo.network, asking the sandbox to sign in before it can show notification settings.",
      },
    ],
    domains: [
      {
        domain: "cirlo-security.net",
        registered: "2026-12-05",
        registrar: "Hostinger Operations, UAB",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.dns-parking.com", "ns2.dns-parking.com"],
        mx: ["10 mail.cirlo-security.net"],
        spf: "v=spf1 ip4:203.0.113.88 -all",
        dmarc: "v=DMARC1; p=none",
        dkim: [{ selector: "default", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAx9Lm2Kp4Qv7Rz1Tw8Ny3Sb6Ec0Uh5Ja9Go2Ki7Fl4Qv1Tx8Nz3Mp6Rw0Ys5Bd9Eu2Hc7Jg1Ao4Ki8Fl3QIDAQAB" }],
        a: ["203.0.113.88"],
        asn: "AS64533 (Thanh Viet Cloud JSC, VN)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "suspicious", note: "Newly registered; contains a social-network brand with one letter missing" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Newly registered domain"],
        firstSeen: "2026-12-06",
        cert: {
          issuer: "Let's Encrypt R11",
          subject: "CN=cirlo-security.net",
          san: ["cirlo-security.net", "mail.cirlo-security.net"],
          notBefore: "2026-12-05T18:02:10Z",
          notAfter: "2027-03-05T18:02:09Z",
          ctFirstSeen: "2026-12-05",
        },
      },
      {
        domain: "circlo.network",
        registered: "2016-07-11",
        registrar: "MarkMonitor Inc.",
        registrant: "circlo Inc.",
        nameServers: ["ns1.circlo.network", "ns2.circlo.network"],
        mx: ["10 mx.circlo.network"],
        spf: "v=spf1 include:_spf.circlo.network -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@circlo.network",
        a: ["192.0.2.120"],
        asn: "AS64624 (circlo Inc., US)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Social networking"],
      },
    ],
    ips: [
      {
        ip: "203.0.113.88",
        asn: "AS64533 (Thanh Viet Cloud JSC)",
        country: "Vietnam",
        rdns: "mail.cirlo-security.net",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "suspicious", note: "Hosts several 2026-12 domains with 'appeal' pages" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
    ],
    messageTrace: {
      recipients: 3,
      delivered: 3,
      note: "Sent to j.hoffmann, the marketing@ shared mailbox and the press@ address, all three listed on the GlobalLogis page as contacts. Cisco Umbrella: no GlobalLogis user opened cirlo-security.net.",
    },
  },
  skills: ["Misspelled brand names and wordmarks", "Look-alike sender domains", "Authentication that passes for the wrong domain", "Page-admin takeover lures"],
};
