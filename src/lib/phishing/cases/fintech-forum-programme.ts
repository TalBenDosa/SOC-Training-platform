import type { PhishCase } from "../types";

const VIEW = "https://click.alpinefintechforum.ch/ls/click?upn=u001.Hq3Xv8kLm2Rt0YwP9aZc4Nd7Ej1Bs6Fg5Ui2Oo8Kx3Vb-2FqTr7Ym0Wn4Lp1Cs9Dh6Aj5Ze8Gk3Ub2Ix7Fv0Rq4Ot1Ny6Mw9Ps5El2Ka8Hd3Jc7Bz0Qx";
const PROG = "https://click.alpinefintechforum.ch/ls/click?upn=u001.Hq3Xv8kLm2Rt0YwP9aZc4Nd7Ej1Bs6Fg5Ui2Oo8Kx3Vb-2FqTr7Ym0Wn4Lp1Cs9Dh6Aj5Ze8Gk3Ub2Ix7Fv0Rq4Ot1Ny6Mw9Ps5El2Ka8Hd3Jc7Bz0Qy";
const REG = "https://click.alpinefintechforum.ch/ls/click?upn=u001.Hq3Xv8kLm2Rt0YwP9aZc4Nd7Ej1Bs6Fg5Ui2Oo8Kx3Vb-2FqTr7Ym0Wn4Lp1Cs9Dh6Aj5Ze8Gk3Ub2Ix7Fv0Rq4Ot1Ny6Mw9Ps5El2Ka8Hd3Jc7Bz0Qz";
const PREFS = "https://news.alpinefintechforum.ch/p/7731/e.steiner%40quantumbank.ch?t=b6f1c2";
const UNSUB = "https://news.alpinefintechforum.ch/u/7731/e.steiner%40quantumbank.ch?t=b6f1c2";
const PRIVACY = "https://www.alpinefintechforum.ch/privacy";

export const case_: PhishCase = {
  id: "fintech-forum-programme",
  title: "Conference programme email",
  channel: "email",
  level: "advanced",
  company: "quantumbank",
  brief:
    "e.steiner (Risk Analyst) used the Report button in Outlook at 09:47 on an email about a conference programme. She asks whether she can use the registration link. " +
    "Work the report and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Alpine FinTech Forum",
    fromAddress: "news@alpinefintechforum.ch",
    fromSpot: "s1",
    to: "e.steiner@quantumbank.ch",
    date: "Tue 08/12/2026 09:30",
    dateSpot: "s3",
    subject: "Programme released: Alpine FinTech Forum 2027, Zurich, 18-19 March",
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "[EXTERNAL] This email comes from outside QuantumBank. Do not click links or open attachments unless you recognise the sender and know the content is safe." },
    ],
    body: [
      { t: "small", inl: [{ t: "link", spot: "s5", text: "View this email in your browser", href: VIEW }] },
      { t: "logo", spot: "s6", brand: "Alpine FinTech Forum", color: "#0e7490", sub: "Zurich, 18-19 March 2027" },
      { t: "h", inl: [{ t: "spot", spot: "s7", text: "The 2027 programme is live" }] },
      { t: "p", inl: [{ t: "spot", spot: "s8", text: "Dear Eva Steiner," }] },
      { t: "p", inl: [
        { t: "spot", spot: "s9", text: "Thank you for joining us at the 2026 forum in Zurich." },
        " Over two days in March we will bring together risk, payments and technology leaders from Swiss and European banks. Here are some of the sessions confirmed so far:",
      ] },
      { t: "list", items: [
        [{ t: "b", text: "Opening keynote: " }, "Real-time payments and fraud in 2027, Dr. Lena Brunold, Helvetic Payments Council"],
        [{ t: "b", text: "Panel: " }, "Operational resilience under DORA, one year in"],
        [{ t: "b", text: "Workshop: " }, "Model risk for AI credit scoring, from validation to monitoring"],
        [{ t: "b", text: "Closing session: " }, "Tokenised deposits, from pilot to production"],
      ] },
      { t: "p", inl: [{ t: "link", spot: "s10", text: "See the full programme", href: PROG }] },
      { t: "button", spot: "s11", text: "Register now", href: REG, color: "#0e7490" },
      { t: "p", inl: [{ t: "spot", spot: "s12", text: "Early-bird rate CHF 690 (instead of CHF 950) until 31 December 2026." }] },
      { t: "p", inl: [{ t: "spot", spot: "s13", text: "Venue: Halle Nord, Zurich-West. Group rates for five or more colleagues are available on request." }] },
      { t: "p", inl: ["We look forward to welcoming you again."] },
      { t: "p", inl: [{ t: "spot", spot: "s14", text: "The Alpine FinTech Forum team", bold: true }] },
      { t: "hr" },
      { t: "small", inl: [{ t: "spot", spot: "s15", text: "You receive this email because you registered for Alpine FinTech Forum 2026 with e.steiner@quantumbank.ch." }] },
      { t: "small", inl: [
        { t: "link", spot: "s16", text: "Manage preferences", href: PREFS }, "  |  ",
        { t: "link", spot: "s17", text: "Unsubscribe", href: UNSUB }, "  |  ",
        { t: "link", spot: "s18", text: "Privacy policy", href: PRIVACY },
      ] },
      { t: "small", inl: [{ t: "spot", spot: "s19", text: "Alpine FinTech Forum AG, Talstrasse 58, 8001 Zurich, Switzerland" }] },
    ],
    headerSpots: [
      { spot: "h1", header: "Authentication-Results", match: "dkim=pass (signature was verified) header.d=alpinefintechforum.ch" },
      { spot: "h2", header: "X-Microsoft-Antispam", match: "BCL:3" },
      { spot: "h3", header: "List-Unsubscribe", match: "news.alpinefintechforum.ch" },
      { spot: "h4", header: "Return-Path", match: "mail.alpinefintechforum.ch" },
    ],
    reportedBy: "e.steiner@quantumbank.ch via the Outlook Report button, Tue 08/12/2026 09:47",
    rawHeaders: `Received: from GV0P278MB0519.CHEP278.PROD.OUTLOOK.COM (::1) by
 ZR0P278MB0844.CHEP278.PROD.OUTLOOK.COM with HTTPS; Tue, 8 Dec 2026 08:30:05
 +0000
Received: from ZR0P278CA0133.CHEP278.PROD.OUTLOOK.COM (2603:10a6:910:40::9)
 by GV0P278MB0519.CHEP278.PROD.OUTLOOK.COM (2603:10a6:710:4b::12) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.8293.22; Tue, 8 Dec
 2026 08:30:04 +0000
Received: from ZR1PEPF0000A2C4.CHEP278.PROD.OUTLOOK.COM
 (2603:10a6:910:40:cafe::7b) by ZR0P278CA0133.outlook.office365.com
 (2603:10a6:910:40::9) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.8293.22 via Frontend Transport; Tue,
 8 Dec 2026 08:30:04 +0000
Authentication-Results: spf=pass (sender IP is 198.51.100.206)
 smtp.mailfrom=mail.alpinefintechforum.ch; dkim=pass (signature was verified)
 header.d=alpinefintechforum.ch;dkim=pass (signature was verified)
 header.d=sendrift.net;dmarc=pass action=none
 header.from=alpinefintechforum.ch;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of
 mail.alpinefintechforum.ch designates 198.51.100.206 as permitted sender)
 receiver=protection.outlook.com; client-ip=198.51.100.206;
 helo=o6.sendrift.net; pr=C
Received: from o6.sendrift.net (198.51.100.206) by
 ZR1PEPF0000A2C4.mail.protection.outlook.com (10.167.247.23) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.8293.22
 via Frontend Transport; Tue, 8 Dec 2026 08:30:03 +0000
Received: by o6.sendrift.net with SMTP id 7731-e8f4a2c9b1d06f35
	for <e.steiner@quantumbank.ch>; Tue, 08 Dec 2026 08:30:02.418 +0000 (UTC)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=alpinefintechforum.ch;
	s=sr1; t=1796718602; h=from:to:subject:date:list-unsubscribe:list-unsubscribe-post;
	bh=3Kq9vT2mXcZ0pLr7YwN4bHs8dFe1Ga6Ju5Vi0Ok2Mn8=;
	b=Tz4hW9qLx2Rb7Vn0Kc5Ym8Pj3Fs1Gd6Ue2Ia9Ow4Nt7Lb0Qr5Xk8Hv3Jm6Cz1Ep
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=sendrift.net;
	s=esp1; t=1796718602; h=from:to:subject:date:feedback-id;
	bh=3Kq9vT2mXcZ0pLr7YwN4bHs8dFe1Ga6Ju5Vi0Ok2Mn8=;
	b=Wm7cR2kTz5Hq0Lv9Xb4Ns1Pf8Dj3Gy6Ua2Oi5Ke7Mt0Bq4Zr9Lx3Vh6Cn1Sd8Ep
From: Alpine FinTech Forum <news@alpinefintechforum.ch>
To: e.steiner@quantumbank.ch
Subject: Programme released: Alpine FinTech Forum 2027, Zurich, 18-19 March
Date: Tue, 08 Dec 2026 08:30:02 +0000
Message-ID: <7731.e8f4a2c9b1d06f35@mail.alpinefintechforum.ch>
List-Unsubscribe: <https://news.alpinefintechforum.ch/u/7731/e.steiner%40quantumbank.ch?t=b6f1c2>,
 <mailto:unsub-7731-b6f1c2@mail.alpinefintechforum.ch>
List-Unsubscribe-Post: List-Unsubscribe=One-Click
Feedback-ID: 7731:dec26-programme:sendrift
X-Mailer: Sendrift Mailer
MIME-Version: 1.0
Content-Type: multipart/alternative;
	boundary="sr_alt_7731_e8f4a2c9"
Return-Path: bounce-7731-e.steiner=quantumbank.ch@mail.alpinefintechforum.ch
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 08:30:04.0417
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 9b4d27e1-3c58-4f0a-8e72-08dd17bb9f14
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: 8e255764-ac4c-4d52-a270-3746a0b6357e:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 ZR1PEPF0000A2C4:EE_|GV0P278MB0519:EE_|ZR0P278MB0844:EE_
X-MS-Exchange-Organization-AuthSource:
 ZR1PEPF0000A2C4.CHEP278.PROD.OUTLOOK.COM
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: 9b4d27e1-3c58-4f0a-8e72-08dd17bb9f14
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:3;ARA:13230040|4022899009|69100299015|8096899003;
X-Forefront-Antispam-Report:
 CIP:198.51.100.206;CTRY:CH;LANG:en;SCL:1;SRV:BULK;IPV:NLI;SFV:NSPM;H:o6.sendrift.net;PTR:o6.sendrift.net;CAT:NONE;SFS:(13230040)(4022899009)(69100299015)(8096899003);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 08:30:03.8650
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: 9b4d27e1-3c58-4f0a-8e72-08dd17bb9f14
X-MS-Exchange-CrossTenant-Id: 8e255764-ac4c-4d52-a270-3746a0b6357e
X-MS-Exchange-CrossTenant-AuthSource:
 ZR1PEPF0000A2C4.CHEP278.PROD.OUTLOOK.COM
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: GV0P278MB0519
X-MS-Exchange-Transport-EndToEndLatency: 00:00:02.8811730
X-MS-Exchange-Processed-By-BccFoldering: 15.20.8293.020
X-Microsoft-Antispam-Mailbox-Delivery:
 ucf:0;jmr:0;auth:0;dest:I;ENG:(910001)(944506478)(944626604)(920097)(930097)(3100021)(140003);`,
  },
  tools: {
    urls: [
      {
        url: VIEW,
        redirects: [{ url: VIEW, status: 302 }, { url: "https://www.alpinefintechforum.ch/newsletter/2026-12-programme?utm_source=newsletter&utm_medium=email&utm_campaign=dec26", status: 200 }],
        finalUrl: "https://www.alpinefintechforum.ch/newsletter/2026-12-programme?utm_source=newsletter&utm_medium=email&utm_campaign=dec26",
        finalTitle: "December newsletter | Alpine FinTech Forum",
        screenshotNote: "The same newsletter as a web page on the organiser's site. No form, no download.",
      },
      {
        url: PROG,
        redirects: [{ url: PROG, status: 302 }, { url: "https://www.alpinefintechforum.ch/2027/programme?utm_source=newsletter&utm_medium=email&utm_campaign=dec26", status: 200 }],
        finalUrl: "https://www.alpinefintechforum.ch/2027/programme?utm_source=newsletter&utm_medium=email&utm_campaign=dec26",
        finalTitle: "Programme 2027 | Alpine FinTech Forum",
        screenshotNote: "Agenda page listing the sessions named in the email, with speaker bios.",
      },
      {
        url: REG,
        redirects: [{ url: REG, status: 302 }, { url: "https://www.alpinefintechforum.ch/2027/register?utm_source=newsletter&utm_medium=email&utm_campaign=dec26", status: 200 }],
        finalUrl: "https://www.alpinefintechforum.ch/2027/register?utm_source=newsletter&utm_medium=email&utm_campaign=dec26",
        finalTitle: "Register | Alpine FinTech Forum 2027",
        screenshotNote: "Registration form on the organiser's own domain: name, company, ticket type, invoice address. Payment by invoice or card through the organiser's checkout; no sign-in to any QuantumBank system is asked.",
      },
      {
        url: PREFS,
        finalUrl: PREFS,
        finalTitle: "Email preferences | Alpine FinTech Forum",
        screenshotNote: "Checkboxes for programme news, speaker announcements and partner offers. No password asked.",
      },
      {
        url: UNSUB,
        finalUrl: UNSUB,
        finalTitle: "Unsubscribe | Alpine FinTech Forum",
        screenshotNote: "One-click unsubscribe confirmation for e.steiner@quantumbank.ch. No other data asked.",
      },
      {
        url: PRIVACY,
        finalUrl: PRIVACY,
        finalTitle: "Privacy policy | Alpine FinTech Forum",
        screenshotNote: "Privacy policy naming Sendrift as the email processor.",
      },
    ],
    domains: [
      {
        domain: "alpinefintechforum.ch",
        registered: "2016-04-12",
        registrar: "SWITCH Foundation (registry)",
        registrant: "Not disclosed (.ch registry policy)",
        nameServers: ["ns1.alpinefintechforum.ch", "ns2.alpinefintechforum.ch"],
        mx: ["10 mx1.alpinefintechforum.ch"],
        spf: "v=spf1 mx include:_spf.sendrift.net -all",
        dmarc: "v=DMARC1; p=quarantine; rua=mailto:dmarc@alpinefintechforum.ch",
        a: ["198.51.100.64"],
        asn: "AS64534 (Limmat Cloud AG, CH)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Business", "Events"],
        firstSeen: "2016-05-02",
        cert: {
          issuer: "Sectigo RSA Domain Validation Secure Server CA",
          subject: "CN=alpinefintechforum.ch",
          san: ["alpinefintechforum.ch", "www.alpinefintechforum.ch", "news.alpinefintechforum.ch", "click.alpinefintechforum.ch"],
          notBefore: "2026-03-18",
          notAfter: "2027-04-17",
          ctFirstSeen: "2026-03-18",
        },
      },
      {
        domain: "mail.alpinefintechforum.ch",
        registered: "2016-04-12",
        registrar: "SWITCH Foundation (registry)",
        registrant: "Subdomain of alpinefintechforum.ch (bounce and return-path domain)",
        mx: ["10 bounce.sendrift.net"],
        spf: "v=spf1 include:_spf.sendrift.net -all",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Business", "Events"],
      },
      {
        domain: "sendrift.net",
        registered: "2013-07-22",
        registrar: "Gandi SAS",
        registrant: "Sendrift SAS",
        nameServers: ["ns1.sendrift.net", "ns2.sendrift.net"],
        spf: "v=spf1 ip4:198.51.100.205 ip4:198.51.100.206 ip4:198.51.100.207 ip4:198.51.100.208 ip4:198.51.100.209 -all",
        asn: "AS64600 (Sendrift SAS)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Email marketing service"],
      },
    ],
    ips: [
      {
        ip: "198.51.100.206",
        asn: "AS64600 (Sendrift SAS)",
        country: "France",
        rdns: "o6.sendrift.net",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean", note: "Email service provider pool" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
    ],
    messageTrace: {
      recipients: 14,
      delivered: 14,
      clicked: 2,
      note: "14 QuantumBank recipients, all on the 2026 attendee list kept by Procurement (event invoices paid in March 2026). Same sender roughly once a month since February 2026; no earlier reports.",
    },
  },
  skills: ["Click-tracking redirectors", "DKIM alignment with an email service provider", "Return-Path on a bounce subdomain", "Bulk complaint level", "Closing a reported legitimate mail"],
};
