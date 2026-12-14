import type { PhishCase } from "../types";

const VIEW = "https://click.alpinefintechforum.ch/ls/click?upn=u001.Hq3Xv8kLm2Rt0YwP9aZc4Nd7Ej1Bs6Fg5Ui2Oo8Kx3Vb-2FqTr7Ym0Wn4Lp1Cs9Dh6Aj5Ze8Gk3Ub2Ix7Fv0Rq4Ot1Ny6Mw9Ps5El2Ka8Hd3Jc7Bz0Qx";
const PROG = "https://click.alpinefintechforum.ch/ls/click?upn=u001.Hq3Xv8kLm2Rt0YwP9aZc4Nd7Ej1Bs6Fg5Ui2Oo8Kx3Vb-2FqTr7Ym0Wn4Lp1Cs9Dh6Aj5Ze8Gk3Ub2Ix7Fv0Rq4Ot1Ny6Mw9Ps5El2Ka8Hd3Jc7Bz0Qy";
const REG = "https://click.alpinefintechforum.ch/ls/click?upn=u001.Hq3Xv8kLm2Rt0YwP9aZc4Nd7Ej1Bs6Fg5Ui2Oo8Kx3Vb-2FqTr7Ym0Wn4Lp1Cs9Dh6Aj5Ze8Gk3Ub2Ix7Fv0Rq4Ot1Ny6Mw9Ps5El2Ka8Hd3Jc7Bz0Qz";
const PREFS = "https://news.alpinefintechforum.ch/p/7731/l.marbach%40ek-lindenau.ch?t=b6f1c2";
const UNSUB = "https://news.alpinefintechforum.ch/u/7731/l.marbach%40ek-lindenau.ch?t=b6f1c2";
const PRIVACY = "https://www.alpinefintechforum.ch/privacy";
const WEB = "https://www.alpinefintechforum.ch/newsletter/2026-12-programme?utm_source=newsletter&utm_medium=email&utm_campaign=dec26";
const PROG_PAGE = "https://www.alpinefintechforum.ch/2027/programme?utm_source=newsletter&utm_medium=email&utm_campaign=dec26";
const REG_PAGE = "https://www.alpinefintechforum.ch/2027/register?utm_source=newsletter&utm_medium=email&utm_campaign=dec26";

export const case_: PhishCase = {
  id: "fintech-forum-programme",
  title: "Conference programme email",
  channel: "email",
  level: "advanced",
  org: { name: "Ersparniskasse Lindenau", sector: "Cooperative savings bank", country: "Switzerland", size: "about 300 staff", mailPlatform: "Exchange Online (Switzerland region)", domain: "ek-lindenau.ch" },
  brief:
    "l.marbach (Credit Risk Officer) used the Report button in the mail client at 09:47 on an email about a conference programme. She asks whether she can use the registration link. " +
    "Work the report and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Alpine FinTech Forum",
    fromAddress: "news@alpinefintechforum.ch",
    fromSpot: "s1",
    to: "l.marbach@ek-lindenau.ch",
    date: "Tue 08/12/2026 09:30",
    dateSpot: "s3",
    subject: "Programme released: Alpine FinTech Forum 2027, Zurich, 18-19 March",
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "Outside sender: this email comes from outside Ersparniskasse Lindenau. Do not click links or open attachments unless you recognise the sender and know the content is safe." },
    ],
    body: [
      { t: "small", inl: [{ t: "link", spot: "s5", text: "View this email in your browser", href: VIEW }] },
      { t: "logo", spot: "s6", brand: "Alpine FinTech Forum", color: "#0e7490", sub: "Zurich, 18-19 March 2027" },
      { t: "h", inl: [{ t: "spot", spot: "s7", text: "The 2027 programme is live" }] },
      { t: "p", inl: [{ t: "spot", spot: "s8", text: "Dear Lea Marbach," }] },
      { t: "p", inl: [
        { t: "spot", spot: "s9", text: "Thank you for joining us at the 2026 forum in Zurich." },
        " Over two days in March we will bring together risk, payments and technology leaders from Swiss and European banks. Here are some of the sessions confirmed so far:",
      ] },
      { t: "list", items: [
        [{ t: "b", text: "Opening keynote: " }, "Real-time payments and fraud in 2027, Dr. Lena Brunold, Helvetic Payments Council"],
        [{ t: "b", text: "Panel: " }, "Operational resilience under DORA, two years in"],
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
      { t: "small", inl: [{ t: "spot", spot: "s15", text: "You receive this email because you registered for Alpine FinTech Forum 2026 with l.marbach@ek-lindenau.ch." }] },
      { t: "small", inl: [
        { t: "link", spot: "s16", text: "Manage preferences", href: PREFS }, "  |  ",
        { t: "link", spot: "s17", text: "Unsubscribe", href: UNSUB }, "  |  ",
        { t: "link", spot: "s18", text: "Privacy policy", href: PRIVACY },
      ] },
      { t: "small", inl: [{ t: "spot", spot: "s19", text: "Alpine FinTech Forum AG, Talstrasse 58, 8001 Zurich, Switzerland" }] },
    ],
    headerSpots: [
      { spot: "h6", header: "Authentication-Results", match: "spf=fail (sender IP is 198.51.100.206)" },
      { spot: "h1", header: "DKIM-Signature", match: "d=alpinefintechforum.ch" },
      { spot: "h2", header: "X-Microsoft-Antispam", match: "BCL:3" },
      { spot: "h3", header: "List-Unsubscribe", match: "news.alpinefintechforum.ch" },
      { spot: "h4", header: "Return-Path", match: "l.marbach=ek-lindenau.ch@alpinefintechforum.ch" },
      { spot: "h5", header: "Received", match: "mta206.sendrift.net (198.51.100.206)" },
    ],
    reportedBy: "l.marbach@ek-lindenau.ch via the Report button in the mail client, Tue 08/12/2026 09:47",
    rawHeaders: `Received: from GV0P278MB0519.CHEP278.PROD.OUTLOOK.COM (::1) by
 ZR0P278MB0844.CHEP278.PROD.OUTLOOK.COM with HTTPS; Tue, 8 Dec 2026 08:30:05
 +0000
Received: from ZR0P278CA0133.CHEP278.PROD.OUTLOOK.COM (2603:10a6:910:40::9)
 by GV0P278MB0519.CHEP278.PROD.OUTLOOK.COM (2603:10a6:710:4b::12) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10415.8; Tue, 8 Dec
 2026 08:30:04 +0000
Received: from ZR1PEPF0000A2C4.CHEP278.PROD.OUTLOOK.COM
 (2603:10a6:910:40:cafe::7b) by ZR0P278CA0133.outlook.office365.com
 (2603:10a6:910:40::9) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10415.8 via Frontend Transport; Tue,
 8 Dec 2026 08:30:04 +0000
Received: from mta206.sendrift.net (198.51.100.206) by
 ZR1PEPF0000A2C4.mail.protection.outlook.com (10.167.247.23) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.10415.8
 via Frontend Transport; Tue, 8 Dec 2026 08:30:03 +0000
Received: by mta206.sendrift.net id 5Tn8Wc0003Kd for <l.marbach@ek-lindenau.ch>;
	Tue, 8 Dec 2026 08:30:02 +0000 (UTC)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=alpinefintechforum.ch;
	s=sr1; t=1796718602; h=from:to:subject:date:list-unsubscribe:list-unsubscribe-post;
	bh=oEIzyLE7HGhFCzj7YqL/mv4Ws+yraIsVedbaoGk+eAU=;
	b=+1IzcVyhROHuvRH5LnHFoQcTEKMnoUjxW866j0zaVRzgXXsObqwAt4aWyr/Q
	 tXf7TdtXvz6P11yE0GMsiscbEKVmL3O7e1IFnsao1habk9CqNjEeysTnecMRHA1/dLgejHED
	 1ub50fm/AkZkiKeySPpaj9GDoN2M+rh1k+UJ86j1Gy061Zcb0MVTdozWD9MjiimV8uD5OK3M
	 Fr4H9uyCVcpy7FD/9US8+z+ebc9D5/z1RKmePDSUUinEad8zwqzQX0TkInU1nn+M7s7390LY
	 mlcrCEAssSJJNXQ/Df/3n65au7au0dkgJzVycnfKggkQHgfpLeF2yTWaXW2FTNMylA==
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=sendrift.net;
	s=esp1; t=1796718602; h=from:to:subject:date:feedback-id;
	bh=oEIzyLE7HGhFCzj7YqL/mv4Ws+yraIsVedbaoGk+eAU=;
	b=CGfO8WemXQLt4rMjU5YTDBRCOdAEkHFf7wkGs5LxQUU7K0p8SRYyBv2YgZuF
	 xQhrL5iwbGZcCMVcJ3sLiDkgVnlTn0f5qMSqV41gg8qVJs4dQ89Ynz5BTVLzWk9YYhLGQ+1/
	 B4uJmRDhekVCMQ1Gv4glTZnTFMagdtJWH9YgKEb4iBoATvlN1F2H1oY7VQneQeIJgj7dJeuI
	 Zt/sn7dgOnIOQ9CuGYzZYp2HbIOMwrp9iO/2IQ9xN1xxnH/MyBO2AhAP86kE0tsm+0VyQpqG
	 qwIkjfJpaia0v9+HjLZ6y8HZb1+POwEKER+F96KSRLayjKEwmv99Abmcw1XXn8JAlg==
From: Alpine FinTech Forum <news@alpinefintechforum.ch>
To: l.marbach@ek-lindenau.ch
Subject: Programme released: Alpine FinTech Forum 2027, Zurich, 18-19 March
Date: Tue, 08 Dec 2026 08:30:02 +0000
Message-ID: <5Tn8Wc0003Kd.dec26-programme.b6f1@sendrift.net>
List-Unsubscribe: <https://news.alpinefintechforum.ch/u/7731/l.marbach%40ek-lindenau.ch?t=b6f1c2>,
 <mailto:unsub-7731-b6f1c2@news.alpinefintechforum.ch>
List-Unsubscribe-Post: List-Unsubscribe=One-Click
Feedback-ID: dec26-programme:alpinefintechforum:sendrift
X-Mailer: Sendrift Mailer
MIME-Version: 1.0
Content-Type: multipart/alternative;
	boundary="sr_alt_7731_e8f4a2c9"
Return-Path: <bounces+7731-l.marbach=ek-lindenau.ch@alpinefintechforum.ch>
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 08:30:04.0417
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 9b4d27e1-3c58-4f0a-8e72-08df550574a3
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: 7970d5cf-df83-4d72-9f08-5cfc3e1dc5c0:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 ZR1PEPF0000A2C4:EE_|GV0P278MB0519:EE_|ZR0P278MB0844:EE_
X-MS-Exchange-Organization-AuthSource:
 ZR1PEPF0000A2C4.CHEP278.PROD.OUTLOOK.COM
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: 9b4d27e1-3c58-4f0a-8e72-08df550574a3
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:3;ARA:13230040|4022899009|69100299015|8096899003;
X-Forefront-Antispam-Report:
 CIP:198.51.100.206;CTRY:IE;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mta206.sendrift.net;PTR:mta206.sendrift.net;CAT:NONE;SFS:(13230040)(4022899009)(69100299015)(8096899003);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 08:30:03.8650
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: 9b4d27e1-3c58-4f0a-8e72-08df550574a3
X-MS-Exchange-CrossTenant-Id: 7970d5cf-df83-4d72-9f08-5cfc3e1dc5c0
X-MS-Exchange-CrossTenant-AuthSource:
 ZR1PEPF0000A2C4.CHEP278.PROD.OUTLOOK.COM
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: GV0P278MB0519
X-MS-Exchange-Transport-EndToEndLatency: 00:00:02.8811730
X-MS-Exchange-Processed-By-BccFoldering: 15.20.10415.008
X-Microsoft-Antispam-Mailbox-Delivery:
 ucf:0;jmr:0;auth:0;dest:I;ENG:(910001)(944506478)(944626604)(920097)(930097)(3100021)(140003);`,
    gateway: {
      mxHop: "ZR1PEPF0000A2C4.mail.protection.outlook.com",
      stamp: `Authentication-Results: spf=fail (sender IP is 198.51.100.206)
 smtp.mailfrom=alpinefintechforum.ch; dkim=pass (signature was verified)
 header.d=alpinefintechforum.ch;dmarc=pass action=none
 header.from=alpinefintechforum.ch;compauth=pass reason=100
Received-SPF: Fail (protection.outlook.com: domain of alpinefintechforum.ch does
 not designate 198.51.100.206 as permitted sender)
 receiver=protection.outlook.com; client-ip=198.51.100.206;
 helo=mta206.sendrift.net;`,
    },
  },
  tools: {
    people: [
      { user: "l.marbach", role: "Credit risk officer (reported the message)" },
      { user: "m.gisler", role: "Head of retail banking" },
      { user: "r.ammann", role: "Credit officer" },
      { user: "t.kaufmann", role: "Compliance officer" },
      { user: "b.zurfluh", role: "Payments operations specialist" },
      { user: "l.odermatt", role: "IT architect" },
      { user: "s.inderbitzin", role: "Treasury analyst" },
      { user: "c.rohrer", role: "Branch manager" },
      { user: "f.betschart", role: "Digital channels manager" },
      { user: "n.waser", role: "Risk manager" },
      { user: "d.amstutz", role: "Marketing lead" },
      { user: "k.bucher", role: "Board secretary" },
      { user: "j.fassbind", role: "Mortgage advisor" },
      { user: "a.mettler", role: "Head of IT operations" },
    ],
    urls: [
      {
        url: VIEW,
        redirects: [{ url: VIEW, status: 302 }, { url: WEB, status: 200 }],
        finalUrl: WEB,
        finalTitle: "December newsletter | Alpine FinTech Forum",
        httpRequests: [
          { method: "GET", url: VIEW, status: 302, note: "Server: sendrift-click; Location on www.alpinefintechforum.ch" },
          { method: "GET", url: WEB, status: 200, note: "text/html, 48 KB" },
          { method: "GET", url: "https://www.alpinefintechforum.ch/assets/site.css", status: 200, note: "text/css, 22 KB" },
        ],
        screenshotNote: "The same newsletter as a web page on www.alpinefintechforum.ch. Forms: 0. Files downloaded: 0.",
      },
      {
        url: PROG,
        redirects: [{ url: PROG, status: 302 }, { url: PROG_PAGE, status: 200 }],
        finalUrl: PROG_PAGE,
        finalTitle: "Programme 2027 | Alpine FinTech Forum",
        httpRequests: [
          { method: "GET", url: PROG, status: 302, note: "Server: sendrift-click; Location on www.alpinefintechforum.ch" },
          { method: "GET", url: PROG_PAGE, status: 200, note: "text/html, 63 KB" },
        ],
        screenshotNote: "Agenda page listing the sessions named in the email, with speaker bios. Forms: 0. Files downloaded: 0.",
      },
      {
        url: REG,
        redirects: [{ url: REG, status: 302 }, { url: REG_PAGE, status: 200 }],
        finalUrl: REG_PAGE,
        finalTitle: "Register | Alpine FinTech Forum 2027",
        httpRequests: [
          { method: "GET", url: REG, status: 302, note: "Server: sendrift-click; Location on www.alpinefintechforum.ch" },
          { method: "GET", url: REG_PAGE, status: 200, note: "text/html, 39 KB" },
          { method: "GET", url: "https://checkout.alpinefintechforum.ch/js/checkout.js", status: 200, note: "application/javascript, 31 KB" },
        ],
        formAction: "https://www.alpinefintechforum.ch/2027/register/submit",
        screenshotNote: "Registration form: name, company, ticket type, invoice address. Payment step on checkout.alpinefintechforum.ch (invoice or card). No password field.",
      },
      {
        url: PREFS,
        finalUrl: PREFS,
        finalTitle: "Email preferences | Alpine FinTech Forum",
        httpRequests: [{ method: "GET", url: PREFS, status: 200, note: "text/html, 12 KB" }],
        formAction: "https://news.alpinefintechforum.ch/p/7731/save",
        screenshotNote: "Checkboxes for programme news, speaker announcements and partner offers. No password field.",
      },
      {
        url: UNSUB,
        finalUrl: UNSUB,
        finalTitle: "Unsubscribe | Alpine FinTech Forum",
        httpRequests: [{ method: "GET", url: UNSUB, status: 200, note: "text/html, 6 KB" }],
        formAction: "https://news.alpinefintechforum.ch/u/7731/confirm",
        screenshotNote: "Unsubscribe confirmation for l.marbach@ek-lindenau.ch with one button. No other field.",
      },
      {
        url: PRIVACY,
        finalUrl: PRIVACY,
        finalTitle: "Privacy policy | Alpine FinTech Forum",
        httpRequests: [{ method: "GET", url: PRIVACY, status: 200, note: "text/html, 27 KB" }],
        screenshotNote: "Privacy policy naming Sendrift as the email processor.",
      },
    ],
    domains: [
      {
        domain: "alpinefintechforum.ch",
        registered: "2016-04-12",
        registrar: "Hostpoint AG",
        registrant: "Not disclosed (.ch registry policy)",
        nameServers: ["ns1.alpinefintechforum.ch", "ns2.alpinefintechforum.ch"],
        mx: ["10 mx1.alpinefintechforum.ch"],
        spf: "v=spf1 ip4:198.51.100.64/30 ip4:198.51.100.70 -all",
        dmarc: "v=DMARC1; p=quarantine; rua=mailto:dmarc@alpinefintechforum.ch",
        dkim: [
          { selector: "sr1", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAkG4xMJi7oHUx2PcJtr/eq+Y1ALqSmvT8pi3wrnaQ0jhFd4xmCkB0XN7aW/EKtHpphny5eaW7fDEXuHmx9u77hGrNBQoWUiilrHR1T1ICcrLW0G2NCwEqfmASffTOi000UxRVwurJEklypvL/mGQ2xbNdE/6F0KBPsHHgXz2C20esOsdkU3piA1cZW72P93f9JoQIkneRUELjAvApQIK4zWlstWbBDjWameASce5Kolm5TlnE2TmL6/OBNHmUIHX+SORpVpRXwlyXilO/f6ykQFYn2qWILn0zNSlPhiS/ygQ//kThMKrKCl6PC2uvvj0HQAthJROBhVmC5hSQ2fdmkQIDAQAB" },
          { selector: "mx2023", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAltxHR+BeEbC/LGi/qI3ynL0yKLlXhHqqXhnuRS/alElKFwBe4hMhu7STTrGS2WlyfV5GPULfhgS/x3BChkhrna8W531TdY60waY3dO6sqa5YS0MdZwapO/EORSBqsFwu/9agMM2VeI/rSMUgD9iRaDl61VyjKOEkKSmyGPflsZlmUthxxNBlOdPeafNJ658KalBkYRqHw+JPfzoZ49GMMSaI7PPEgaYIKgeZ67tDe9bmGeM+mWYj/6XFpXOVZNzjx+SP6td21okwS+SRUCDaM1JU34Nlq7eS4FWhtS2Yhc+8ZHeMSTUcXBbQnql6RdV9hNiw+Ym276wO+P7EYpTc9wIDAQAB" },
        ],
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
          san: ["alpinefintechforum.ch", "www.alpinefintechforum.ch", "news.alpinefintechforum.ch", "checkout.alpinefintechforum.ch"],
          notBefore: "2026-10-05",
          notAfter: "2027-04-22",
          ctFirstSeen: "2026-10-05",
        },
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
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Email marketing service"],
      },
      {
        domain: "_spf.sendrift.net",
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
    ],
    ips: [
      {
        ip: "198.51.100.206",
        asn: "AS64600 (Sendrift Ltd.)",
        country: "Ireland",
        rdns: "mta206.sendrift.net",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "suspicious", note: "Shared sending pool of an email service provider; spam reports about other senders" },
          { engine: "Northwatch", verdict: "clean", note: "Email service provider pool" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
    ],
    messageTrace: { recipients: 14, delivered: 14 },
    mailboxSearch: {
      tz: "CET/CEST (Europe/Zurich)",
      rows: [
        { spot: "e1", time: "2026-12-08 09:30:03", recipient: "l.marbach@ek-lindenau.ch", sender: "news@alpinefintechforum.ch", subject: "Programme released: Alpine FinTech Forum 2027, Zurich, 18-19 March", status: "Delivered (Inbox)", messageId: "<5Tn8Wc0003Kd.dec26-programme.b6f1@sendrift.net>" },
        { time: "2026-12-08 09:30:05", recipient: "m.gisler@ek-lindenau.ch", sender: "news@alpinefintechforum.ch", subject: "Programme released: Alpine FinTech Forum 2027, Zurich, 18-19 March", status: "Delivered (Inbox)", messageId: "<5Tn8Wc0003Ke.dec26-programme.dcb4@sendrift.net>" },
        { time: "2026-12-08 09:30:07", recipient: "r.ammann@ek-lindenau.ch", sender: "news@alpinefintechforum.ch", subject: "Programme released: Alpine FinTech Forum 2027, Zurich, 18-19 March", status: "Delivered (Inbox)", messageId: "<5Tn8Wc0003Kf.dec26-programme.68e0@sendrift.net>" },
        { time: "2026-12-08 09:30:09", recipient: "t.kaufmann@ek-lindenau.ch", sender: "news@alpinefintechforum.ch", subject: "Programme released: Alpine FinTech Forum 2027, Zurich, 18-19 March", status: "Delivered (Inbox)", messageId: "<5Tn8Wc0003Kg.dec26-programme.7e03@sendrift.net>" },
        { time: "2026-12-08 09:30:11", recipient: "b.zurfluh@ek-lindenau.ch", sender: "news@alpinefintechforum.ch", subject: "Programme released: Alpine FinTech Forum 2027, Zurich, 18-19 March", status: "Delivered (Inbox)", messageId: "<5Tn8Wc0003Kh.dec26-programme.2fd0@sendrift.net>" },
        { time: "2026-12-08 09:30:13", recipient: "l.odermatt@ek-lindenau.ch", sender: "news@alpinefintechforum.ch", subject: "Programme released: Alpine FinTech Forum 2027, Zurich, 18-19 March", status: "Delivered (Inbox)", messageId: "<5Tn8Wc0003Ki.dec26-programme.db16@sendrift.net>" },
        { time: "2026-12-08 09:30:15", recipient: "s.inderbitzin@ek-lindenau.ch", sender: "news@alpinefintechforum.ch", subject: "Programme released: Alpine FinTech Forum 2027, Zurich, 18-19 March", status: "Delivered (Inbox)", messageId: "<5Tn8Wc0003Kj.dec26-programme.1b56@sendrift.net>" },
        { time: "2026-12-08 09:30:17", recipient: "c.rohrer@ek-lindenau.ch", sender: "news@alpinefintechforum.ch", subject: "Programme released: Alpine FinTech Forum 2027, Zurich, 18-19 March", status: "Delivered (Inbox)", messageId: "<5Tn8Wc0003Kk.dec26-programme.bb9a@sendrift.net>" },
        { time: "2026-12-08 09:30:19", recipient: "f.betschart@ek-lindenau.ch", sender: "news@alpinefintechforum.ch", subject: "Programme released: Alpine FinTech Forum 2027, Zurich, 18-19 March", status: "Delivered (Inbox)", messageId: "<5Tn8Wc0003Km.dec26-programme.2f5f@sendrift.net>" },
        { time: "2026-12-08 09:30:21", recipient: "n.waser@ek-lindenau.ch", sender: "news@alpinefintechforum.ch", subject: "Programme released: Alpine FinTech Forum 2027, Zurich, 18-19 March", status: "Delivered (Inbox)", messageId: "<5Tn8Wc0003Kn.dec26-programme.e555@sendrift.net>" },
        { time: "2026-12-08 09:30:23", recipient: "d.amstutz@ek-lindenau.ch", sender: "news@alpinefintechforum.ch", subject: "Programme released: Alpine FinTech Forum 2027, Zurich, 18-19 March", status: "Delivered (Inbox)", messageId: "<5Tn8Wc0003Kp.dec26-programme.a632@sendrift.net>" },
        { time: "2026-12-08 09:30:25", recipient: "k.bucher@ek-lindenau.ch", sender: "news@alpinefintechforum.ch", subject: "Programme released: Alpine FinTech Forum 2027, Zurich, 18-19 March", status: "Delivered (Inbox)", messageId: "<5Tn8Wc0003Kq.dec26-programme.3d18@sendrift.net>" },
        { time: "2026-12-08 09:30:27", recipient: "j.fassbind@ek-lindenau.ch", sender: "news@alpinefintechforum.ch", subject: "Programme released: Alpine FinTech Forum 2027, Zurich, 18-19 March", status: "Delivered (Inbox)", messageId: "<5Tn8Wc0003Kr.dec26-programme.8a3b@sendrift.net>" },
        { time: "2026-12-08 09:30:29", recipient: "a.mettler@ek-lindenau.ch", sender: "news@alpinefintechforum.ch", subject: "Programme released: Alpine FinTech Forum 2027, Zurich, 18-19 March", status: "Delivered (Inbox)", messageId: "<5Tn8Wc0003Ks.dec26-programme.99e6@sendrift.net>" },
        { spot: "e2", time: "2026-11-10 09:30:04", recipient: "l.marbach@ek-lindenau.ch", sender: "news@alpinefintechforum.ch", subject: "November: speakers announced", status: "Delivered (Inbox)", messageId: "<4Hm1Ra0007Qs.nov26-speakers.36d9@sendrift.net>" },
        { spot: "e3", time: "2026-10-06 09:30:02", recipient: "l.marbach@ek-lindenau.ch", sender: "news@alpinefintechforum.ch", subject: "Save the date: Alpine FinTech Forum 2027", status: "Delivered (Inbox)", messageId: "<3Gd9Lb0004Tw.oct26-savedate.a811@sendrift.net>" },
        { time: "2026-03-23 16:05:11", recipient: "l.marbach@ek-lindenau.ch", sender: "news@alpinefintechforum.ch", subject: "Thank you for attending Alpine FinTech Forum 2026", status: "Delivered (Inbox)", messageId: "<8Bq5Zn0001Fx.mar26-thanks.3360@sendrift.net>" },
      ],
    },
    businessRecords: [
      {
        spot: "e4",
        system: "Procurement: events and training register",
        title: "Alpine FinTech Forum 2026, Zurich, 19-20 March 2026",
        fields: [
          { k: "Organiser", v: "Alpine FinTech Forum (alpinefintechforum.ch)" },
          { k: "Attendees", v: "14 staff (Risk, Compliance, Payments), list attached to the purchase order" },
          { k: "Includes", v: "l.marbach (Credit Risk Officer)" },
          { k: "Purchase order", v: "PO-2026-0311, paid 2026-03-02 by bank transfer" },
        ],
      },
    ],
  },
};
