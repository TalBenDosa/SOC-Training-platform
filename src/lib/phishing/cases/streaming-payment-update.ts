import type { PhishCase } from "../types";

const LINK = "http://flikwave-billing.com/account/update.php?ref=FW-88213&m=l.willems%40medcorehealth.org";
const CARD = "http://flikwave-billing.com/account/card.php?ref=FW-88213";

export const case_: PhishCase = {
  id: "streaming-payment-update",
  title: "Membership payment message",
  channel: "email",
  level: "beginner",
  company: "medcore",
  brief:
    "l.willems (Ward Administrator) forwarded a message to the SOC mailbox at 08:05 asking whether she must update her card for her streaming membership. " +
    "Decide what it is, flag what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Flikwave",
    fromAddress: "billing@flikwave-billing.com",
    fromSpot: "s1",
    avatar: "flickwave",
    to: "l.willems@medcorehealth.org",
    date: "Tue 08/12/2026 06:58",
    dateSpot: "s3",
    subject: "Your payment was declined - update your details to keep watching",
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "[EXTERNAL] This message came from outside MedCore. Do not click links or open attachments unless you recognise the sender." },
    ],
    theme: { page: "#120b1f", card: "#1a1230", text: "#ece8f7", muted: "#9d93b8", link: "#F59E0B", font: "sans", width: 560 },
    body: [
      { t: "brandmark", spot: "s5", brand: "flickwave", text: "Flikwave", size: 26 },
      { t: "h", inl: [{ t: "spot", spot: "s6", text: "Your payment was declined" }] },
      { t: "p", inl: [{ t: "spot", spot: "s7", text: "Dear Member," }] },
      { t: "p", inl: [
        "We were unable to process your payment for your ", { t: "spot", spot: "s8", text: "Premium plan" },
        ". Your bank may have declined the charge, or your card details may be out of date.",
      ] },
      { t: "p", inl: [
        { t: "spot", spot: "s9", text: "Update your payment details within 48 hours", bold: true },
        " or ",
        { t: "spot", spot: "s10", text: "your membership will be cancelled and your profiles and watch history permanently deleted" },
        ".",
      ] },
      { t: "button", spot: "s11", text: "UPDATE PAYMENT", href: LINK, color: "#F59E0B", textColor: "#1E1033", shape: "rect", full: true },
      { t: "p", inl: [
        "You can also go to ",
        { t: "link", spot: "s12", text: "flickwave.tv/account/billing", href: LINK },
        " and sign in.",
      ] },
      { t: "p", inl: [{ t: "spot", spot: "s13", text: "We're here to help if you need it. Visit the Help Centre for more info or contact us." }] },
      { t: "p", inl: ["-", { t: "spot", spot: "s14", text: "Your friends at Flikwave" }] },
      { t: "hr" },
      { t: "footerlinks", links: [
        { spot: "s15", text: "Help Centre", href: "https://help.flickwave.tv/" },
        { spot: "s16", text: "Terms of Use", href: "https://www.flickwave.tv/legal/terms" },
        { spot: "s17", text: "Privacy", href: "https://www.flickwave.tv/legal/privacy" },
      ] },
      { t: "small", inl: [{ t: "spot", spot: "s18", text: "This account email was sent to l.willems@medcorehealth.org." }] },
      { t: "small", inl: [{ t: "spot", spot: "s19", text: "Flickwave Media B.V., Rozenhof 14, 1012 AB Amsterdam, the Netherlands" }] },
    ],
    headerSpots: [
      { spot: "h1", header: "Return-Path", match: "billing@flikwave-billing.com" },
      { spot: "h2", header: "Received", match: "mail.flikwave-billing.com (203.0.113.83)" },
      { spot: "h3", header: "X-Mailer", match: "PHPMailer 6.9.1" },
      { spot: "h4", header: "X-MS-Exchange-Organization-AuthAs", match: "Anonymous" },
    ],
    reportedBy: "l.willems@medcorehealth.org, forwarded as an attachment to soc@medcorehealth.org, Tue 08/12/2026 08:05",
    rawHeaders: `Received: from AM8PR04MB7745.eurprd04.prod.outlook.com (::1) by
 DB9PR04MB8412.eurprd04.prod.outlook.com with HTTPS; Tue, 8 Dec 2026 05:58:24
 +0000
Received: from AS9PR06CA0388.eurprd06.prod.outlook.com (2603:10a6:20b:461::1c)
 by AM8PR04MB7745.eurprd04.prod.outlook.com (2603:10a6:20b:24d::7) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.8293.22; Tue, 8 Dec
 2026 05:58:23 +0000
Received: from AM4PEPF00027A6C.eurprd04.prod.outlook.com
 (2603:10a6:20b:461:cafe::5b) by AS9PR06CA0388.outlook.office365.com
 (2603:10a6:20b:461::1c) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.8293.22 via Frontend Transport; Tue,
 8 Dec 2026 05:58:23 +0000
Received: from mail.flikwave-billing.com (203.0.113.83) by
 AM4PEPF00027A6C.mail.protection.outlook.com (10.167.16.90) with Microsoft
 SMTP Server (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id
 15.20.8293.22 via Frontend Transport; Tue, 8 Dec 2026 05:58:22 +0000
Received: from localhost (localhost [127.0.0.1])
	by mail.flikwave-billing.com (Postfix) with ESMTPSA id 4dQ8Wd0Mq7z2bTn
	for <l.willems@medcorehealth.org>; Tue,  8 Dec 2026 05:58:20 +0000 (UTC)
From: Flikwave <billing@flikwave-billing.com>
To: l.willems@medcorehealth.org
Subject: Your payment was declined - update your details to keep watching
Date: Tue, 8 Dec 2026 05:58:20 +0000
Message-ID: <c71e0a94b25d4f1a8e03@flikwave-billing.com>
X-Mailer: PHPMailer 6.9.1 (https://github.com/PHPMailer/PHPMailer)
MIME-Version: 1.0
Content-Type: multipart/alternative;
	boundary="b1_Lw7pQ2zN0aR4kT9x"
Return-Path: billing@flikwave-billing.com
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 05:58:23.4471
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 9c41d2a7-3b5e-4f08-7d21-08dd17a1e6b3
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: 768740b9-44ef-4d51-95aa-b8de0fb44774:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 AM4PEPF00027A6C:EE_|AM8PR04MB7745:EE_|DB9PR04MB8412:EE_
X-MS-Exchange-Organization-AuthSource:
 AM4PEPF00027A6C.eurprd04.prod.outlook.com
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: 9c41d2a7-3b5e-4f08-7d21-08dd17a1e6b3
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|82310400026|376014|61400799027;
X-Forefront-Antispam-Report:
 CIP:203.0.113.83;CTRY:LT;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mail.flikwave-billing.com;PTR:mail.flikwave-billing.com;CAT:NONE;SFS:(13230040)(82310400026)(376014)(61400799027);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 05:58:22.9017
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: 9c41d2a7-3b5e-4f08-7d21-08dd17a1e6b3
X-MS-Exchange-CrossTenant-Id: 768740b9-44ef-4d51-95aa-b8de0fb44774
X-MS-Exchange-CrossTenant-AuthSource:
 AM4PEPF00027A6C.eurprd04.prod.outlook.com
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: AM8PR04MB7745
X-MS-Exchange-Transport-EndToEndLatency: 00:00:01.8812054
X-MS-Exchange-Processed-By-BccFoldering: 15.20.8293.020`,
  },
  tools: {
    urls: [
      {
        url: LINK,
        redirects: [
          { url: LINK, status: 302 },
          { url: CARD, status: 200 },
        ],
        finalUrl: CARD,
        finalTitle: "Flikwave - Update payment",
        httpRequests: [
          { method: "GET", url: LINK, status: 302, note: "Location: card.php?ref=FW-88213" },
          { method: "GET", url: CARD, status: 200, note: "text/html, 7.4 KB, Server: nginx/1.24.0, no TLS" },
          { method: "GET", url: "http://flikwave-billing.com/account/assets/fw.css", status: 200, note: "text/css, 2.8 KB" },
          { method: "GET", url: "http://flikwave-billing.com/account/assets/logo.png", status: 200, note: "image/png, 6.2 KB" },
        ],
        formAction: "http://flikwave-billing.com/account/save.php",
        screenshotNote:
          "A dark purple page with the word 'FLIKWAVE' at the top asks for the account email and password, then name on card, card number, expiry date, CVV and date of birth. " +
          "The address bar shows 'Not secure'. No request goes to flickwave.tv.",
      },
      {
        url: "https://help.flickwave.tv/",
        redirects: [
          { url: "https://help.flickwave.tv/", status: 302 },
          { url: "https://help.flickwave.tv/nl-en/", status: 200 },
        ],
        finalUrl: "https://help.flickwave.tv/nl-en/",
        finalTitle: "Flickwave Help Centre",
        httpRequests: [
          { method: "GET", url: "https://help.flickwave.tv/", status: 302, note: "Location: https://help.flickwave.tv/nl-en/ (region from the visitor IP, language from Accept-Language)" },
          { method: "GET", url: "https://help.flickwave.tv/nl-en/", status: 200, note: "text/html, 64 KB" },
        ],
        screenshotNote: "Dark Flickwave help page with an amber search button and a 'Billing and payments' section. A pinned article reads 'Flickwave will never ask for your card details by email or text message'.",
      },
      {
        url: "https://www.flickwave.tv/legal/terms",
        finalUrl: "https://www.flickwave.tv/legal/terms",
        finalTitle: "Terms of Use | Flickwave",
        httpRequests: [
          { method: "GET", url: "https://www.flickwave.tv/legal/terms", status: 200, note: "text/html, 92 KB; Server: envoy" },
          { method: "GET", url: "https://assets.flickwave.tv/web/fw-legal.b71c.css", status: 200, note: "text/css, 11 KB" },
        ],
        screenshotNote: "The Flickwave Terms of Use, effective 1 July 2026, as plain text on the dark site layout. No form.",
      },
      {
        url: "https://www.flickwave.tv/legal/privacy",
        redirects: [
          { url: "https://www.flickwave.tv/legal/privacy", status: 301 },
          { url: "https://www.flickwave.tv/legal/privacy-statement", status: 200 },
        ],
        finalUrl: "https://www.flickwave.tv/legal/privacy-statement",
        finalTitle: "Privacy Statement | Flickwave",
        httpRequests: [
          { method: "GET", url: "https://www.flickwave.tv/legal/privacy", status: 301, note: "Location: /legal/privacy-statement" },
          { method: "GET", url: "https://www.flickwave.tv/legal/privacy-statement", status: 200, note: "text/html, 71 KB" },
        ],
        screenshotNote: "The Flickwave privacy statement. The old /legal/privacy path still forwards to it, which is why a template copied from an older genuine mail still works.",
      },
    ],
    domains: [
      {
        domain: "flikwave-billing.com",
        registered: "2026-12-06",
        registrar: "NameSilo, LLC",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.dnsowl.com", "ns2.dnsowl.com", "ns3.dnsowl.com"],
        mx: ["10 mail.flikwave-billing.com"],
        spf: "v=spf1 ip4:203.0.113.83 -all",
        a: ["203.0.113.83"],
        asn: "AS64531 (Baltrion Hosting UAB, LT)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "suspicious", note: "Newly registered; one letter from a streaming brand" },
          { engine: "Northwatch", verdict: "malicious", note: "Listed 2026-12-08 after user reports; page asks for card number and CVV" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Newly registered domain"],
        firstSeen: "2026-12-07",
      },
      {
        domain: "flickwave.tv",
        registered: "2013-02-18",
        registrar: "MarkMonitor Inc.",
        registrant: "Flickwave Media B.V.",
        nameServers: ["ns1.flickwave.tv", "ns2.flickwave.tv"],
        mx: ["10 mx1.flickwave.tv", "20 mx2.flickwave.tv"],
        spf: "v=spf1 include:_spf.flickwave.tv -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@flickwave.tv",
        a: ["192.0.2.110"],
        asn: "AS64622 (Flickwave Media B.V., NL)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Streaming media"],
      },
    ],
    ips: [
      {
        ip: "203.0.113.83",
        asn: "AS64531 (Baltrion Hosting UAB)",
        country: "Lithuania",
        rdns: "mail.flikwave-billing.com",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "suspicious", note: "Sends and hosts web pages from the same address; first seen 2026-12-07" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
    ],
    messageTrace: {
      recipients: 118,
      delivered: 118,
      clicked: 2,
      note: "Same sender and subject delivered to 118 MedCore mailboxes between 05:58 and 06:03. Check Point URL logs: 2 users opened the link (GET only); no POST to save.php was seen.",
    },
  },
  skills: ["Misspelled brand names and wordmarks", "Look-alike sender domains", "Link text versus real target", "Plain HTTP payment pages"],
};
