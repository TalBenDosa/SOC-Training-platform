import type { PhishCase } from "../types";

const LINK = "https://flickwave-members.com/account/update?ref=FW-88213&m=s.pichler%40traunfeld-uni.at";
const CARD = "https://flickwave-members.com/account/payment?ref=FW-88213";

export const case_: PhishCase = {
  id: "streaming-payment-update",
  title: "Membership payment message",
  channel: "email",
  level: "beginner",
  org: { name: "Traunfeld University", sector: "University (Institute of Earth Sciences)", country: "Austria", size: "about 4,800 staff", mailPlatform: "Self-hosted Postfix with rspamd and Dovecot", domain: "traunfeld-uni.at" },
  brief:
    "s.pichler (Institute Administrator, Institute of Earth Sciences) forwarded a message from her university mailbox to the SOC mailbox at 08:05 asking whether she must update her card for her personal streaming membership. " +
    "Decide what it is, mark what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Flickwave",
    fromAddress: "info@flickwave-members.com",
    fromSpot: "s1",
    avatar: "flickwave",
    to: "s.pichler@traunfeld-uni.at",
    date: "Tue 08/12/2026 06:58",
    dateSpot: "s3",
    subject: "There was a problem with your payment",
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "[Extern] This message comes from outside Traunfeld University. Check the sender before you click links or open attachments." },
    ],
    theme: { page: "#120b1f", card: "#1a1230", text: "#ece8f7", muted: "#9d93b8", link: "#F59E0B", font: "sans", width: 560 },
    body: [
      { t: "brandmark", spot: "s5", brand: "flickwave", size: 26 },
      { t: "h", inl: [{ t: "spot", spot: "s6", text: "Let's update your payment details" }] },
      { t: "p", inl: [{ t: "spot", spot: "s7", text: "Hi Sabine," }] },
      { t: "p", inl: [
        "We couldn't process the latest payment for your ", { t: "spot", spot: "s8", text: "Premium plan" },
        ". Your bank may have declined the charge, or the card on your account may have expired.",
      ] },
      { t: "p", inl: [
        { t: "spot", spot: "s9", text: "We'll try again over the next few days." },
        " ",
        { t: "spot", spot: "s10", text: "If the payment still doesn't go through, your membership will be put on hold until it does." },
      ] },
      { t: "button", spot: "s11", text: "UPDATE PAYMENT", href: LINK, color: "#F59E0B", textColor: "#1E1033", shape: "rect", full: true },
      { t: "p", inl: [{ t: "spot", spot: "s12", text: "You can also update your payment details in the Flickwave app under Account." }] },
      { t: "p", inl: [{ t: "spot", spot: "s13", text: "Questions? Visit the Help Centre or contact us." }] },
      { t: "p", inl: [{ t: "spot", spot: "s14", text: "The Flickwave team" }] },
      { t: "hr" },
      { t: "footerlinks", links: [
        { spot: "s15", text: "Help Centre", href: "https://help.flickwave.tv/" },
        { spot: "s16", text: "Terms of Use", href: "https://www.flickwave.tv/legal/terms" },
        { spot: "s17", text: "Privacy", href: "https://www.flickwave.tv/legal/privacy" },
      ] },
      { t: "small", inl: [{ t: "spot", spot: "s18", text: "This account email was sent to s.pichler@traunfeld-uni.at." }] },
      { t: "small", inl: [{ t: "spot", spot: "s19", text: "Flickwave Media B.V., Rozenhof 14, 1012 AB Amsterdam, the Netherlands" }] },
    ],
    headerSpots: [
      { spot: "h5", header: "Authentication-Results", match: "mx1.traunfeld-uni.at" },
      { spot: "h1", header: "Return-Path", match: "info@flickwave-members.com" },
      { spot: "h2", header: "Received", match: "mail.flickwave-members.com [203.0.113.83]" },
      { spot: "h3", header: "X-Mailer", match: "PHPMailer 6.9.1" },
      { spot: "h4", header: "X-Spamd-Bar", match: "++" },
    ],
    reportedBy: "s.pichler@traunfeld-uni.at, forwarded as an attachment to soc@traunfeld-uni.at, Tue 08/12/2026 08:05",
    rawHeaders: `Return-Path: <info@flickwave-members.com>
Delivered-To: s.pichler@traunfeld-uni.at
Received: from mx1.traunfeld-uni.at ([10.20.1.11])
	by mailstore2.traunfeld-uni.at with LMTP
	id kB3xF2x1NmcYQwAAxN0Vmg
	(envelope-from <info@flickwave-members.com>)
	for <s.pichler@traunfeld-uni.at>; Tue, 08 Dec 2026 06:58:24 +0100
X-Rspamd-Queue-Id: 4jk7Yp1RFZz5Rm1
X-Rspamd-Server: mx1
X-Spamd-Bar: ++
X-Spam-Level: **
Received: from mail.flickwave-members.com (mail.flickwave-members.com [203.0.113.83])
	(using TLSv1.3 with cipher TLS_AES_256_GCM_SHA384 (256/256 bits)
	 key-exchange X25519 server-signature RSA-PSS (2048 bits) server-digest SHA256)
	(No client certificate requested)
	by mx1.traunfeld-uni.at (Postfix) with ESMTPS id 4jk7Yp1RFZz5Rm1
	for <s.pichler@traunfeld-uni.at>; Tue,  8 Dec 2026 06:58:22 +0100 (CET)
Received: from localhost (localhost [127.0.0.1])
	by mail.flickwave-members.com (Postfix) with ESMTPSA id 4jk7Ym45Bjz2bTn
	for <s.pichler@traunfeld-uni.at>; Tue,  8 Dec 2026 05:58:20 +0000 (UTC)
Date: Tue, 8 Dec 2026 05:58:20 +0000
To: s.pichler@traunfeld-uni.at
From: Flickwave <info@flickwave-members.com>
Subject: There was a problem with your payment
Message-ID: <Wm2Hq7Ta9VxL0eKc5RbY3gNo8SiFd1Ju6Pz4tQkAvE@mail.flickwave-members.com>
X-Mailer: PHPMailer 6.9.1 (https://github.com/PHPMailer/PHPMailer)
MIME-Version: 1.0
Content-Type: multipart/alternative;
	boundary="b1=_Wm2Hq7Ta9VxL0eKc5RbY3gNo8SiFd1Ju6Pz4tQkAvE"`,
    gateway: {
      mxHop: "by mx1.traunfeld-uni.at (Postfix)",
      authservId: "mx1.traunfeld-uni.at",
      stamp: `Authentication-Results: mx1.traunfeld-uni.at;
	dkim=none;
	spf=pass (mx1.traunfeld-uni.at: domain of info@flickwave-members.com designates 203.0.113.83 as permitted sender) smtp.mailfrom=info@flickwave-members.com;
	dmarc=none`,
    },
  },
  tools: {
    people: [
      { user: "s.pichler", role: "Institute administrator, Institute of Earth Sciences (forwarded the message)" },
      { user: "m.hofbauer", role: "Research associate, geophysics" },
    ],
    urls: [
      {
        url: LINK,
        redirects: [
          { url: LINK, status: 302 },
          { url: CARD, status: 200 },
        ],
        finalUrl: CARD,
        finalTitle: "Flickwave - Update payment",
        httpRequests: [
          { method: "GET", url: LINK, status: 302, note: "Location: /account/payment?ref=FW-88213" },
          { method: "GET", url: CARD, status: 200, note: "text/html, 7.4 KB, Server: nginx/1.24.0" },
          { method: "GET", url: "https://flickwave-members.com/account/assets/fw.css", status: 200, note: "text/css, 2.8 KB" },
          { method: "GET", url: "https://flickwave-members.com/account/assets/logo.png", status: 200, note: "image/png, 6.2 KB" },
        ],
        formAction: "https://flickwave-members.com/account/save",
        screenshotNote:
          "A dark purple page with the Flickwave wordmark at the top. Step 1 asks for the Flickwave account email and password; step 2 asks for name on card, card number, expiry date, CVV and date of birth. " +
          "The page has a padlock (Let's Encrypt certificate for flickwave-members.com). Every request goes to flickwave-members.com; none goes to flickwave.tv.",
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
        screenshotNote: "Dark Flickwave help page with an amber search button and a 'Billing and payments' section. A pinned article: 'Is this email from Flickwave?'.",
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
        screenshotNote: "The Flickwave privacy statement. The request for /legal/privacy returned a 301 to /legal/privacy-statement.",
      },
    ],
    domains: [
      {
        domain: "flickwave-members.com",
        registered: "2026-12-06",
        registrar: "NameSilo, LLC",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.dnsowl.com", "ns2.dnsowl.com", "ns3.dnsowl.com"],
        mx: ["10 mail.flickwave-members.com"],
        spf: "v=spf1 ip4:203.0.113.83 -all",
        a: ["203.0.113.83"],
        asn: "AS64531 (Baltrion Hosting UAB, LT)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Streaming media"],
        firstSeen: "2026-12-07",
        cert: {
          issuer: "Let's Encrypt YR2",
          subject: "CN=flickwave-members.com",
          san: ["flickwave-members.com", "mail.flickwave-members.com"],
          notBefore: "2026-12-06T19:14:08Z",
          notAfter: "2027-03-06T19:14:07Z",
          ctFirstSeen: "2026-12-06",
        },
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
        cert: {
          issuer: "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
          subject: "CN=www.flickwave.tv, O=Flickwave Media B.V.",
          san: ["flickwave.tv", "www.flickwave.tv", "help.flickwave.tv", "assets.flickwave.tv"],
          notBefore: "2026-09-02",
          notAfter: "2027-03-20",
          ctFirstSeen: "2026-09-02",
        },
      },
    ],
    ips: [
      {
        ip: "203.0.113.83",
        asn: "AS64531 (Baltrion Hosting UAB)",
        country: "Lithuania",
        rdns: "mail.flickwave-members.com",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated", note: "Sends and hosts web pages from the same address; first seen 2026-12-07" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
    ],
    messageTrace: { recipients: 118, delivered: 118 },
    businessRecords: [
      {
        system: "Flickwave Help Centre (help.flickwave.tv, page 'Is this email from Flickwave?')",
        title: "Payment problems and account mail",
        fields: [
          { k: "Failed payment", v: "'If a payment does not go through, we email you and show a message in the app. We try the card again over several days. You can update it in the app, or on the website under Account after you sign in.'" },
          { k: "Checking a message", v: "'Not sure about an email? Open the Flickwave app, or type our website address yourself, and look under Account. Anything we need from you shows there too.'" },
        ],
      },
    ],
    mailboxSearch: {
      tz: "CET (UTC+1)",
      total: 118,
      rows: [
        { spot: "e1", time: "2026-12-08 06:58:22", recipient: "s.pichler@traunfeld-uni.at", sender: "info@flickwave-members.com", subject: "There was a problem with your payment", status: "Delivered (inbox)", messageId: "<Wm2Hq7Ta9VxL0eKc5RbY3gNo8SiFd1Ju6Pz4tQkAvE@mail.flickwave-members.com>" },
        { spot: "e2", time: "2026-12-08 06:58:25", recipient: "geo-office@traunfeld-uni.at", sender: "info@flickwave-members.com", subject: "There was a problem with your payment", status: "Delivered (inbox)", messageId: "<Kf8Nc3Yw1RpT6aXm0LdV9sHe2jUq5GbZ7oIk4EtBrQ@mail.flickwave-members.com>" },
        { time: "2026-12-08 06:59:41", recipient: "m.hofbauer@traunfeld-uni.at", sender: "info@flickwave-members.com", subject: "There was a problem with your payment", status: "Delivered (inbox)", messageId: "<Pv0Xe5Lj9KtA2wRn7GcS4dYb1mHu8FqZ3oNi6TkCsW@mail.flickwave-members.com>" },
        { time: "2026-12-08 07:03:10", recipient: "studienservice@traunfeld-uni.at", sender: "info@flickwave-members.com", subject: "There was a problem with your payment", status: "Delivered (inbox)", messageId: "<Ds6Bt1Qm8ZkE3rWy0HvN5cLa9pXf2JuG7oRi4TeKqY@mail.flickwave-members.com>" },
        { time: "2026-11-08 05:12:40", recipient: "s.pichler@traunfeld-uni.at", sender: "info@account.flickwave.tv", subject: "Your Flickwave receipt", status: "Delivered (inbox)", messageId: "<20261108041240.7c1e9a3f52d84b06@account.flickwave.tv>" },
      ],
    },
    proxyTz: "CET (UTC+1)",
    proxyLogs: [
      { spot: "e3", time: "2026-12-08 07:22:18", user: "m.hofbauer", host: "TU-GEO-PC114", clientIp: "10.20.41.114", method: "GET", url: LINK.replace("s.pichler", "m.hofbauer"), status: 302, location: "/account/payment?ref=FW-88213", bytes: 377, action: "allowed", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36", category: "Entertainment" },
      { time: "2026-12-08 07:22:19", user: "m.hofbauer", host: "TU-GEO-PC114", clientIp: "10.20.41.114", method: "GET", url: CARD, status: 200, bytes: 7577, action: "allowed", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36", category: "Entertainment" },
      { spot: "e4", time: "2026-12-08 07:48:56", user: "s.pichler", host: "TU-GEO-PC102", clientIp: "10.20.41.102", method: "GET", url: LINK, status: 302, location: "/account/payment?ref=FW-88213", bytes: 377, action: "allowed", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36", category: "Entertainment" },
      { time: "2026-12-08 07:48:57", user: "s.pichler", host: "TU-GEO-PC102", clientIp: "10.20.41.102", method: "GET", url: CARD, status: 200, bytes: 7625, action: "allowed", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36", category: "Entertainment" },
    ],
  },
};
