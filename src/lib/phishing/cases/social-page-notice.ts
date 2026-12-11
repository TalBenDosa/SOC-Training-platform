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
  org: { name: "Vescarta Hotels", sector: "Hotel group (nine hotels)", country: "Italy", size: "about 1,100 staff", mailPlatform: "Exchange Server 2019 on premises behind a Postfix and rspamd edge gateway", domain: "vescartahotels.it" },
  brief:
    "g.ferraris (Marketing Coordinator) runs the Vescarta Hotels company page on the circlo social network. She reported this message with the Report button at 10:41 and asks whether the page is really at risk. " +
    "Decide, flag what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "cirlo Page Support",
    fromAddress: "no-reply@cirlo-security.net",
    fromSpot: "s1",
    avatar: "circlo",
    to: "g.ferraris@vescartahotels.it",
    date: "Tue 08/12/2026 10:26",
    dateSpot: "s3",
    subject: "Final warning: your Page will be disabled",
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "[EXTERNAL] Message from outside Vescarta Hotels. Do not open links or attachments you were not expecting." },
    ],
    theme: { page: "#f0f2f5", card: "#ffffff", text: "#1c1e21", muted: "#65676b", link: "#0E9F9A", font: "sans", width: 560, border: true, headerBar: "#0E9F9A" },
    body: [
      { t: "brandmark", spot: "s5", brand: "circlo", text: "cirlo", size: 24 },
      { t: "h", inl: [{ t: "spot", spot: "s6", text: "Your Page has been reported" }] },
      { t: "p", inl: [{ t: "spot", spot: "s7", text: "Hello Page Admin," }] },
      { t: "p", inl: [
        "We received several reports that your Page ", { t: "spot", spot: "s8", text: "Vescarta Hotels" },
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
      { t: "small", inl: [{ t: "spot", spot: "s18", text: "This message was sent to g.ferraris@vescartahotels.it. circlo Inc., 500 Tidewater Lane, Austin, TX 78701, USA" }] },
    ],
    headerSpots: [
      { spot: "h1", header: "Return-Path", match: "no-reply@cirlo-security.net" },
      { spot: "h2", header: "DKIM-Signature", match: "d=cirlo-security.net" },
      { spot: "h3", header: "Received", match: "mail.cirlo-security.net [203.0.113.88]" },
    ],
    reportedBy: "g.ferraris@vescartahotels.it via the Report button in the mail client, Tue 08/12/2026 10:41",
    rawHeaders: `Received: from EXCH02.vescarta.local (10.30.2.12) by EXCH01.vescarta.local
 (10.30.2.11) with Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.2.1748.10; Tue, 8 Dec 2026
 10:26:37 +0100
Received: from edge1.vescartahotels.it (10.30.0.21) by EXCH02.vescarta.local
 (10.30.2.12) with Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.2.1748.10 via Frontend
 Transport; Tue, 8 Dec 2026 10:26:36 +0100
X-Rspamd-Queue-Id: 4dR4Ht0Wb7z1Kp9
X-Rspamd-Server: edge1
X-Spamd-Bar: +
Received: from mail.cirlo-security.net (mail.cirlo-security.net [203.0.113.88])
	(using TLSv1.3 with cipher TLS_AES_256_GCM_SHA384 (256/256 bits)
	 key-exchange X25519 server-signature RSA-PSS (2048 bits) server-digest SHA256)
	(No client certificate requested)
	by edge1.vescartahotels.it (Postfix) with ESMTPS id 4dR4Ht0Wb7z1Kp9
	for <g.ferraris@vescartahotels.it>; Tue,  8 Dec 2026 10:26:35 +0100 (CET)
Received: from [127.0.0.1] (localhost [127.0.0.1])
	by mail.cirlo-security.net (Postfix) with ESMTPSA id 4dR4Hs5kPzz3qLv
	for <g.ferraris@vescartahotels.it>; Tue,  8 Dec 2026 09:26:33 +0000 (UTC)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=cirlo-security.net;
	s=default; t=1796721993; h=from:to:subject:date:message-id:mime-version:
	content-type; bh=6rGHmT+MKy1nn3g+G/HbVom84WXq7bDiqVQFeGj2zDQ=;
	b=4IQOYkoONyAKeTiTB8yaC6b8bTmsWLZB5izoTeKeuVkdHRwA7+ft5uNeQeH+
	 7uyabEkFg9gqjbG53JN5hWqmUOrP9sqFnz4g4pzJmf4qLxIi5NzDxOQN4QmrxymDgs9ZDdaR
	 Lzp1DgRzTOX/bqNyScv8Qui87y+5RQZNaHI9p9eTiR7ZnkTG4RuHgCYsAMzA+T2FtTDQuxvu
	 GsJlEeExIbQo8t2cWdIKVhYum7iSlHc3DYy9w+ItUtZozNaZkWLlkufP+noIbu8ZoTLaCRt/
	 YaWe++LKR22+SxQe5GqR5o7/BWqQfXe5GiYBRSdneQegqEl+pCVR/HsKp46pJzSBYw==
From: cirlo Page Support <no-reply@cirlo-security.net>
To: g.ferraris@vescartahotels.it
Subject: Final warning: your Page will be disabled
Date: Tue, 8 Dec 2026 09:26:33 +0000
Message-ID: <e5a90c3f71b24d6e8f12a4c7d09b3e65@cirlo-security.net>
MIME-Version: 1.0
Content-Type: multipart/alternative;
	boundary="=_cs_7d2b91e0f4"
Return-Path: no-reply@cirlo-security.net
X-MS-Exchange-Organization-Network-Message-Id:
 7d1e5a02-c4b8-4f39-91a6-08dd17c2b0e4
X-MS-Exchange-Organization-AuthSource: EXCH02.vescarta.local
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Exchange-Organization-OriginalClientIPAddress: 10.30.0.21
X-MS-Exchange-Organization-OriginalServerIPAddress: 10.30.2.12
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-Exchange-Transport-EndToEndLatency: 00:00:02.0175536
X-MS-Exchange-Processed-By-BccFoldering: 15.02.1748.010`,
    gateway: {
      mxHop: "by edge1.vescartahotels.it (Postfix)",
      authservId: "edge1.vescartahotels.it",
      stamp: `Authentication-Results: edge1.vescartahotels.it;
	dkim=pass header.d=cirlo-security.net header.s=default header.b=4IQOYkoO;
	spf=pass (edge1.vescartahotels.it: domain of no-reply@cirlo-security.net designates 203.0.113.88 as permitted sender) smtp.mailfrom=no-reply@cirlo-security.net;
	dmarc=pass (policy=none) header.from=cirlo-security.net`,
    },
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
        dkim: [{ selector: "default", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqxQ2HZQRPI5anQ7bJYcJ8xYzeRV5HW/v8cNR5AZzVmznU5/e0FM3vNxaJz3T/tgFY+aVbYU8534k23XQ/gCxPn4Obyhe+2jr7MmR0VcMa/TNdvXEfRzf8mKgxkE7dR3oIs5e9fNzRogI0DoaqywSWdnzuVjGbhRdFCrHKj40gpCL7+d1NarRnVG95o+xkvpPPk/W7FdjRqi04SOyatCCBoN6CyWptHD82SMbl/cbgSgPDns1KQVnGQ40VMJ9oGOFeuOAtwSc08wGOiDaj2MpODdWsizBM1qFfnB7kkMC4SE7iEYFDF+RjJk2vnfbEI0NwnxMx8NQnrpfSWatRHf/txw16cvXST+PCdhPN32aqlyXcPZE0LubKkWIDAQAB" }],
        a: ["203.0.113.88"],
        asn: "AS64533 (Thanh Viet Cloud JSC, VN)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "suspicious", note: "Newly registered" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Newly registered domain"],
        firstSeen: "2026-12-06",
        cert: {
          issuer: "Let's Encrypt YR1",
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
    messageTrace: { recipients: 3, delivered: 3 },
    mailboxSearch: {
      tz: "CET (UTC+1)",
      rows: [
        { spot: "e1", time: "2026-12-08 10:26:35", recipient: "g.ferraris@vescartahotels.it", sender: "no-reply@cirlo-security.net", subject: "Final warning: your Page will be disabled", status: "Delivered", messageId: "<e5a90c3f71b24d6e8f12a4c7d09b3e65@cirlo-security.net>" },
        { spot: "e2", time: "2026-12-08 10:26:38", recipient: "marketing@vescartahotels.it", sender: "no-reply@cirlo-security.net", subject: "Final warning: your Page will be disabled", status: "Delivered", messageId: "<9a4b1d6e02c74f3a8b55e1d07c2f9a40@cirlo-security.net>" },
        { spot: "e3", time: "2026-12-08 10:26:40", recipient: "press@vescartahotels.it", sender: "no-reply@cirlo-security.net", subject: "Final warning: your Page will be disabled", status: "Delivered", messageId: "<41c7e09d5b3a4e2f96d8a0b7e1c3f652@cirlo-security.net>" },
      ],
    },
    proxyTz: "CET (UTC+1)",
    proxyLogs: [
      { spot: "e4", time: "2026-12-08 10:33:12", user: "g.ferraris", host: "VH-MKT-MAC07", method: "GET", url: "https://www.circlo.network/vescartahotels", status: 200, bytes: 214733, userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.1 Safari/605.1.15", category: "Social Networking" },
      { time: "2026-12-08 10:33:40", user: "g.ferraris", host: "VH-MKT-MAC07", method: "GET", url: "https://www.circlo.network/settings/page/notifications", status: 200, bytes: 88120, userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.1 Safari/605.1.15", category: "Social Networking" },
    ],
  },
};
