import type { PhishCase } from "../types";

const VERIFY = "https://www.circlo.network/settings/page/verification?page_id=6158843021&ref=email_notif&n=pv_req";
const LOGIN = "https://www.circlo.network/login?next=%2Fsettings%2Fpage%2Fverification%3Fpage_id%3D6158843021";
const HELP = "https://help.circlo.network/";
const PRIVACY = "https://www.circlo.network/privacy";
const UNSUB = "https://www.circlo.network/settings/notifications/email?type=page_admin&ref=email_notif";
const KEY = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA9DIiaVPfX1el95E/FQGL4x8Z/7GF0daFBsLhwKg7rTziNU2CvO0Q22FZxhFzJTCr6p/W+3LNt9PionHgPkPomb/d+jNz7FN/zZTrqk4r3rCJBmLIvq5m/O/q7aNdZh3MJd7t4lZbaVpRySiAfCFohTm9vKweFFAF8xqM0h7BsUJNw01e0fjzQ0QoT738e1dordeenGd3afr0fRZg3hNc41O8nWwecBSkv52Hwq/qsdcvxlm+ayTn3/dHM9LhYhboe4FRLPAnop9MBbRGjZv5GSZHwWF40pX61ixWUvzxzFFS5h0vCjtmXaA/0WgLuWviz/+KSg12EOqU0EFCWxdSXwIDAQAB";
const SUBJECT = "Action required: confirm the business behind Vescarta Hotels by 7 January";
const UA_MAC = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.1 Safari/605.1.15";

export const case_: PhishCase = {
  id: "social-page-notice",
  title: "Company page notice",
  channel: "email",
  level: "beginner",
  org: { name: "Vescarta Hotels", sector: "Hotel group (nine hotels)", country: "Italy", size: "about 1,100 staff", mailPlatform: "Exchange Server 2019 on premises behind a Postfix and rspamd edge gateway", domain: "vescartahotels.it" },
  brief:
    "g.ferraris (Marketing Coordinator) runs the Vescarta Hotels company page on the circlo social network. She reported this message with the Report button at 10:41 and asks whether the page is really at risk. " +
    "Decide, mark what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "circlo",
    fromAddress: "notification@circlomail.net",
    fromSpot: "s1",
    avatar: "circlo",
    to: "g.ferraris@vescartahotels.it",
    date: "Tue 08/12/2026 10:26",
    dateSpot: "s3",
    subject: SUBJECT,
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "[EXTERNAL] Message from outside Vescarta Hotels. Do not open links or attachments you were not expecting." },
    ],
    theme: { page: "#f0f2f5", card: "#ffffff", text: "#1c1e21", muted: "#65676b", link: "#0E9F9A", font: "sans", width: 560, border: true, headerBar: "#0E9F9A" },
    body: [
      { t: "brandmark", spot: "s5", brand: "circlo", size: 24 },
      { t: "h", inl: [{ t: "spot", spot: "s6", text: "Confirm the business behind your Page" }] },
      { t: "p", inl: [{ t: "spot", spot: "s7", text: "Hi Giulia," }] },
      { t: "p", inl: [
        "Your Page ", { t: "spot", spot: "s8", text: "Vescarta Hotels" },
        " runs ads and takes bookings through circlo. ",
        { t: "spot", spot: "s9", text: "To keep doing that, we need to confirm the business that owns it." },
        " This is a routine check for Pages that run ads in the European Union.",
      ] },
      { t: "p", inl: [
        { t: "spot", spot: "s10", text: "Please complete it by 7 January 2027.", bold: true },
        " ",
        { t: "spot", spot: "s11", text: "If it is not complete by then, ads from the Page will be paused until it is. Your Page stays visible and nothing else changes." },
      ] },
      { t: "button", spot: "s12", text: "Go to Page settings", href: VERIFY, color: "#0E9F9A", shape: "pill" },
      { t: "p", inl: [
        { t: "spot", spot: "s13", text: "You can also find this request in the circlo app: open your Page, then Settings, then Business verification." },
      ] },
      { t: "p", inl: [{ t: "spot", spot: "s14", text: "Thanks, the circlo Pages team" }] },
      { t: "hr" },
      { t: "footerlinks", links: [
        { spot: "s15", text: "Help Centre", href: HELP },
        { spot: "s16", text: "Privacy", href: PRIVACY },
        { spot: "s18", text: "Unsubscribe", href: UNSUB },
      ] },
      { t: "small", inl: [{ t: "spot", spot: "s17", text: "This message was sent to g.ferraris@vescartahotels.it because you are an admin of the Page Vescarta Hotels. circlo Inc., 500 Tidewater Lane, Austin, TX 78701" }] },
    ],
    headerSpots: [
      { spot: "h8", header: "Authentication-Results", match: "edge1.vescartahotels.it" },
      { spot: "h1", header: "Return-Path", match: "bounce-pv7k2m9@circlomail.net" },
      { spot: "h2", header: "DKIM-Signature", match: "d=circlomail.net" },
      { spot: "h3", header: "Received", match: "out-21.circlomail.net (out-21.circlomail.net [192.0.2.121])" },
      { spot: "h6", header: "X-Spamd-Bar", match: "-" },
      { spot: "h7", header: "To", match: "g.ferraris@vescartahotels.it" },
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
X-Rspamd-Queue-Id: 4jkDB33QV0z1Kp9
X-Rspamd-Server: edge1
X-Spamd-Bar: -
Received: from out-21.circlomail.net (out-21.circlomail.net [192.0.2.121])
	(using TLSv1.3 with cipher TLS_AES_256_GCM_SHA384 (256/256 bits)
	 key-exchange X25519 server-signature RSA-PSS (2048 bits) server-digest SHA256)
	(No client certificate requested)
	by edge1.vescartahotels.it (Postfix) with ESMTPS id 4jkDB33QV0z1Kp9
	for <g.ferraris@vescartahotels.it>; Tue,  8 Dec 2026 10:26:35 +0100 (CET)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=circlomail.net;
	s=cl2026; t=1796721989; h=from:to:subject:date:message-id:mime-version:
	content-type:list-unsubscribe:feedback-id;
	bh=N+e4QKZp9QqN0GJMI78iiYHYIQ2BmX1R0MnwVE9InkY=;
	b=w3L9kUtAazjP+OxoKSgdUnUfaZ7KdxCdbMgaG2atVH1Yczg5GM
	 zzIKfLf0vJXJA+8KSQRxPl6WlS4Jf3uFZyOwMUyX2olt5TwiDheGGvdv7cckUFPvta1C2aFv
	 tz1RmAhyPXnQMYeaJQgFzykmcfd4l8k82u5DTK335wiyUgp+k0KZ5KDNaTX+TgoocgmGm9Qp
	 Q6F9BMM3ALJg49cCpkbV5+mfXVgSFFfVdFWKBzp9UjJylFZcvZ5A165fMrfFdpgUZlMemxgd
	 S8kCQxeENPhCLfMMFJf1ROMaiuoA1/B+hhs+3zLBG50tmYmTrrPhSpD4pd4Iw/S0aa+BfBqt
	 v3Ig==
Received: from cl-notify-07.int.circlo.network (cl-notify-07.int.circlo.network [10.44.7.7])
	by out-21.circlomail.net (Postfix) with ESMTP id 4jkDB17mWqz3Lh2
	for <g.ferraris@vescartahotels.it>; Tue,  8 Dec 2026 09:26:30 +0000 (UTC)
From: circlo <notification@circlomail.net>
To: g.ferraris@vescartahotels.it
Subject: ${SUBJECT}
Date: Tue, 08 Dec 2026 09:26:29 +0000
Message-ID: <pv_req.6158843021.92BJ9ev66wwLyxLpXFVyCA@circlomail.net>
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="--=_cl_7f2d40a91e"
List-Unsubscribe: <${UNSUB}>
Feedback-ID: page_verification:pages:circlo
Return-Path: <bounce-pv7k2m9@circlomail.net>
X-MS-Exchange-Organization-Network-Message-Id:
 7d1e5a02-c4b8-4f39-91a6-08df550d58a4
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
	dkim=pass header.d=circlomail.net header.s=cl2026 header.b=w3L9kUtA;
	spf=pass (edge1.vescartahotels.it: domain of bounce-pv7k2m9@circlomail.net designates 192.0.2.121 as permitted sender) smtp.mailfrom=bounce-pv7k2m9@circlomail.net;
	dmarc=pass (policy=reject) header.from=circlomail.net`,
    },
  },
  tools: {
    // Wave O (R9 playtest): the staff directory, reporter first.
    people: [
      { user: "g.ferraris", role: "Marketing coordinator, runs the company page on circlo (reported the message)" },
      { user: "a.conti", role: "Head of marketing and communications, second admin of the company page on circlo" },
    ],
    urls: [
      {
        url: VERIFY,
        redirects: [
          { url: VERIFY, status: 302 },
          { url: LOGIN, status: 200 },
        ],
        finalUrl: LOGIN,
        finalTitle: "Log in to circlo",
        httpRequests: [
          { method: "GET", url: VERIFY, status: 302, note: "No session cookie; Location: /login?next=%2Fsettings%2Fpage%2Fverification%3Fpage_id%3D6158843021" },
          { method: "GET", url: LOGIN, status: 200, note: "text/html, 52 KB; Content-Security-Policy present" },
          { method: "GET", url: "https://static.circlo.network/rsrc/login.a91c.js", status: 200, note: "application/javascript, 64 KB" },
        ],
        formAction: "https://www.circlo.network/login/submit",
        screenshotNote:
          "The circlo sign-in page on www.circlo.network: teal header, email or phone and password fields, 'Forgot password?'. After a sign-in it would return to the Page's settings. " +
          "Every request of the run goes to www.circlo.network or static.circlo.network.",
      },
      {
        url: HELP,
        finalUrl: HELP,
        finalTitle: "circlo Help Centre",
        httpRequests: [
          { method: "GET", url: HELP, status: 200, note: "text/html, 49 KB; Content-Security-Policy present; set-cookie: cl_locale=en_US" },
        ],
        screenshotNote: "The circlo Help Centre: a teal header, a search box and topics including 'Pages and business tools' and 'Business verification'. The verification article lists the documents a business uploads in Page settings and says ads are paused, not the Page, if the deadline passes.",
      },
      {
        url: PRIVACY,
        finalUrl: PRIVACY,
        finalTitle: "Privacy Policy | circlo",
        httpRequests: [
          { method: "GET", url: PRIVACY, status: 200, note: "text/html, 83 KB" },
          { method: "GET", url: "https://static.circlo.network/rsrc/privacy.5e02.js", status: 200, note: "application/javascript, 37 KB" },
        ],
        screenshotNote: "The circlo Privacy Policy with a contents list on the left. Password fields: 0. The page footer reads 'circlo Inc., 500 Tidewater Lane, Austin, TX 78701'.",
      },
      {
        url: UNSUB,
        redirects: [
          { url: UNSUB, status: 302 },
          { url: "https://www.circlo.network/login?next=%2Fsettings%2Fnotifications%2Femail", status: 200 },
        ],
        finalUrl: "https://www.circlo.network/login?next=%2Fsettings%2Fnotifications%2Femail",
        finalTitle: "Log in to circlo",
        httpRequests: [
          { method: "GET", url: UNSUB, status: 302, note: "No session cookie; Location: /login?next=%2Fsettings%2Fnotifications%2Femail" },
          { method: "GET", url: "https://www.circlo.network/login?next=%2Fsettings%2Fnotifications%2Femail", status: 200, note: "text/html, 52 KB" },
        ],
        screenshotNote: "The circlo sign-in page, returning to the email notification settings after a sign-in.",
      },
    ],
    domains: [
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
        firstSeen: "2016-07-14", lastSeen: "2026-12-08", reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
        categories: ["Social networking"],
        cert: {
          issuer: "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
          subject: "CN=www.circlo.network, O=circlo Inc.",
          san: ["circlo.network", "www.circlo.network", "help.circlo.network", "static.circlo.network"],
          notBefore: "2026-10-05",
          notAfter: "2027-04-20",
          ctFirstSeen: "2026-10-05",
        },
      },
      {
        domain: "circlomail.net",
        registered: "2016-09-02",
        registrar: "MarkMonitor Inc.",
        registrant: "circlo Inc.",
        nameServers: ["ns1.circlo.network", "ns2.circlo.network"],
        mx: ["10 bounces.circlomail.net"],
        spf: "v=spf1 ip4:192.0.2.121 ip4:192.0.2.122 -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@circlomail.net",
        dkim: [{ selector: "cl2026", record: `v=DKIM1; k=rsa; p=${KEY}` }],
        a: ["192.0.2.121"],
        asn: "AS64624 (circlo Inc., US)",
        firstSeen: "2016-09-05", lastSeen: "2026-12-08", reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
        categories: ["Social networking"],
      },
    ],
    ips: [
      {
        ip: "192.0.2.121",
        asn: "AS64624 (circlo Inc.)",
        country: "United States",
        rdns: "out-21.circlomail.net",
        category: "Email (transactional)", sharedDomains: 1, reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
      },
    ],
    messageTrace: { recipients: 2, delivered: 2 },
    mailboxSearch: {
      tz: "CET (UTC+1)",
      rows: [
        { spot: "e1", time: "2026-12-08 10:26:35", recipient: "g.ferraris@vescartahotels.it", sender: "notification@circlomail.net", subject: SUBJECT, status: "Delivered", messageId: "<pv_req.6158843021.92BJ9ev66wwLyxLpXFVyCA@circlomail.net>" },
        { spot: "e2", time: "2026-12-08 10:26:41", recipient: "a.conti@vescartahotels.it", sender: "notification@circlomail.net", subject: "Action required: confirm the business behind Vescarta Hotels by 7 January", status: "Delivered", messageId: "<pv_req.6158843021.zxtbAiapxyBoLTDMhVaDgQ@circlomail.net>" },
        { spot: "e3", time: "2026-11-16 15:02:11", recipient: "g.ferraris@vescartahotels.it", sender: "notification@circlomail.net", subject: "Your weekly Page summary for Vescarta Hotels", status: "Delivered", messageId: "<pg_week.6158843021.jHRh6UzAl1T8HFEgXeWBAQ@circlomail.net>" },
      ],
    },
    proxyTz: "CET (UTC+1)",
    proxyLogs: [
      { spot: "e4", time: "2026-12-08 10:33:12", user: "g.ferraris", host: "VH-MKT-MAC07", clientIp: "10.30.6.107", method: "GET", url: "https://www.circlo.network/vescartahotels", status: 200, bytes: 214733, action: "allowed", userAgent: UA_MAC, category: "Social Networking" },
      { spot: "e5", time: "2026-12-08 10:33:40", user: "g.ferraris", host: "VH-MKT-MAC07", clientIp: "10.30.6.107", method: "GET", url: "https://www.circlo.network/settings/page/verification?page_id=6158843021", status: 200, bytes: 88120, action: "allowed", userAgent: UA_MAC, category: "Social Networking" },
    ],
    businessRecords: [
      {
        spot: "e6",
        system: "circlo Page settings (screenshot g.ferraris attached to the report, opened in the circlo app 10:35)",
        title: "Vescarta Hotels: Business verification",
        fields: [
          { k: "Page", v: "Vescarta Hotels (Page ID 6158843021)" },
          { k: "Page admins", v: "g.ferraris, a.conti" },
          { k: "Request", v: "Confirm the business behind this Page (ads in the European Union)" },
          { k: "Requested on", v: "8 Dec 2026" },
          { k: "Complete by", v: "7 Jan 2027" },
          { k: "If not complete", v: "Ads from this Page are paused until verification is complete" },
          { k: "Status", v: "Not started" },
          { k: "Page quality", v: "No restrictions, no violations" },
        ],
      },
    ],
  },
};
