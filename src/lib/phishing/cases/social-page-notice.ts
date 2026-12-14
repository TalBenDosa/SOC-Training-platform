import type { PhishCase } from "../types";

/** A redirector uploaded into the WordPress plugins folder of a small hotel supplier's old website. */
const POST_LINK = "https://www.brindora-hotelsupply.com/wp-content/plugins/wp-gallery-lite/inc/go.php?pid=6158843021";
/** The page itself, published on a free site builder. */
const PAGE = "https://pagesupport-appeals.pagerellesites.com/appeal?pid=6158843021";
const FORM = "https://pagesupport-appeals.pagerellesites.com/_api/forms/submit";
const CODE = "https://pagesupport-appeals.pagerellesites.com/appeal-verify";
const HELP = "https://help.circlo.network/";
const PRIVACY = "https://www.circlo.network/privacy";
const KEY = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAyuRN8kUoJtV/0jEudJitEM20TLp/dro+LEpgQBziUlzqMr+FOHZgDUxwm6XPBnc5Gx0CXZtOd267sFA5urjMFdexdi9WQS98EdWwAvjQ3Q3Kij07lAl1vysdKIRFIdeohhjr9fDzmPOLl86U+RkSRkyxj9mCyGnQfh9xA8RhtW1xyH8L2lnXAQxXgLjG4tz8qiqRB/wJ0LyxQR7Pi/s0mNyJE41UDSLSgIJUHD/tlbmT/uF25x2HmqBRjuj9pG+M3Zzyl01/3HuPnY6TwG082+XSCoS1I0jmGf8i5BCJbqogV3WUymiKnKxLXvyNfQhHkI5C2GhUaCeQPVAV1tVTxQIDAQAB";
const SUBJECT = "Final warning: your Page will be disabled";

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
    fromName: "cirlo Page Support",
    fromAddress: "encomendas@brindora-hotelsupply.com",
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
      { t: "brandmark", spot: "s5", brand: "circlo", text: "cirlo", size: 24 },
      { t: "h", inl: [{ t: "spot", spot: "s6", text: "Your Page has been reported" }] },
      { t: "p", inl: [{ t: "spot", spot: "s7", text: "Hello Page Admin," }] },
      { t: "p", inl: [
        "We received several reports that your Page ", { t: "spot", spot: "s8", text: "Vescarta Hotels" },
        " ", { t: "spot", spot: "s9", text: "is violating our Community Standard's on intellectual property" }, ".",
      ] },
      { t: "p", inl: [
        { t: "spot", spot: "s10", text: "Your Page will be permanently disabled in 24 hours", bold: true },
        " unless you submit an appeal. ",
        { t: "spot", spot: "s11", text: "To confirm you are the owner, you will need to verify your login details and the security code we send you." },
      ] },
      { t: "button", spot: "s12", text: "Submit appeal", href: POST_LINK, color: "#0E9F9A", shape: "pill" },
      { t: "p", inl: [
        "Or open ", { t: "link", spot: "s13", text: "circlo.network/help/appeals", href: POST_LINK }, ".",
      ] },
      { t: "p", inl: [{ t: "spot", spot: "s14", text: "Thanks, The cirlo Page Support Team" }] },
      { t: "hr" },
      { t: "footerlinks", links: [
        { spot: "s15", text: "Help Centre", href: HELP },
        { spot: "s16", text: "Privacy", href: PRIVACY },
      ] },
      { t: "small", inl: [{ t: "spot", spot: "s17", text: "This message was sent by cirlo Page Support. (c) 2026 circlo Platforms Ltd., Dublin, Ireland. All rights reserved." }] },
    ],
    headerSpots: [
      { spot: "h8", header: "Authentication-Results", match: "edge1.vescartahotels.it" },
      { spot: "h1", header: "Return-Path", match: "encomendas@brindora-hotelsupply.com" },
      { spot: "h2", header: "DKIM-Signature", match: "d=brindora-hotelsupply.com" },
      { spot: "h3", header: "Received", match: "cp7.ribaltahost.pt (cp7.ribaltahost.pt [203.0.113.161])" },
      { spot: "h4", header: "X-Mailer", match: "PHPMailer 6.9.3" },
      { spot: "h5", header: "Received", match: "from [203.0.113.162] (port=50644 helo=vps-4c7a2e)" },
      { spot: "h6", header: "X-Spamd-Bar", match: "+" },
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
X-Spamd-Bar: +
Received: from cp7.ribaltahost.pt (cp7.ribaltahost.pt [203.0.113.161])
	(using TLSv1.3 with cipher TLS_AES_256_GCM_SHA384 (256/256 bits)
	 key-exchange X25519 server-signature RSA-PSS (2048 bits) server-digest SHA256)
	(No client certificate requested)
	by edge1.vescartahotels.it (Postfix) with ESMTPS id 4jkDB33QV0z1Kp9
	for <g.ferraris@vescartahotels.it>; Tue,  8 Dec 2026 10:26:35 +0100 (CET)
DKIM-Signature: v=1; a=rsa-sha256; q=dns/txt; c=relaxed/relaxed;
	d=brindora-hotelsupply.com; s=default; h=Content-Type:MIME-Version:
	Message-ID:Subject:To:From:Date:Sender:Reply-To:Cc:Content-Transfer-Encoding:
	Content-ID:Content-Description:Resent-Date:Resent-From:Resent-Sender:
	Resent-To:Resent-Cc:Resent-Message-ID:In-Reply-To:References:List-Id:
	List-Help:List-Unsubscribe:List-Subscribe:List-Post:List-Owner:List-Archive;
	bh=7Lbb1xLJUM+RF627KjDAqNYw9sEl5n1EIIiHCMZ7yu8=; b=MmUIuC7n3z+JknfsVyQ/w2xDrj+UfVQKcMp4YhgoUNXE2Nno8LyAjVz49eflP1
	 ka7F6aPtnVh2QIWw40uX8CStzx12ezEn9+HVGJulE0nkTfg10cP17HujRo6i08CYXCd1ngnT
	 D20trZkAbEojnVQRkac9dOXsqp6mFox5JrqevUjV0o675j/dyyKi5uFeAqp3rSv6QhM5LIjG
	 ZeVMjGcsSVsqr5K7CjRC7GF/54LrSu+sfm815LHSp9Rgcaiz/Yh5M0mrRPYU4fzn9BVgKliI
	 I1X7DZdGmius9Rz+UqHecEiDMKUuc2dOnTF2LWNhFtIqzasNFu6o+rxNN5EbMrvw==;
Received: from [203.0.113.162] (port=50644 helo=vps-4c7a2e)
	by cp7.ribaltahost.pt with esmtpsa  (TLS1.3) tls TLS_AES_256_GCM_SHA384
	(Exim 4.98)
	(envelope-from <encomendas@brindora-hotelsupply.com>)
	id 1wQx7c-00000004Lm2-3Hk9
	for g.ferraris@vescartahotels.it;
	Tue, 08 Dec 2026 09:26:32 +0000
Date: Tue, 8 Dec 2026 09:26:30 +0000
To: g.ferraris@vescartahotels.it
From: cirlo Page Support <encomendas@brindora-hotelsupply.com>
Subject: ${SUBJECT}
Message-ID: <WyJvSeGZngYMEQHGEivF2Ese2nmEANAzx8F4aGnDL3Y@vps-4c7a2e>
X-Mailer: PHPMailer 6.9.3 (https://github.com/PHPMailer/PHPMailer)
MIME-Version: 1.0
Content-Type: multipart/alternative;
	boundary="b1=_WyJvSeGZngYMEQHGEivF2Ese2nmEANAzx8F4aGnDL3Y"
X-AntiAbuse: This header was added to track abuse, please include it with any abuse report
X-AntiAbuse: Primary Hostname - cp7.ribaltahost.pt
X-AntiAbuse: Original Domain - vescartahotels.it
X-AntiAbuse: Originator/Caller UID/GID - [47 12] / [47 12]
X-AntiAbuse: Sender Address Domain - brindora-hotelsupply.com
X-Get-Message-Sender-Via: cp7.ribaltahost.pt: authenticated_id: encomendas@brindora-hotelsupply.com
X-Authenticated-Sender: cp7.ribaltahost.pt: encomendas@brindora-hotelsupply.com
X-Source:
X-Source-Args:
X-Source-Dir:
Return-Path: <encomendas@brindora-hotelsupply.com>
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
	dkim=pass header.d=brindora-hotelsupply.com header.s=default header.b=MmUIuC7n;
	spf=pass (edge1.vescartahotels.it: domain of encomendas@brindora-hotelsupply.com designates 203.0.113.161 as permitted sender) smtp.mailfrom=encomendas@brindora-hotelsupply.com;
	dmarc=pass (policy=none) header.from=brindora-hotelsupply.com`,
    },
  },
  tools: {
    // Wave O (R9 playtest): the staff directory, reporter first.
    people: [
      { user: "g.ferraris", role: "Marketing coordinator, runs the company page on circlo (reported the message)" },
    ],
    urls: [
      {
        url: POST_LINK,
        redirects: [
          { url: POST_LINK, status: 302 },
          { url: PAGE, status: 200 },
        ],
        finalUrl: PAGE,
        finalTitle: "Appeal center | cirlo",
        httpRequests: [
          { method: "GET", url: POST_LINK, status: 302, note: "Server: Apache; Location: https://pagesupport-appeals.pagerellesites.com/appeal?pid=6158843021" },
          { method: "GET", url: PAGE, status: 200, note: "text/html, 38 KB, Server: pagerelle-edge" },
          { method: "GET", url: "https://static.pagerellesites.com/sites/7f41c2/theme.css", status: 200, note: "text/css, 12 KB" },
          { method: "POST", url: FORM, status: 302, note: "Sandbox test values email=test@example.org, pass=Test1234; Location: /appeal-verify" },
          { method: "GET", url: CODE, status: 200, note: "text/html, 9 KB: one 6-digit input 'Enter the code from your authenticator or text message'" },
        ],
        formAction: FORM,
        screenshotNote:
          "A teal and white page titled 'Appeal center' with a round 'c' logo and the words 'cirlo Business Support' asks for the page admin's email or phone, password and a 'reason for appeal'. " +
          "After the test values a second page asks for a 6-digit login code. A strip at the foot of both pages reads 'Made with Pagerelle'.",
      },
      {
        url: HELP,
        finalUrl: HELP,
        finalTitle: "circlo Help Centre",
        httpRequests: [
          { method: "GET", url: HELP, status: 200, note: "text/html, 49 KB; Content-Security-Policy present; set-cookie: cl_locale=en_US" },
        ],
        screenshotNote: "The circlo Help Centre: a teal header, a search box and topics including 'Pages and business tools' and 'Appeals'. The Appeals article says appeals are made only from the Account Status screen inside the circlo app.",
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
    ],
    domains: [
      {
        domain: "brindora-hotelsupply.com",
        registered: "2012-03-19",
        registrar: "NameCheap, Inc.",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.ribaltahost.pt", "ns2.ribaltahost.pt"],
        mx: ["0 brindora-hotelsupply.com"],
        spf: "v=spf1 +a +mx +ip4:203.0.113.161 ~all",
        dmarc: "v=DMARC1; p=none; rua=mailto:dmarc@brindora-hotelsupply.com",
        dkim: [{ selector: "default", record: `v=DKIM1; k=rsa; p=${KEY}` }],
        a: ["203.0.113.161"],
        asn: "AS64651 (Ribalta Hosting Lda, PT)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "suspicious", note: "1 URL under /wp-content/plugins/wp-gallery-lite/ reported on 2026-12-08" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Business", "Shopping"],
        firstSeen: "2012-04-02",
        cert: {
          issuer: "Let's Encrypt YR1",
          subject: "CN=brindora-hotelsupply.com",
          san: ["brindora-hotelsupply.com", "www.brindora-hotelsupply.com", "mail.brindora-hotelsupply.com"],
          notBefore: "2026-11-02T03:41:17Z",
          notAfter: "2027-01-31T03:41:16Z",
        },
      },
      {
        domain: "pagerellesites.com",
        registered: "2014-05-06",
        registrar: "MarkMonitor Inc.",
        registrant: "Pagerelle Inc.",
        nameServers: ["ns1.pagerelle.com", "ns2.pagerelle.com"],
        a: ["192.0.2.200"],
        asn: "AS64653 (Pagerelle Inc., US)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Web hosting", "Personal sites and blogs"],
        firstSeen: "2014-05-20",
        cert: {
          issuer: "Sectigo Public Server Authentication CA DV R36",
          subject: "CN=*.pagerellesites.com",
          san: ["*.pagerellesites.com", "pagerellesites.com"],
          notBefore: "2026-09-14T00:00:00Z",
          notAfter: "2027-03-31T23:59:59Z",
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
        ip: "203.0.113.161",
        asn: "AS64651 (Ribalta Hosting Lda)",
        country: "Portugal",
        rdns: "cp7.ribaltahost.pt",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "unrated", note: "Shared web and mail hosting server" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
      {
        ip: "203.0.113.162",
        asn: "AS64652 (Graywater VPS LLC)",
        country: "United States",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "suspicious", note: "Hosting range; in abuse reports since 2026-12-03" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
    ],
    messageTrace: { recipients: 3, delivered: 3 },
    mailboxSearch: {
      tz: "CET (UTC+1)",
      rows: [
        { spot: "e1", time: "2026-12-08 10:26:35", recipient: "g.ferraris@vescartahotels.it", sender: "encomendas@brindora-hotelsupply.com", subject: SUBJECT, status: "Delivered", messageId: "<WyJvSeGZngYMEQHGEivF2Ese2nmEANAzx8F4aGnDL3Y@vps-4c7a2e>" },
        { spot: "e2", time: "2026-12-08 10:26:38", recipient: "marketing@vescartahotels.it", sender: "encomendas@brindora-hotelsupply.com", subject: SUBJECT, status: "Delivered", messageId: "<pmeoJukXSzn4JPzx9fuP4iR8YIZdLINIIjL0wZhfg9E@vps-4c7a2e>" },
        { spot: "e3", time: "2026-12-08 10:26:40", recipient: "press@vescartahotels.it", sender: "encomendas@brindora-hotelsupply.com", subject: SUBJECT, status: "Delivered", messageId: "<ivfbyVm4khCklfWV05tTtcI6DM6IAGITk2RnybxDOdw@vps-4c7a2e>" },
      ],
    },
    proxyTz: "CET (UTC+1)",
    proxyLogs: [
      { spot: "e4", time: "2026-12-08 10:33:12", user: "g.ferraris", host: "VH-MKT-MAC07", method: "GET", url: "https://www.circlo.network/vescartahotels", status: 200, bytes: 214733, action: "allowed", userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.1 Safari/605.1.15", category: "Social Networking" },
      { spot: "e5", time: "2026-12-08 10:33:40", user: "g.ferraris", host: "VH-MKT-MAC07", method: "GET", url: "https://www.circlo.network/settings/page/notifications", status: 200, bytes: 88120, action: "allowed", userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.1 Safari/605.1.15", category: "Social Networking" },
    ],
  },
};
