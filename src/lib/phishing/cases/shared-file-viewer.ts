import type { PhishCase } from "../types";

const SITE = "https://www.alpstein-vv.ch";
const BASE = `${SITE}/portal/dokumente`;
const PAGE = `${BASE}/view.html?doc=7Kq2mX9aRb&u=a.fauvel%40fondation-aubrelle.org`;
const SSO_BTN = `${BASE}/sso.php?doc=7Kq2mX9aRb`;
const FORM_ACTION = `${BASE}/auth.php`;
const HOME = `${SITE}/`;
const CONTACT = `${SITE}/kontakt`;
const PRIVACY = `${SITE}/datenschutz`;
const WINDOW_URL =
  "https://login.fondation-aubrelle.org/oauth2/v1/authorize?client_id=0oa4fvn2k1TzQb7Xa417&response_type=code&scope=openid%20profile&redirect_uri=https%3A%2F%2Fwww.alpstein-vv.ch%2Fportal%2Fsso%2Fcallback&state=7Kq2mX9aRb";
const EDGE_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0";
const U = "a.fauvel@fondation-aubrelle.org";
const CHROME_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";
const HR = "HR portal (hr.fondation-aubrelle.org)";
const HR_LOGIN = "hr.login.success (directory password, LDAP bind)";
const OFFICE = { clientIp: "192.0.2.59", asn: "AS64585 (Rhodanet SAS)", location: "Lyon, FR" };
const WKS = "WKS-AU-012";
const MSGID = "<ZR0P278MB1294CA75C98C070E44A58131@ZR0P278MB1294.CHEP278.PROD.OUTLOOK.COM>";
const SUBJECT = "Q4 mandate review - please sign off by Thursday";
const DKIM_KEY =
  "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAp58SSXyUJ902ZhJpm+gKplWo0eDx1ta4Mh73NLkZuw2melVYZhGGPF2koov/DMOR68mci4uVVV7IqyT7nHMPsY7Lyh/wOGClyPvHYTWvBT965VATFq3yMBBQ6Rb1ouXyG5GGgle3YkVMzq08NKY/L2aDyb5/r4RgKsNvX5DyMBTUxGIBnFlAO4iYrBfPumYl9+CavaZUin1BOj2NjLHzXZcMugpqBKqXNdNe5DDFEre9+4gg78t5NF6jryAzqZBxkrUQRY0A7ZE8Fko9VqkyTORo5BKuJmUMKxrU9ab9NWE1sJHro1Yj2+OXLl2E3jj5IORm0MLM0DlHC3rskh4yrQIDAQAB";
const CLEAN = [
  { engine: "Arclight", verdict: "clean" as const },
  { engine: "Vigilo", verdict: "clean" as const },
  { engine: "Northwatch", verdict: "clean" as const },
  { engine: "Kestrel", verdict: "clean" as const },
  { engine: "Bastion", verdict: "clean" as const },
];

export const case_: PhishCase = {
  id: "shared-file-viewer",
  title: "Shared document page",
  channel: "web",
  level: "advanced",
  org: { name: "Fondation Aubrelle", sector: "Non-profit foundation", country: "France", size: "about 1,200 staff", mailPlatform: "Exchange Online (EU region) with Okta single sign-on", domain: "fondation-aubrelle.org" },
  brief:
    "a.fauvel (Operations Manager, WKS-AU-012) opened a ticket at 10:40. Her words: 'Marco Brunner from our asset manager sent me the Q4 mandate review this morning. The link opened their document portal, I signed in with our SSO window, and then it went to their homepage without showing the document. Can you check whether something is wrong with their portal before I ask him again?' " +
    "The sandbox browser loaded the page from her mail and pressed its main button; this is what it captured. The proxy log, the sign-in log, the mail search and the team records are attached. " +
    "Decide, mark what supports your decision and choose the response.",
  artifact: {
    kind: "web",
    url: PAGE,
    urlSpot: "s1",
    secure: true,
    tabTitle: "Q4 mandate review.pdf - Alpstein Client Portal",
    favicon: "A",
    theme: { page: "#f4f6f5", text: "#1e293b", font: "sans" },
    arrivedFrom:
      "Link in a mail to a.fauvel received at 10:14, opened at 10:22. Sandbox replay at 10:51.",
    body: [
      { t: "logo", spot: "s2", brand: "Alpstein Vermögensverwaltung", color: "#1f4e5f", sub: "Client document portal" },
      { t: "h", inl: [{ t: "spot", spot: "s3", text: "Q4 mandate review.pdf" }] },
      { t: "p", inl: [
        "Shared with you by ", { t: "spot", spot: "s4", text: "Marco Brunner (Alpstein Vermögensverwaltung AG)" },
        " | 2.4 MB | PDF | ", { t: "spot", spot: "s5", text: "Link expires in 7 days" },
      ] },
      { t: "banner", spot: "s6", tone: "info", text: "This document is protected. Sign in with your organisation account to view it." },
      { t: "button", spot: "s7", text: "Continue with Aubrelle SSO", href: SSO_BTN, color: "#1f4e5f", shape: "rect", full: true },
      { t: "small", inl: [
        "Questions about your mandate? ",
        { t: "link", spot: "s8", text: "Contact us", href: CONTACT },
      ] },
      {
        t: "popup", spot: "s9", title: "Sign in - Fondation Aubrelle", url: WINDOW_URL, urlSpot: "s10", secure: true,
        body: [
          { t: "logo", spot: "s11", brand: "Fondation Aubrelle", color: "#7a2e3b", sub: "Staff sign-in" },
          { t: "h", inl: ["Sign in"] },
          {
            t: "form", spot: "s12", action: FORM_ACTION, submit: "Sign in",
            fields: [
              { label: "Username", type: "email", value: U, spot: "s13" },
              { label: "Password", type: "password", spot: "s14" },
            ],
          },
          { t: "small", inl: [{ t: "spot", spot: "s15", text: "Need help signing in? Contact the IT Service Desk, ext. 4100." }] },
        ],
      },
      { t: "hr" },
      { t: "small", inl: [
        { t: "spot", spot: "s16", text: "© 2026 Alpstein Vermögensverwaltung AG, Zug" }, " ",
        { t: "link", spot: "s17", text: "Datenschutz", href: PRIVACY },
      ] },
    ],
    source: `<!-- ${PAGE} (excerpt, as saved by the sandbox browser) -->
<title>Q4 mandate review.pdf - Alpstein Client Portal</title>
<script src="viewer.js"></script>
<button id="sso-btn" class="fv-btn-primary">Continue with Aubrelle SSO</button>

<div id="sso-window" class="win win-chrome-light" hidden>
  <div class="win-titlebar">
    <img class="win-favicon" src="img/fa-favicon.png">
    <span class="win-title">Sign in - Fondation Aubrelle</span>
    <span class="win-controls">_ &#9633; &#10005;</span>
  </div>
  <div class="win-addressbar">
    <img class="win-lock" src="img/lock.svg">
    <span class="win-url">https://login.fondation-aubrelle.org/oauth2/v1/authorize?client_id=0oa4fvn2k1TzQb7Xa417&amp;...</span>
  </div>
  <div class="win-body">
    <img src="img/fa-logo.svg" alt="Fondation Aubrelle">
    <h2>Sign in</h2>
    <form method="post" action="${FORM_ACTION}">
      <input type="email" name="username" id="u">
      <input type="password" name="password">
      <button type="submit">Sign in</button>
    </form>
  </div>
</div>
<script>
  // viewer.js: fills #u from the u= parameter; #sso-btn calls sso.php, then removes "hidden" from #sso-window
</script>
<footer>&copy; 2026 Alpstein Verm&ouml;gensverwaltung AG, Zug <a href="${PRIVACY}">Datenschutz</a></footer>`,
  },
  tools: {
    people: [
      { user: "a.fauvel", role: "Operations manager (opened the ticket)" },
      { user: "l.perrin", role: "Programme officer" },
      { user: "s.garnier", role: "Finance assistant" },
    ],
    urls: [
      {
        url: PAGE,
        finalUrl: PAGE,
        finalTitle: "Q4 mandate review.pdf - Alpstein Client Portal",
        httpRequests: [
          { method: "GET", url: PAGE, status: 200, note: "text/html, 19 KB, Server: Apache" },
          { method: "GET", url: `${BASE}/viewer.js`, status: 200, note: "application/javascript, 14 KB" },
          { method: "GET", url: `${BASE}/img/preview-blur.jpg`, status: 200, note: "image/jpeg, 88 KB" },
        ],
        screenshotNote: "A document viewer with a blurred first page (img/preview-blur.jpg, a JPEG image) behind a sign-in prompt. Requests in the session: the page, viewer.js and that image.",
      },
      {
        url: SSO_BTN,
        finalUrl: SSO_BTN,
        finalTitle: "Q4 mandate review.pdf - Alpstein Client Portal",
        httpRequests: [
          { method: "GET", url: SSO_BTN, status: 200, note: "application/json, 0.4 KB, {\"show\":\"sso-frame\"}" },
        ],
        formAction: FORM_ACTION,
        screenshotNote:
          "After the button press: a sign-in window titled 'Sign in - Fondation Aubrelle' with a padlock and an address line, over the document page. Hosts contacted in this session: www.alpstein-vv.ch.",
      },
      {
        url: WINDOW_URL,
        finalUrl: WINDOW_URL,
        finalTitle: "Fondation Aubrelle - Sign In",
        httpRequests: [
          { method: "GET", url: WINDOW_URL, status: 200, note: "Analyst-tool request: text/html, 31 KB, Server: nginx, x-okta-request-id present" },
        ],
        screenshotNote:
          "Opened directly, this address shows the Fondation Aubrelle sign-in on Okta: a username box, then a prompt to touch a FIDO2 security key. It has no password field. " +
          "The sandbox session of the button page (above) contacted www.alpstein-vv.ch only.",
      },
      {
        url: FORM_ACTION,
        redirects: [
          { url: FORM_ACTION, status: 302 },
          { url: HOME, status: 200 },
        ],
        finalUrl: HOME,
        finalTitle: "Alpstein Vermögensverwaltung AG | Zug",
        httpRequests: [
          { method: "GET", url: FORM_ACTION, status: 302, note: "Location: https://www.alpstein-vv.ch/" },
          { method: "GET", url: HOME, status: 200, note: "text/html, 64 KB" },
        ],
        screenshotNote: "A GET to the form address lands on the homepage of www.alpstein-vv.ch.",
      },
      {
        url: CONTACT,
        finalUrl: CONTACT,
        finalTitle: "Kontakt | Alpstein Vermögensverwaltung AG",
        httpRequests: [{ method: "GET", url: CONTACT, status: 200, note: "text/html, 41 KB" }],
        screenshotNote: "Contact page of the asset manager in Zug: address, switchboard and a contact form. No client portal or sign-in link anywhere in the menu.",
      },
      {
        url: PRIVACY,
        finalUrl: PRIVACY,
        finalTitle: "Datenschutz | Alpstein Vermögensverwaltung AG",
        httpRequests: [{ method: "GET", url: PRIVACY, status: 200, note: "text/html, 52 KB" }],
        screenshotNote: "The privacy statement of the asset manager on www.alpstein-vv.ch.",
      },
    ],
    domains: [
      {
        domain: "alpstein-vv.ch",
        registered: "2009-10-02",
        registrar: "Infomaniak Network SA",
        registrant: "Not disclosed (.ch registry policy)",
        nameServers: ["ns1.alpstein-vv.ch", "ns2.alpstein-vv.ch"],
        mx: ["0 alpstein-vv-ch.mail.protection.outlook.com"],
        spf: "v=spf1 include:spf.protection.outlook.com -all",
        dmarc: "v=DMARC1; p=quarantine; rua=mailto:dmarc@alpstein-vv.ch",
        a: ["198.51.100.237"],
        asn: "AS64674 (Seewlen Webhosting AG, CH)",
        dkim: [{ selector: "selector1", cname: "selector1-alpstein-vv-ch._domainkey.alpsteinvv.onmicrosoft.com", record: `v=DKIM1; k=rsa; p=${DKIM_KEY}` }],
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Finance", "Asset management"],
        firstSeen: "2009-11-20",
        cert: {
          issuer: "Let's Encrypt YR1",
          subject: "CN=alpstein-vv.ch",
          san: ["alpstein-vv.ch", "www.alpstein-vv.ch"],
          notBefore: "2026-11-02T04:17:52Z",
          notAfter: "2027-01-31T04:17:51Z",
          ctFirstSeen: "2026-11-02",
        },
      },
      {
        domain: "spf.protection.outlook.com",
        spf: "v=spf1 ip4:40.92.0.0/15 ip4:40.107.0.0/16 ip4:52.100.0.0/15 ip4:52.102.0.0/16 ip4:52.103.0.0/17 ip4:104.47.0.0/17 ip6:2a01:111:f400::/48 ip6:2a01:111:f403::/49 ip6:2a01:111:f403:8000::/51 ip6:2a01:111:f403:c000::/51 ip6:2a01:111:f403:f000::/52 -all",
        reputation: CLEAN,
        categories: ["Email hosting"],
      },
      {
        domain: "fondation-aubrelle.org",
        registered: "2007-05-14",
        a: ["198.51.100.248"],
        asn: "AS64809 (Valcerise Hosting SAS, FR)",
        registrar: "Gandi SAS",
        registrant: "Fondation Aubrelle",
        nameServers: ["ns-1204.awsdns-22.org", "ns-411.awsdns-51.com", "ns-1950.awsdns-51.co.uk", "ns-702.awsdns-23.net"],
        mx: ["0 fondation-aubrelle-org.mail.protection.outlook.com"],
        spf: "v=spf1 include:spf.protection.outlook.com -all",
        dmarc: "v=DMARC1; p=reject; sp=reject; pct=100; rua=mailto:dmarc-rua@fondation-aubrelle.org",
        reputation: CLEAN,
        categories: ["Non-profit"],
      },
    ],
    ips: [
      {
        ip: "198.51.100.237",
        asn: "AS64674 (Seewlen Webhosting AG)",
        country: "Switzerland",
        rdns: "web-237.seewlen-hosting.ch",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "unrated", note: "Shared web hosting; 212 domains resolve here" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
      {
        ip: "203.0.113.181",
        asn: "AS64715 (Fibrelune SAS)",
        country: "France",
        reputation: [
          { engine: "Arclight", verdict: "unrated", note: "ASN type: ISP (consumer broadband). Seen 2026-11-29 to 2026-12-08 with 41 distinct browser fingerprints" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
    ],
    messageTrace: { recipients: 2, delivered: 1 },
    mailboxSearch: {
      tz: "CET (UTC+1)",
      rows: [
        { spot: "e12", time: "2026-12-08 10:14:20", recipient: U, sender: "m.brunner@alpstein-vv.ch", subject: SUBJECT, status: "Delivered (Inbox)", messageId: MSGID, open: "m1" },
        { spot: "e13", time: "2026-12-08 10:14:20", recipient: "s.garnier@fondation-aubrelle.org", sender: "m.brunner@alpstein-vv.ch", subject: SUBJECT, status: "Quarantined (anti-spam policy 'Strict - Finance', SCL 6)", messageId: MSGID },
        { spot: "e14", time: "2026-12-01 16:47:03", recipient: U, sender: "m.brunner@alpstein-vv.ch", subject: "November performance report", status: "Delivered (Inbox)", messageId: "<ZR0P278MB12947C1E04A9D3F5B28E61A4@ZR0P278MB1294.CHEP278.PROD.OUTLOOK.COM>" },
      ],
      messages: [
        {
          id: "m1",
          from: "Marco Brunner <m.brunner@alpstein-vv.ch>",
          to: "a.fauvel@fondation-aubrelle.org; s.garnier@fondation-aubrelle.org",
          date: "Tue, 8 Dec 2026 09:14:16 +0000",
          subject: SUBJECT,
          rawHeaders: `Received: from AM8PR02MB7311.eurprd02.prod.outlook.com (::1) by
 AS2PR02MB9624.eurprd02.prod.outlook.com with HTTPS; Tue, 8 Dec 2026 09:14:21
 +0000
Received: from DU2PR04CA0187.eurprd04.prod.outlook.com (2603:10a6:10:28d::12)
 by AM8PR02MB7311.eurprd02.prod.outlook.com (2603:10a6:20b:3d1::9) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10421.10; Tue, 8 Dec
 2026 09:14:20 +0000
Received: from DU2PEPF0001E9C3.eurprd03.prod.outlook.com
 (2603:10a6:10:28d:cafe::4a) by DU2PR04CA0187.outlook.office365.com
 (2603:10a6:10:28d::12) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10421.10 via Frontend Transport; Tue,
 8 Dec 2026 09:14:20 +0000
Authentication-Results: spf=pass (sender IP is 40.107.167.110)
 smtp.mailfrom=alpstein-vv.ch; dkim=pass (signature was verified)
 header.d=alpstein-vv.ch;dmarc=pass action=none
 header.from=alpstein-vv.ch;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of alpstein-vv.ch
 designates 40.107.167.110 as permitted sender)
 receiver=protection.outlook.com; client-ip=40.107.167.110;
 helo=ZRAP278CU002.outbound.protection.outlook.com; pr=C
Received: from ZRAP278CU002.outbound.protection.outlook.com (40.107.167.110) by
 DU2PEPF0001E9C3.mail.protection.outlook.com (10.167.8.68) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.10421.10
 via Frontend Transport; Tue, 8 Dec 2026 09:14:20 +0000
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=alpstein-vv.ch;
 s=selector1;
 h=From:Date:Subject:Message-ID:Content-Type:MIME-Version:X-MS-Exchange-SenderADCheck;
 bh=wU2uRKSJpQdHRM6iSgY0B63zPQnZ3T83uYbhjl2+GgY=;
 b=57xWmGOJwauqiv0Qyz2z82D8ZFCgI/9/resna8xcxRG3+Tgf6+V0ZfEal0we1efrVE4U
	 cwbppedVY6cqnf6BtNxyncLyyWhiN/s83gkrp/RiabwevtzJcBuENSFwjzKt7PNtBQzv/CvX
	 o4TetdIIzDiAVzTl3FyAP5gkQpAzMtNUBGI0GveWjcNDD2S8oZ2ePdOhBAr/U9ydR5Y/oy5M
	 Vvy6C+z0OaX5ubdX/KwvDGVeTege1YyGFgpQftmo4AdrIe9bJ6ZTyWI4E2VauEzbDzCqoADR
	 D22/Z3SzGIbwpMqlUpVphbfw4EvFUGRZoy20hM3+DuTyW8dARtZ0eVdDAQ==
Received: from ZR0P278MB1294.CHEP278.PROD.OUTLOOK.COM (2603:10a6:910:2c::9)
 by ZR0P278MB0712.CHEP278.PROD.OUTLOOK.COM (2603:10a6:910:46::14) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10421.10; Tue, 8 Dec
 2026 09:14:18 +0000
Received: from ZR0P278MB1294.CHEP278.PROD.OUTLOOK.COM
 ([fe80::3d41:7a2e:9c15:b06f]) by ZR0P278MB1294.CHEP278.PROD.OUTLOOK.COM
 ([fe80::3d41:7a2e:9c15:b06f%4]) with mapi id 15.20.10421.010; Tue, 8 Dec 2026
 09:14:17 +0000
From: Marco Brunner <m.brunner@alpstein-vv.ch>
To: "a.fauvel@fondation-aubrelle.org" <a.fauvel@fondation-aubrelle.org>, "s.garnier@fondation-aubrelle.org" <s.garnier@fondation-aubrelle.org>
Subject: ${SUBJECT}
Date: Tue, 8 Dec 2026 09:14:16 +0000
Message-ID:
 ${MSGID}
Accept-Language: de-CH, en-US
Content-Language: en-US
X-MS-Has-Attach:
X-MS-Exchange-SenderADCheck: 1
Authentication-Results-Original: dkim=none (message not signed)
 header.d=none;dmarc=none action=none header.from=alpstein-vv.ch;
Content-Type: multipart/alternative;
	boundary="_000_ZR0P278MB1294CA75C98C070E44A58131ZR0P278MB1294CHEP_"
MIME-Version: 1.0
Return-Path: <m.brunner@alpstein-vv.ch>
X-OriginatorOrg: alpstein-vv.ch
X-MS-Exchange-Organization-Network-Message-Id:
 7b2d41e0-93c6-4af8-b1d5-08df550ba455
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-Exchange-Organization-AuthSource:
 DU2PEPF0001E9C3.eurprd03.prod.outlook.com
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|1800799024|376014;
X-Forefront-Antispam-Report:
 CIP:40.107.167.110;CTRY:CH;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:ZRAP278CU002.outbound.protection.outlook.com;PTR:mail-switzerlandnorthazon11021110.outbound.protection.outlook.com;CAT:NONE;SFS:(13230040)(1800799024)(376014);DIR:INB;
X-MS-Exchange-CrossTenant-Id: 5e81c2a4-0f37-4b9d-a6c8-2d94e17b30f5
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet`,
          body:
            "Dear Ms Fauvel, dear Ms Garnier,\n\nplease find the Q4 mandate review in our client portal:\n\n" +
            `${PAGE}\n\n` +
            "We would be grateful for your sign-off by Thursday so that the rebalancing can be executed before the year-end freeze.\n\n" +
            "Best regards\nMarco Brunner\nSenior Portfolio Manager | Alpstein Vermögensverwaltung AG | Zug",
        },
      ],
    },
    proxyTz: "CET (UTC+1)",
    proxyLogs: [
      { spot: "e1", time: "2026-12-08 09:46:51", user: U, host: WKS, clientIp: "10.61.2.12", method: "GET", url: "https://intranet.fondation-aubrelle.org/", status: 200, bytes: 51208, action: "allowed", userAgent: EDGE_UA, category: "Business" },
      { spot: "e2", time: "2026-12-08 10:22:01", user: U, host: WKS, clientIp: "10.61.2.12", method: "GET", url: PAGE, status: 200, bytes: 19455, referer: "https://outlook.office.com/", action: "allowed", userAgent: EDGE_UA, category: "Finance and Banking" },
      { spot: "e3", time: "2026-12-08 10:22:02", user: U, host: WKS, clientIp: "10.61.2.12", method: "GET", url: `${BASE}/viewer.js`, status: 200, bytes: 14336, action: "allowed", userAgent: EDGE_UA, category: "Finance and Banking" },
      { spot: "e4", time: "2026-12-08 10:22:02", user: U, host: WKS, clientIp: "10.61.2.12", method: "GET", url: `${BASE}/img/preview-blur.jpg`, status: 200, bytes: 90112, action: "allowed", userAgent: EDGE_UA, category: "Finance and Banking" },
      { spot: "e5", time: "2026-12-08 10:23:40", user: U, host: WKS, clientIp: "10.61.2.12", method: "GET", url: SSO_BTN, status: 200, bytes: 412, action: "allowed", userAgent: EDGE_UA, category: "Finance and Banking" },
      { spot: "e6", time: "2026-12-08 10:24:12", user: U, host: WKS, clientIp: "10.61.2.12", method: "POST", url: FORM_ACTION, status: 302, bytes: 335, requestBytes: 71, location: HOME, referer: PAGE, action: "allowed", userAgent: EDGE_UA, category: "Finance and Banking" },
      { spot: "e7", time: "2026-12-08 10:24:13", user: U, host: WKS, clientIp: "10.61.2.12", method: "GET", url: HOME, status: 200, bytes: 65530, action: "allowed", userAgent: EDGE_UA, category: "Finance and Banking" },
    ],
    signInLog: {
      source: "SIEM sign-in view: Okta System Log (tenant aubrelle) and HR portal sign-ins (hr.fondation-aubrelle.org, directory bind)",
      tz: "CET (UTC+1)",
      rows: [
        { spot: "e19", time: "2026-12-03 13:47:18", user: U, app: HR, eventType: HR_LOGIN, outcome: "SUCCESS", ...OFFICE, userAgent: EDGE_UA, sessionId: "hrp-2c81d5f09e" },
        { spot: "e8", time: "2026-12-08 08:02:37", user: U, app: "FIDO2 (WebAuthn)", eventType: "user.authentication.auth_via_mfa (FIDO2 WebAuthn)", outcome: "SUCCESS", clientIp: "192.0.2.59", userAgent: EDGE_UA, sessionId: "102Lq7Tz4mBn0WcXzYh8sF5dL", asn: "AS64585 (Rhodanet SAS)", location: "Lyon, FR" },
        { spot: "e9", time: "2026-12-08 08:31:15", user: "l.perrin@fondation-aubrelle.org", app: "FIDO2 (WebAuthn)", eventType: "user.authentication.auth_via_mfa (FIDO2 WebAuthn)", outcome: "SUCCESS", clientIp: "192.0.2.59", userAgent: EDGE_UA, sessionId: "102Vc2Ph8kRs5YdEauYHOEAkC", asn: "AS64585 (Rhodanet SAS)", location: "Lyon, FR" },
        { spot: "e10", time: "2026-12-08 08:44:09", user: "s.garnier@fondation-aubrelle.org", app: "FIDO2 (WebAuthn)", eventType: "user.authentication.auth_via_mfa (FIDO2 WebAuthn)", outcome: "SUCCESS", clientIp: "192.0.2.59", userAgent: EDGE_UA, sessionId: "102Mx5Rb2Ty8WqLnPZaoHdKcE", asn: "AS64585 (Rhodanet SAS)", location: "Lyon, FR" },
        { spot: "e17", time: "2026-12-08 09:12:44", user: "l.perrin@fondation-aubrelle.org", app: HR, eventType: HR_LOGIN, outcome: "SUCCESS", ...OFFICE, userAgent: EDGE_UA, sessionId: "hrp-4f1c9a02d7" },
        { spot: "e11", time: "2026-12-08 09:47:02", user: U, app: "Microsoft Office 365", eventType: "user.authentication.sso", outcome: "SUCCESS", clientIp: "192.0.2.59", userAgent: EDGE_UA, sessionId: "102Lq7Tz4mBn0WcXzYh8sF5dL", asn: "AS64585 (Rhodanet SAS)", location: "Lyon, FR" },
        { spot: "e18", time: "2026-12-08 10:29:47", user: U, app: HR, eventType: HR_LOGIN, outcome: "SUCCESS", clientIp: "203.0.113.181", userAgent: CHROME_UA, sessionId: "hrp-9b27e6c4a1", asn: "AS64715 (Fibrelune SAS)", location: "Paris, FR" },
      ],
    },
    businessRecords: [
      {
        spot: "e15",
        system: "Identity provider admin console (Security > Authentication policies)",
        title: "Policy 'All staff' (priority 1)",
        fields: [
          { k: "Authenticators", v: "FIDO2 (WebAuthn) security key, required for every sign-in" },
          { k: "Password", v: "Not accepted by this policy since 2025-05-12; still held in the directory for staff Wi-Fi (802.1X) and the HR portal" },
          { k: "Applies to", v: "Group 'All staff' (1,184 members)" },
          { k: "Last change", v: "2025-05-12, change CHG-2025-0419" },
        ],
      },
      {
        spot: "e20",
        system: "HR portal audit log",
        title: "Employee self-service change 2026-12-08 10:31:20",
        fields: [
          { k: "User", v: "a.fauvel" },
          { k: "Session", v: "hrp-9b27e6c4a1" },
          { k: "Source IP", v: "203.0.113.181" },
          { k: "Change", v: "Salary bank account" },
          { k: "Old value", v: "FR** **** **** **** **** **** 189 (masked)" },
          { k: "New value", v: "LT** **** **** **** 2207 (masked), Kuvanta Pay UAB, Vilnius" },
          { k: "Applies from", v: "Payroll run December 2026 (cut-off 2026-12-10 12:00)" },
        ],
      },
      {
        spot: "e21",
        system: "HR portal audit log",
        title: "Employee self-service change 2026-12-08 09:14:02",
        fields: [
          { k: "User", v: "l.perrin" },
          { k: "Session", v: "hrp-4f1c9a02d7" },
          { k: "Source IP", v: "192.0.2.59" },
          { k: "Change", v: "Emergency contact" },
          { k: "Applies from", v: "2026-12-08" },
        ],
      },
      {
        // R7 playtest (tier2): partner-side proof for the compromised mailbox.
        spot: "e22",
        system: "Service desk (ITSM call log)",
        title: "Incoming call 2026-12-08 11:02, logged by the service desk",
        fields: [
          { k: "Caller", v: "IT support, Alpstein Vermögensverwaltung AG (number matches the CRM partner record)" },
          { k: "Summary", v: "A third party signed in to the mailbox m.brunner@alpstein-vv.ch this morning and sent messages in his name between 09:05 and 10:50. Account locked and password reset at 10:51. Asks clients not to act on messages from that address dated today and to confirm by phone anything they received." },
          { k: "Logged by", v: "Service desk, agent 2207" },
          { k: "Linked ticket", v: "None yet" },
        ],
      },
      {
        spot: "e16",
        system: "CRM (partner record)",
        title: "Alpstein Vermögensverwaltung AG, Zug",
        fields: [
          { k: "Relationship", v: "External asset manager since 2015 (mandate for the endowment fund)" },
          { k: "Contacts", v: "Marco Brunner (Senior Portfolio Manager), m.brunner@alpstein-vv.ch" },
          { k: "Document exchange", v: "Monthly and quarterly reports as PDF attachments by email; sign-offs by reply" },
          { k: "Owner", v: "a.fauvel" },
        ],
      },
    ],
  },
};
