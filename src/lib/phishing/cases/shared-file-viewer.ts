import type { PhishCase } from "../types";

const PAGE = "https://boxlane-share.com/s/7Kq2mX9aRb/view";
const SSO_BTN = "https://boxlane-share.com/auth/sso?org=fondation-aubrelle.org&file=7Kq2mX9aRb";
const EMAIL_SIGNIN = "https://boxlane-share.com/auth/email?file=7Kq2mX9aRb";
const WINDOW_URL =
  "https://login.fondation-aubrelle.org/oauth2/v1/authorize?client_id=0oa4fvn2k1TzQb7Xa417&response_type=code&scope=openid%20profile&redirect_uri=https%3A%2F%2Fapp.boxlane.net%2Fsso%2Fcallback&state=7Kq2mX9aRb";
const FORM_ACTION = "https://boxlane-share.com/auth/session";
const EDGE_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0";
const PRIVACY = "https://www.boxlane.net/legal/privacy";

export const case_: PhishCase = {
  id: "shared-file-viewer",
  title: "Shared document page",
  channel: "web",
  level: "advanced",
  org: { name: "Fondation Aubrelle", sector: "Non-profit foundation", country: "France", size: "about 1,200 staff", mailPlatform: "Exchange Online (EU region) with Okta single sign-on", domain: "fondation-aubrelle.org" },
  brief:
    "The web proxy showed a.fauvel (Operations Manager, WKS-AU-012) a caution page at 10:22 for a site she opened from a link in an email sent by the foundation's external asset manager; she continued. " +
    "The sandbox browser loaded the same link and pressed the page's main button; this is what it captured. Decide, flag what supports your decision and choose the response.",
  artifact: {
    kind: "web",
    url: PAGE,
    urlSpot: "s1",
    secure: true,
    tabTitle: "Q4 mandate review.pdf - Boxlane",
    favicon: "B",
    faviconBrand: "boxlane",
    theme: { page: "#f7f9fb", text: "#1e293b", font: "sans" },
    arrivedFrom:
      "Link in an email from m.brunner@alpstein-vv.ch ('Q4 mandate review - please sign off by Thursday') to a.fauvel and three colleagues, opened at 10:22. Sandbox replay at 10:31.",
    body: [
      { t: "brandmark", spot: "s2", brand: "boxlane", size: 24 },
      { t: "h", inl: [{ t: "spot", spot: "s3", text: "Q4 mandate review.pdf" }] },
      { t: "p", inl: [
        "Shared with you by ", { t: "spot", spot: "s4", text: "Marco Brunner (Alpstein Vermögensverwaltung AG)" },
        " | 2.4 MB | PDF | ", { t: "spot", spot: "s5", text: "Link expires in 7 days" },
      ] },
      { t: "banner", spot: "s6", tone: "info", text: "This file is protected. Sign in with your organisation account to view it." },
      { t: "button", spot: "s7", text: "Continue with Aubrelle SSO", href: SSO_BTN, color: "#0369A1", shape: "rect", full: true },
      { t: "small", inl: [
        "Not with Fondation Aubrelle? ",
        { t: "link", spot: "s8", text: "Continue with email", href: EMAIL_SIGNIN },
      ] },
      {
        t: "popup", spot: "s9", title: "Sign in - Fondation Aubrelle", url: WINDOW_URL, urlSpot: "s10", secure: true,
        body: [
          { t: "logo", spot: "s11", brand: "Fondation Aubrelle", color: "#7a2e3b", sub: "Staff sign-in" },
          { t: "h", inl: ["Sign in"] },
          {
            t: "form", spot: "s12", action: FORM_ACTION, submit: "Sign in",
            fields: [
              { label: "Username", type: "email", value: "a.fauvel@fondation-aubrelle.org", spot: "s13" },
              { label: "Password", type: "password", spot: "s14" },
            ],
          },
          { t: "small", inl: [{ t: "spot", spot: "s15", text: "Need help signing in? Contact the IT Service Desk, ext. 4100." }] },
        ],
      },
      { t: "hr" },
      { t: "small", inl: [
        { t: "spot", spot: "s16", text: "© 2026 Boxlane Inc. All rights reserved." }, " ",
        { t: "link", spot: "s17", text: "Privacy", href: PRIVACY },
      ] },
    ],
    source: `<!-- ${PAGE} (excerpt, as saved by the sandbox browser) -->
<title>Q4 mandate review.pdf - Boxlane</title>
<button id="sso-btn" class="fv-btn-primary">Continue with Aubrelle SSO</button>

<div id="sso-window" class="win win-chrome-light" hidden>
  <div class="win-titlebar">
    <img class="win-favicon" src="/static/fa-favicon.png">
    <span class="win-title">Sign in - Fondation Aubrelle</span>
    <span class="win-controls">_ &#9633; &#10005;</span>
  </div>
  <div class="win-addressbar">
    <img class="win-lock" src="/static/lock.svg">
    <span class="win-url">https://login.fondation-aubrelle.org/oauth2/v1/authorize?client_id=0oa4fvn2k1TzQb7Xa417&amp;...</span>
  </div>
  <div class="win-body">
    <img src="/static/fa-logo.svg" alt="Fondation Aubrelle">
    <h2>Sign in</h2>
    <form method="post" action="${FORM_ACTION}">
      <input type="email" name="username" value="a.fauvel@fondation-aubrelle.org">
      <input type="password" name="password">
      <button type="submit">Sign in</button>
    </form>
  </div>
</div>
<footer>&copy; 2026 Boxlane Inc. All rights reserved. <a href="${PRIVACY}">Privacy</a></footer>`,
  },
  tools: {
    urls: [
      {
        url: PAGE,
        finalUrl: PAGE,
        finalTitle: "Q4 mandate review.pdf - Boxlane",
        httpRequests: [
          { method: "GET", url: PAGE, status: 200, note: "text/html, 19 KB, Server: nginx" },
          { method: "GET", url: "https://boxlane-share.com/s/7Kq2mX9aRb/preview-blur.jpg", status: 200, note: "image/jpeg, 88 KB" },
          { method: "GET", url: "https://boxlane-share.com/static/viewer.js", status: 200, note: "application/javascript, 14 KB" },
        ],
        screenshotNote: "A document viewer with a blurred first page behind a sign-in prompt. No PDF is downloaded at any point in the session.",
      },
      {
        url: SSO_BTN,
        finalUrl: SSO_BTN,
        finalTitle: "Q4 mandate review.pdf - Boxlane",
        httpRequests: [
          { method: "GET", url: SSO_BTN, status: 200, note: "application/json, 0.4 KB, {\"show\":\"sso-frame\"}; no other host contacted" },
        ],
        formAction: FORM_ACTION,
        screenshotNote:
          "Pressing the button does not open a new browser window or tab. A box with a title bar, a padlock icon and an address line appears inside the same tab (the element #sso-window in the page source, hidden until the click).",
      },
      {
        url: EMAIL_SIGNIN,
        finalUrl: EMAIL_SIGNIN,
        finalTitle: "Sign in - Boxlane",
        httpRequests: [{ method: "GET", url: EMAIL_SIGNIN, status: 200, note: "text/html, 7 KB" }],
        formAction: FORM_ACTION,
        screenshotNote: "An email and password form on boxlane-share.com.",
      },
      {
        url: WINDOW_URL,
        finalUrl: WINDOW_URL,
        finalTitle: "Fondation Aubrelle - Sign In",
        httpRequests: [
          { method: "GET", url: WINDOW_URL, status: 200, note: "Requested directly by the analyst tool, not by the page: text/html, 31 KB, Server: nginx, x-okta-request-id present" },
        ],
        screenshotNote:
          "Opened directly, this address shows the Fondation Aubrelle sign-in on Okta: a username box, then a prompt to touch a FIDO2 security key. It has no password field. " +
          "During the sandbox session no request was made to login.fondation-aubrelle.org.",
      },
      {
        url: FORM_ACTION,
        finalUrl: FORM_ACTION,
        finalTitle: "405 Method Not Allowed",
        httpRequests: [{ method: "GET", url: FORM_ACTION, status: 405, note: "Allow: POST; text/plain, 18 bytes" }],
        screenshotNote: "Endpoint on boxlane-share.com that accepts only POST. The username and password fields in the window are submitted here.",
      },
      {
        url: PRIVACY,
        finalUrl: PRIVACY,
        finalTitle: "Privacy Policy | Boxlane",
        httpRequests: [{ method: "GET", url: PRIVACY, status: 200, note: "text/html, 44 KB" }],
        screenshotNote: "The Boxlane privacy policy on www.boxlane.net, linked from the page footer.",
      },
    ],
    domains: [
      {
        domain: "boxlane-share.com",
        registered: "2026-12-06",
        registrar: "Tucows Domains Inc.",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.hostvero-dns.net", "ns2.hostvero-dns.net"],
        a: ["203.0.113.150"],
        asn: "AS64542 (Hostvero SRL, RO)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "suspicious", note: "Newly registered" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Newly registered domain"],
        firstSeen: "2026-12-07",
        cert: {
          issuer: "Let's Encrypt YR2",
          subject: "CN=boxlane-share.com",
          san: ["boxlane-share.com", "www.boxlane-share.com"],
          notBefore: "2026-12-06",
          notAfter: "2027-03-06",
          ctFirstSeen: "2026-12-06",
        },
      },
      {
        domain: "boxlane.net",
        registered: "2012-02-21",
        registrar: "MarkMonitor Inc.",
        registrant: "Boxlane Inc.",
        nameServers: ["ns-310.awsdns-38.com", "ns-1544.awsdns-01.co.uk"],
        a: ["192.0.2.70"],
        asn: "AS64544 (Boxlane Inc.)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["File sharing", "Business software"],
        cert: {
          issuer: "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
          subject: "CN=*.boxlane.net, O=Boxlane Inc., C=US",
          san: ["*.boxlane.net", "boxlane.net"],
          notBefore: "2026-08-26",
          notAfter: "2027-03-13",
          ctFirstSeen: "2026-08-26",
        },
      },
      {
        domain: "fondation-aubrelle.org",
        registered: "2007-05-14",
        registrar: "Gandi SAS",
        registrant: "Fondation Aubrelle",
        nameServers: ["ns-1204.awsdns-22.org", "ns-411.awsdns-51.com", "ns-1950.awsdns-51.co.uk", "ns-702.awsdns-23.net"],
        mx: ["0 fondation-aubrelle-org.mail.protection.outlook.com"],
        spf: "v=spf1 include:spf.protection.outlook.com -all",
        dmarc: "v=DMARC1; p=reject; sp=reject; pct=100; rua=mailto:dmarc-rua@fondation-aubrelle.org",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Non-profit"],
      },
      {
        domain: "alpstein-vv.ch",
        registered: "2009-10-02",
        registrar: "Infomaniak Network SA",
        registrant: "Not disclosed (.ch registry policy)",
        nameServers: ["ns1.alpstein-vv.ch", "ns2.alpstein-vv.ch"],
        mx: ["0 alpstein-vv-ch.mail.protection.outlook.com"],
        spf: "v=spf1 include:spf.protection.outlook.com -all",
        dmarc: "v=DMARC1; p=quarantine; rua=mailto:dmarc@alpstein-vv.ch",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Finance", "Asset management"],
        firstSeen: "2009-11-20",
      },
    ],
    ips: [
      {
        ip: "203.0.113.150",
        asn: "AS64542 (Hostvero SRL)",
        country: "Romania",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "suspicious", note: "Shared hosting; 14 domains registered since 2026-12-01 point here" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
    ],
    messageTrace: { recipients: 5, delivered: 4, clicked: 2 },
    mailboxSearch: {
      tz: "CET (UTC+1)",
      rows: [
        { spot: "e5", time: "2026-12-08 10:14:20", recipient: "a.fauvel@fondation-aubrelle.org", sender: "m.brunner@alpstein-vv.ch", subject: "Q4 mandate review - please sign off by Thursday", status: "Delivered (Inbox)", messageId: "<ZR0P278MB1294CA75C98C070E44A58131@ZR0P278MB1294.CHEP278.PROD.OUTLOOK.COM>" },
        { spot: "e6", time: "2026-12-08 10:14:21", recipient: "l.perrin@fondation-aubrelle.org", sender: "m.brunner@alpstein-vv.ch", subject: "Q4 mandate review - please sign off by Thursday", status: "Delivered (Inbox)", messageId: "<ZR0P278MB1294D962BF40334518A705D1@ZR0P278MB1294.CHEP278.PROD.OUTLOOK.COM>" },
        { time: "2026-12-08 10:14:22", recipient: "s.garnier@fondation-aubrelle.org", sender: "m.brunner@alpstein-vv.ch", subject: "Q4 mandate review - please sign off by Thursday", status: "Delivered (Inbox)", messageId: "<ZR0P278MB12949C432D0FC70242ECD800@ZR0P278MB1294.CHEP278.PROD.OUTLOOK.COM>" },
        { time: "2026-12-08 10:14:23", recipient: "j.marchal@fondation-aubrelle.org", sender: "m.brunner@alpstein-vv.ch", subject: "Q4 mandate review - please sign off by Thursday", status: "Failed (550 5.1.10 RESOLVER.ADR.RecipientNotFound)", messageId: "<ZR0P278MB1294B07E5C3A19D2F6E48A90@ZR0P278MB1294.CHEP278.PROD.OUTLOOK.COM>" },
        { time: "2026-12-08 10:14:23", recipient: "finance-direction@fondation-aubrelle.org", sender: "m.brunner@alpstein-vv.ch", subject: "Q4 mandate review - please sign off by Thursday", status: "Delivered (Inbox)", messageId: "<ZR0P278MB1294EA542134D2D377DBEDE2@ZR0P278MB1294.CHEP278.PROD.OUTLOOK.COM>" },
        { time: "2026-12-01 16:47:03", recipient: "a.fauvel@fondation-aubrelle.org", sender: "m.brunner@alpstein-vv.ch", subject: "November performance report", status: "Delivered (Inbox)", messageId: "<ZR0P278MB12947C1E04A9D3F5B28E61A4@ZR0P278MB1294.CHEP278.PROD.OUTLOOK.COM>" },
      ],
    },
    proxyTz: "CET (UTC+1)",
    proxyLogs: [
      { time: "2026-12-08 10:22:01", user: "a.fauvel", method: "GET", url: PAGE, status: 200, bytes: 4210, action: "warned", userAgent: EDGE_UA, category: "Newly Registered Domains" },
      { spot: "e1", time: "2026-12-08 10:22:09", user: "a.fauvel", method: "GET", url: PAGE, status: 200, bytes: 19455, action: "warned, user continued", userAgent: EDGE_UA, category: "Newly Registered Domains" },
      { time: "2026-12-08 10:22:09", user: "a.fauvel", method: "GET", url: "https://boxlane-share.com/static/viewer.js", status: 200, bytes: 14336, action: "allowed", userAgent: EDGE_UA, category: "Newly Registered Domains" },
      { time: "2026-12-08 10:22:10", user: "a.fauvel", method: "GET", url: "https://boxlane-share.com/s/7Kq2mX9aRb/preview-blur.jpg", status: 200, bytes: 90112, action: "allowed", userAgent: EDGE_UA, category: "Newly Registered Domains" },
      { time: "2026-12-08 10:23:40", user: "a.fauvel", method: "GET", url: SSO_BTN, status: 200, bytes: 412, action: "allowed", userAgent: EDGE_UA, category: "Newly Registered Domains" },
      { spot: "e2", time: "2026-12-08 10:24:12", user: "a.fauvel", method: "POST", url: FORM_ACTION, status: 200, bytes: 96, requestBytes: 64, action: "allowed", userAgent: EDGE_UA, category: "Newly Registered Domains" },
      { spot: "e3", time: "2026-12-08 10:41:55", user: "l.perrin", method: "GET", url: PAGE, status: 200, bytes: 4210, action: "warned", userAgent: EDGE_UA, category: "Newly Registered Domains" },
    ],
    signInLog: {
      source: "Okta System Log",
      tz: "CET (UTC+1)",
      rows: [
        { spot: "e4", time: "2026-12-08 08:02:37", user: "a.fauvel@fondation-aubrelle.org", app: "Okta Dashboard", eventType: "user.authentication.auth_via_mfa (FIDO2 WebAuthn)", outcome: "SUCCESS", clientIp: "192.0.2.59", userAgent: EDGE_UA, sessionId: "102Lq7Tz4mBn0WcXzYh8sF5dL", asn: "AS64585 (Rhodanet SAS)", location: "Lyon, FR" },
        { time: "2026-12-08 08:31:15", user: "l.perrin@fondation-aubrelle.org", app: "Okta Dashboard", eventType: "user.authentication.auth_via_mfa (FIDO2 WebAuthn)", outcome: "SUCCESS", clientIp: "192.0.2.59", userAgent: EDGE_UA, sessionId: "102Vc2Ph8kRs5YdEauYHOEAkC", asn: "AS64585 (Rhodanet SAS)", location: "Lyon, FR" },
        { time: "2026-12-08 09:47:02", user: "a.fauvel@fondation-aubrelle.org", app: "Microsoft Office 365", eventType: "user.authentication.sso", outcome: "SUCCESS", clientIp: "192.0.2.59", userAgent: EDGE_UA, sessionId: "102Lq7Tz4mBn0WcXzYh8sF5dL", asn: "AS64585 (Rhodanet SAS)", location: "Lyon, FR" },
      ],
    },
  },
};
