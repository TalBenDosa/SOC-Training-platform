import type { PhishCase } from "../types";

const APP_ID = "71459c7d-c787-4285-a40e-be29e80f29be";
const APP_TENANT = "7261c634-b001-4e39-b1fb-94e6c4f26c67";
const INK_APP_ID = "ce897874-ff3e-4ea7-863a-51c7a03d103b";
const INK_TENANT = "122c5752-5217-4d41-9bfe-cff9c24c2c59";
const MAIL_APP_ID = "360540fa-201c-4d09-b39b-d3afad572d62";

const SCOPE = "openid%20profile%20email%20offline_access%20mail.read";
const REDIRECT = "https%3A%2F%2Fclausewren.app%2Fauth%2Fnimbus%2Fcallback";
const AUTH = `https://login.nimbus365.net/common/oauth2/authorize?client_id=${APP_ID}&response_type=code&redirect_uri=${REDIRECT}&scope=${SCOPE}&state=Ek7Qk2xRvP&prompt=consent`;
const AUTH_R = `https://login.nimbus365.net/common/oauth2/authorize?client_id=${APP_ID}&response_type=code&redirect_uri=${REDIRECT}&scope=${SCOPE}&state=Hm3Tz9wLqB&prompt=consent`;
const AUTH_SB = `https://login.nimbus365.net/common/oauth2/authorize?client_id=${APP_ID}&response_type=code&redirect_uri=${REDIRECT}&scope=${SCOPE}&state=Qv8Nc4jYsD&prompt=consent`;
const CONSENT = "https://login.nimbus365.net/common/consent";
const REPORT = `https://login.nimbus365.net/common/reportapp?client_id=${APP_ID}`;
const TERMS = "https://www.nimbus365.net/legal/terms";
const PRIVACY = "https://www.nimbus365.net/legal/privacy";
const PILOT = "https://clausewren.app/pilot/ellerwyn";
const CALLBACK = "https://clausewren.app/auth/nimbus/callback";
const CB_K = `${CALLBACK}?code=Iw4kxwodN6e1i3gqIWvep0TgwK7scanQ&state=Ek7Qk2xRvP`;
const CB_R = `${CALLBACK}?error=access_denied&error_description=consent_declined&state=Hm3Tz9wLqB`;
const WELCOME = "https://clausewren.app/welcome";
const HOME = "https://clausewren.app/";
const SUBJECT = "Clausewren for Ellerwyn Legal: a two-week pilot for contract review";

const EDGE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0";
const CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";
const NMAIL = "NimbusMail/2.18.4 (Windows NT 10.0; Win64)";
const HTTPX = "python-httpx/0.28.1";
const INK_UA = "Inkpath-Connector/4.2";

const K = { user: "k.amsel@ellerwyn-legal.ca", host: "EL-NB-0231", clientIp: "10.12.4.31", userAgent: EDGE };
const R = { user: "r.thibodeau@ellerwyn-legal.ca", host: "EL-NB-0198", clientIp: "10.12.4.58", userAgent: CHROME };
const OFFICE = { clientIp: "192.0.2.101", asn: "AS64743 (Dunmerrow Fibre Inc.)", location: "Toronto, CA" };
const VPS = { clientIp: "203.0.113.23", asn: "AS64744 (Vesterkrog Cloud ApS)", location: "Copenhagen, DK", userAgent: HTTPX };
const INK = { clientIp: "198.51.100.141", asn: "AS64634 (Inkpath Systems Ltd.)", location: "Dublin, IE", userAgent: INK_UA };
const S_K = "a9221650-86e7-435f-891d-44dabe77a092";
const S_R = "ca376819-3218-4d49-b537-59ad1511dea2";
const S_M = "1811acac-eee6-4a2f-b6fa-b0713ae4ddd4";
const S_KB = "d720ee99-9a92-40ff-9653-39b33aa31a38";
const S_RB = "6834e249-6832-4cf7-b227-d3e847dd095e";
const NRD = "Newly Registered Domain";
const PERMS = "openid profile email offline_access mail.read";

const CLEAN = [
  { engine: "Arclight", verdict: "clean" as const },
  { engine: "Vigilo", verdict: "clean" as const },
  { engine: "Northwatch", verdict: "clean" as const },
  { engine: "Kestrel", verdict: "clean" as const },
  { engine: "Bastion", verdict: "clean" as const },
];

export const case_: PhishCase = {
  id: "assistant-permissions-page",
  title: "Permissions page for a contract assistant",
  channel: "web",
  level: "expert",
  org: { name: "Ellerwyn Legal LLP", sector: "Law firm (commercial litigation and real estate)", country: "Canada", size: "about 140 staff", mailPlatform: "Nimbus 365 (mail, files and Nimbus ID sign-in)", domain: "ellerwyn-legal.ca" },
  brief:
    "k.amsel (Associate, Commercial Litigation) opened ticket INC-20418 at 10:47 with the screenshot below, taken in her browser at 10:31, and this note: 'This contract-review assistant was offered to us in a pilot email this morning and I tried it out. " +
    "Is it approved for client work? I do not want to use anything IT has not cleared.' Decide what it is, mark what supports your decision, scope it and choose the response.",
  artifact: {
    kind: "web",
    url: AUTH,
    urlSpot: "s1",
    secure: true,
    tabTitle: "Permissions requested - Nimbus 365",
    favicon: "N",
    faviconBrand: "nimbus",
    theme: { page: "#eef2f7", text: "#1f2937", font: "system" },
    arrivedFrom:
      "Attached by the user to ticket INC-20418 at 10:47: a screenshot of her browser at 10:31 with the address bar. The page below is drawn from that screenshot.",
    body: [
      { t: "brandmark", spot: "s2", brand: "nimbus", size: 22, align: "left" },
      { t: "p", inl: [{ t: "spot", spot: "s3", text: "k.amsel@ellerwyn-legal.ca" }] },
      { t: "h", inl: [{ t: "spot", spot: "s4", text: "Permissions requested" }] },
      { t: "p", inl: [{ t: "spot", spot: "s5", text: "Clausewren Assistant", bold: true }] },
      { t: "small", inl: [{ t: "spot", spot: "s16", text: "unverified" }] },
      { t: "p", inl: ["This app would like to:"] },
      { t: "list", items: [
        [{ t: "spot", spot: "s6", text: "Read your mail" }],
        [{ t: "spot", spot: "s7", text: "Maintain access to data you have given it access to" }],
        [{ t: "spot", spot: "s8", text: "View your basic profile" }],
        [{ t: "spot", spot: "s9", text: "View your email address" }],
      ] },
      { t: "small", inl: [{ t: "spot", spot: "s10", text: "Accepting these permissions means that you allow this app to use your data as specified in its terms of service and privacy statement. You can change these permissions at myapps.nimbus365.net." }] },
      { t: "form", spot: "s11", action: CONSENT, fields: [], submit: "Accept", submitColor: "#1D4ED8" },
      { t: "p", inl: [{ t: "spot", spot: "s12", text: "Cancel" }] },
      { t: "small", inl: ["Does this app look unfamiliar? ", { t: "link", spot: "s13", text: "Report it here", href: REPORT }] },
      { t: "footerlinks", links: [
        { spot: "s14", text: "Terms of use", href: TERMS },
        { spot: "s15", text: "Privacy & cookies", href: PRIVACY },
      ] },
    ],
    source: `<!-- ${AUTH} (excerpt, saved from the user's browser by the service desk at 10:52) -->
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Permissions requested - Nimbus 365</title>
<link rel="icon" href="https://static.nimbus365.net/id/favicon.ico">
<link rel="stylesheet" href="https://static.nimbus365.net/id/7.4.1/id.min.css">
</head>
<body class="nid-page">
<div class="nid-card">
  <img class="nid-logo" src="https://static.nimbus365.net/id/7.4.1/nimbus365.svg" alt="Nimbus 365">
  <div class="nid-account">k.amsel@ellerwyn-legal.ca</div>
  <h1>Permissions requested</h1>
  <div class="nid-app-name">Clausewren Assistant</div>
  <div class="nid-app-publisher nid-unverified">unverified</div>
  <p>This app would like to:</p>
  <ul class="nid-scopes">
    <li data-scope="mail.read">Read your mail</li>
    <li data-scope="offline_access">Maintain access to data you have given it access to</li>
    <li data-scope="profile">View your basic profile</li>
    <li data-scope="email">View your email address</li>
  </ul>
  <form method="post" action="/common/consent">
    <input type="hidden" name="client_id" value="${APP_ID}">
    <input type="hidden" name="scope" value="${PERMS}">
    <input type="hidden" name="state" value="Ek7Qk2xRvP">
    <input type="hidden" name="ctx" value="rQQIARAA5VR9bBPXFw">
    <button type="submit" name="accept" value="yes">Accept</button>
    <button type="submit" name="accept" value="no" class="nid-secondary">Cancel</button>
  </form>
  <p class="nid-small">Does this app look unfamiliar? <a href="/common/reportapp?client_id=${APP_ID}">Report it here</a></p>
</div>
<footer><a href="${TERMS}">Terms of use</a> <a href="${PRIVACY}">Privacy &amp; cookies</a></footer>
</body>
</html>`,
  },
  tools: {
    people: [
      { user: "k.amsel", role: "Associate, commercial litigation (opened the ticket)" },
      { user: "r.thibodeau", role: "Associate, real estate" },
      { user: "m.dhaliwal", role: "Legal assistant" },
      { user: "a.mcrae", role: "Partner, commercial litigation" },
      { user: "d.ferland", role: "Paralegal" },
      { user: "h.lavoie", role: "Records manager" },
    ],
    urls: [
      {
        url: AUTH,
        finalUrl: AUTH,
        finalTitle: "Sign in to your account - Nimbus 365",
        httpRequests: [
          { method: "GET", url: AUTH, status: 200, note: "text/html, 18 KB; Set-Cookie: nid_ctx for login.nimbus365.net; Strict-Transport-Security: max-age=31536000" },
          { method: "GET", url: "https://static.nimbus365.net/id/7.4.1/id.min.css", status: 200, note: "text/css, 41 KB" },
          { method: "GET", url: "https://static.nimbus365.net/id/7.4.1/id.min.js", status: 200, note: "application/javascript, 212 KB" },
        ],
        formAction: "https://login.nimbus365.net/common/login",
        screenshotNote:
          "Sandbox run at 11:44, no Nimbus session. The Nimbus 365 sign-in page on a pale grey background: 'Sign in to continue to Clausewren Assistant', one box for an email address and a blue 'Next' button. Hosts contacted: login.nimbus365.net, static.nimbus365.net.",
      },
      {
        url: CONSENT,
        finalUrl: CONSENT,
        finalTitle: "405 Method Not Allowed",
        httpRequests: [{ method: "GET", url: CONSENT, status: 405, note: "Allow: POST; application/json, 98 bytes" }],
        screenshotNote: "A JSON error body: {\"error\":\"method_not_allowed\"}.",
      },
      {
        url: REPORT,
        finalUrl: REPORT,
        finalTitle: "Report an app - Nimbus 365",
        httpRequests: [{ method: "GET", url: REPORT, status: 200, note: "text/html, 15 KB" }],
        screenshotNote: "A Nimbus 365 page 'Report an app' with the field 'App' already showing 'Clausewren Assistant', a list of reasons and a 'Send report' button.",
      },
      {
        url: TERMS,
        finalUrl: TERMS,
        finalTitle: "Terms of use | Nimbus 365",
        httpRequests: [{ method: "GET", url: TERMS, status: 200, note: "text/html, 72 KB" }],
        screenshotNote: "The Nimbus 365 terms of use, Nimbus Software Ltd., Dublin.",
      },
      {
        url: PRIVACY,
        finalUrl: PRIVACY,
        finalTitle: "Privacy and cookies | Nimbus 365",
        httpRequests: [{ method: "GET", url: PRIVACY, status: 200, note: "text/html, 88 KB" }],
        screenshotNote: "The Nimbus 365 privacy statement, Nimbus Software Ltd., Dublin.",
      },
      {
        url: PILOT,
        redirects: [
          { url: PILOT, status: 302 },
          { url: AUTH_SB, status: 200 },
        ],
        finalUrl: AUTH_SB,
        finalTitle: "Sign in to your account - Nimbus 365",
        httpRequests: [
          { method: "GET", url: PILOT, status: 302, note: "Server: nginx; 0 bytes; Location: https://login.nimbus365.net/common/oauth2/authorize?client_id=71459c7d-c787-4285-a40e-be29e80f29be (redirect_uri https://clausewren.app/auth/nimbus/callback, prompt=consent)" },
          { method: "GET", url: AUTH_SB, status: 200, note: "text/html, 18 KB" },
        ],
        screenshotNote: "After one redirect, the Nimbus 365 sign-in page: 'Sign in to continue to Clausewren Assistant'.",
      },
      {
        url: CALLBACK,
        redirects: [
          { url: CALLBACK, status: 302 },
          { url: HOME, status: 200 },
        ],
        finalUrl: HOME,
        finalTitle: "Clausewren | Contract review in your inbox",
        httpRequests: [
          { method: "GET", url: CALLBACK, status: 302, note: "Server: nginx; request without code or state; Location: https://clausewren.app/" },
          { method: "GET", url: HOME, status: 200, note: "text/html, 26 KB" },
        ],
        screenshotNote:
          "A white landing page with a dark green 'Clausewren' wordmark, the headline 'Your contract paralegal, inside your inbox', a 'Connect Nimbus 365' button and a section 'Pilot for law firms: two weeks, no card'. Footer: 'Clausewren, 2026'.",
      },
      {
        url: WELCOME,
        finalUrl: WELCOME,
        finalTitle: "Welcome to Clausewren",
        httpRequests: [{ method: "GET", url: WELCOME, status: 200, note: "Server: nginx; text/html, 9 KB" }],
        screenshotNote: "A short page: 'Your mailbox is connected. Your first contract summaries will arrive by email within 24 hours.' and a 'Back to your inbox' button.",
      },
      {
        url: HOME,
        finalUrl: HOME,
        finalTitle: "Clausewren | Contract review in your inbox",
        httpRequests: [{ method: "GET", url: HOME, status: 200, note: "Server: nginx; text/html, 26 KB" }],
        screenshotNote: "The Clausewren landing page: 'Your contract paralegal, inside your inbox', 'Connect Nimbus 365' button, 'Pilot for law firms' section.",
      },
    ],
    domains: [
      {
        domain: "nimbus365.net",
        registered: "2009-06-11",
        registrar: "MarkMonitor Inc.",
        registrant: "Nimbus Software Ltd.",
        nameServers: ["ns1.nimbus365.net", "ns2.nimbus365.net", "ns3.nimbus365.net", "ns4.nimbus365.net"],
        mx: ["10 mx1.nimbus365.net", "10 mx2.nimbus365.net"],
        spf: "v=spf1 include:spf.nimbus365.net -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@nimbus365.net",
        a: ["192.0.2.104"],
        asn: "AS64742 (Nimbus Software Ltd., IE)",
        reputation: CLEAN,
        categories: ["Business software", "Productivity"],
        firstSeen: "2009-07-02",
        cert: {
          issuer: "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
          subject: "CN=*.nimbus365.net, O=Nimbus Software Ltd., L=Dublin, C=IE",
          san: ["*.nimbus365.net", "nimbus365.net"],
          notBefore: "2026-09-29",
          notAfter: "2027-04-16",
          ctFirstSeen: "2026-09-29",
        },
      },
      {
        domain: "login.nimbus365.net",
        a: ["192.0.2.105"],
        asn: "AS64742 (Nimbus Software Ltd., IE)",
        reputation: CLEAN,
        categories: ["Business software", "Authentication"],
        firstSeen: "2012-02-14",
        cert: {
          issuer: "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
          subject: "CN=login.nimbus365.net, O=Nimbus Software Ltd., L=Dublin, C=IE",
          san: ["login.nimbus365.net"],
          notBefore: "2026-10-06",
          notAfter: "2027-04-23",
          ctFirstSeen: "2026-10-06",
        },
      },
      {
        domain: "clausewren.app",
        registered: "2026-12-02",
        registrar: "NameSilo, LLC",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.vesterkrog-dns.net", "ns2.vesterkrog-dns.net"],
        mx: ["10 mail.clausewren.app"],
        spf: "v=spf1 ip4:203.0.113.23 -all",
        dmarc: "v=DMARC1; p=none; rua=mailto:dmarc@clausewren.app",
        a: ["203.0.113.23"],
        asn: "AS64744 (Vesterkrog Cloud ApS, DK)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated", note: "Registered 2026-12-02; first certificate the same day" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Business software"],
        firstSeen: "2026-12-02",
        cert: {
          issuer: "Let's Encrypt YE1",
          subject: "CN=clausewren.app",
          san: ["clausewren.app", "www.clausewren.app"],
          notBefore: "2026-12-02T18:22:51Z",
          notAfter: "2027-03-02T18:22:50Z",
          ctFirstSeen: "2026-12-02",
        },
      },
      {
        domain: "inkpath.net",
        registered: "2010-08-17",
        registrar: "MarkMonitor Inc.",
        registrant: "Inkpath Systems Ltd.",
        nameServers: ["ns-611.awsdns-12.net", "ns-1302.awsdns-34.org", "ns-1795.awsdns-32.co.uk", "ns-188.awsdns-23.com"],
        mx: ["10 inbound.inkpath.net"],
        spf: "v=spf1 include:mail.inkpath.net -all",
        dmarc: "v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@inkpath.net",
        dkim: [{ selector: "ip2026", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA52Zzh2zDI3RejSE1+cj2wwpyL1vMFjORpCI2XrXYEtE5JpHt8b3v0qZ5ya+bXploJddW3nVXHQSLdJqJqzESwB5j9pW9MqMOj10djXRAozZDu67/5M801poymBHS6auFL79syUSQno5oCINvSO706rAzPrmfrYJoA7896wF4Ot/+pcLPhJGH+lFG/tdXxyJObKjW2tzitZL8W/vK+59mkti2hqtzmBgge87dYc/owl/FUx51cIqnahtcGfuCVHMZVIv2RMbVbalFSmGrIIhOUKLCFfMzSFv4405EPIGS0sULQR//tD6x4JLuicSLZKoy261i3mUNW01vFWMfitZN1QIDAQAB" }],
        a: ["198.51.100.184"],
        asn: "AS64634 (Inkpath Systems Ltd., IE)",
        reputation: CLEAN,
        categories: ["Business software", "Electronic signature"],
        firstSeen: "2010-09-02",
        cert: {
          issuer: "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
          subject: "CN=*.inkpath.net, O=Inkpath Systems Ltd., L=Cork, C=IE",
          san: ["*.inkpath.net", "inkpath.net"],
          notBefore: "2026-08-21",
          notAfter: "2027-03-08",
          ctFirstSeen: "2026-08-21",
        },
      },
      {
        domain: "ellerwyn-legal.ca",
        registered: "2004-02-17",
        a: ["198.51.100.250"],
        asn: "AS64811 (Corvallen Hosting Inc., CA)",
        registrar: "Tucows.com Co.",
        registrant: "Ellerwyn Legal LLP",
        nameServers: ["ns1.ellerwyn-legal.ca", "ns2.ellerwyn-legal.ca"],
        mx: ["0 ellerwyn-legal-ca.mx.nimbus365.net"],
        spf: "v=spf1 include:spf.nimbus365.net -all",
        dmarc: "v=DMARC1; p=quarantine; rua=mailto:dmarc@ellerwyn-legal.ca",
        reputation: CLEAN,
        categories: ["Legal"],
        firstSeen: "2004-03-09",
      },
    ],
    ips: [
      {
        ip: "203.0.113.23",
        asn: "AS64744 (Vesterkrog Cloud ApS)",
        country: "Denmark",
        rdns: "vm-23.cph1.vesterkrog-dns.net",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated", note: "VPS hosting range; address leased 2026-12-01; certificate for clausewren.app served since 2026-12-02" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
      {
        ip: "192.0.2.101",
        asn: "AS64743 (Dunmerrow Fibre Inc.)",
        country: "Canada",
        rdns: "gw1.ellerwyn-legal.ca",
        reputation: CLEAN,
      },
      {
        ip: "198.51.100.141",
        asn: "AS64634 (Inkpath Systems Ltd.)",
        country: "Ireland",
        rdns: "api-egress-02.inkpath.net",
        reputation: CLEAN,
      },
      {
        ip: "192.0.2.105",
        asn: "AS64742 (Nimbus Software Ltd.)",
        country: "Ireland",
        rdns: "login.nimbus365.net",
        reputation: CLEAN,
      },
    ],
    messageTrace: { recipients: 6, delivered: 5 },
    mailboxSearch: {
      tz: "EST (UTC-5)",
      rows: [
        { spot: "e1", time: "2026-12-08 09:58:12", recipient: "k.amsel@ellerwyn-legal.ca", sender: "pilot@clausewren.app", subject: SUBJECT, status: "Delivered (Inbox)", messageId: "<20261208145811.7Q2kXw@mail.clausewren.app>" },
        { spot: "e2", time: "2026-12-08 09:58:13", recipient: "r.thibodeau@ellerwyn-legal.ca", sender: "pilot@clausewren.app", subject: SUBJECT, status: "Delivered (Inbox)", messageId: "<20261208145812.Lm8tRc@mail.clausewren.app>" },
        { spot: "e3", time: "2026-12-08 09:58:13", recipient: "a.mcrae@ellerwyn-legal.ca", sender: "pilot@clausewren.app", subject: SUBJECT, status: "Delivered (Inbox)", messageId: "<20261208145812.Vz3pHn@mail.clausewren.app>" },
        { spot: "e4", time: "2026-12-08 09:58:14", recipient: "d.ferland@ellerwyn-legal.ca", sender: "pilot@clausewren.app", subject: SUBJECT, status: "Delivered (Inbox)", messageId: "<20261208145813.Qe6wJb@mail.clausewren.app>" },
        { spot: "e5", time: "2026-12-08 09:58:15", recipient: "h.lavoie@ellerwyn-legal.ca", sender: "pilot@clausewren.app", subject: SUBJECT, status: "Delivered (Inbox)", messageId: "<20261208145814.Ty1kGd@mail.clausewren.app>" },
        { spot: "e35", time: "2026-12-08 09:58:15", recipient: "litigation-all@ellerwyn-legal.ca", sender: "pilot@clausewren.app", subject: SUBJECT, status: "Failed (550 5.7.1 NIM.GRP.MembersOnly; the group accepts mail from members and senders inside the organisation only)", messageId: "<20261208145814.Hc5nWr@mail.clausewren.app>" },
      ],
    },
    proxyTz: "EST (UTC-5)",
    proxyLogs: [
      { spot: "e6", time: "2026-12-08 08:47:31", ...K, method: "GET", url: "https://intranet.ellerwyn-legal.ca/", status: 200, bytes: 51206, action: "allowed", category: "Business and Economy" },
      { spot: "e7", time: "2026-12-08 10:12:31", ...R, method: "GET", url: `${PILOT}?r=t9c1e8`, status: 302, bytes: 293, location: AUTH_R, action: "allowed", category: NRD },
      { spot: "e8", time: "2026-12-08 10:12:32", ...R, method: "GET", url: AUTH_R, status: 200, bytes: 21480, action: "allowed", category: "Business and Economy" },
      { spot: "e9", time: "2026-12-08 10:12:57", ...R, method: "POST", url: CONSENT, status: 302, bytes: 277, requestBytes: 398, location: CB_R, action: "allowed", category: "Business and Economy" },
      { spot: "e10", time: "2026-12-08 10:12:58", ...R, method: "GET", url: CB_R, status: 302, bytes: 344, location: HOME, action: "allowed", category: NRD },
      { spot: "e11", time: "2026-12-08 10:12:59", ...R, method: "GET", url: HOME, status: 200, bytes: 26614, action: "allowed", category: NRD },
      { spot: "e12", time: "2026-12-08 10:30:58", ...K, method: "GET", url: `${PILOT}?r=k7f3a2`, status: 302, bytes: 340, location: AUTH, action: "allowed", category: NRD },
      { spot: "e13", time: "2026-12-08 10:30:59", ...K, method: "GET", url: AUTH, status: 200, bytes: 21511, action: "allowed", category: "Business and Economy" },
      { spot: "e14", time: "2026-12-08 10:31:45", ...K, method: "POST", url: CONSENT, status: 302, bytes: 284, requestBytes: 436, location: CB_K, action: "allowed", category: "Business and Economy" },
      { spot: "e15", time: "2026-12-08 10:31:46", ...K, method: "GET", url: CB_K, status: 302, bytes: 333, location: "/welcome", action: "allowed", category: NRD },
      { spot: "e16", time: "2026-12-08 10:31:47", ...K, method: "GET", url: WELCOME, status: 200, bytes: 9318, action: "allowed", category: NRD },
      { spot: "e17", time: "2026-12-08 10:44:12", ...K, method: "GET", url: "https://servicedesk.ellerwyn-legal.ca/new", status: 200, bytes: 33780, action: "allowed", category: "Business and Economy" },
    ],
    signInLog: {
      source: "Nimbus ID sign-in log (interactive and non-interactive), tenant ellerwyn-legal.nimbus365.net",
      tz: "EST (UTC-5)",
      rows: [
        { spot: "e18", time: "2026-12-08 08:46:22", user: "k.amsel@ellerwyn-legal.ca", app: "Nimbus Mail for Windows", resource: "Nimbus 365 Mail", eventType: "Interactive user sign-in", outcome: "Success; MFA completed (Nimbus Authenticator push)", ...OFFICE, userAgent: NMAIL, sessionId: S_K, details: "Device: EL-NB-0231 (joined, compliant); Correlation ID: 2101ba88-8afd-4c84-b8df-9d1603d95d12" },
        { spot: "e19", time: "2026-12-08 08:58:40", user: "r.thibodeau@ellerwyn-legal.ca", app: "Nimbus Mail for Windows", resource: "Nimbus 365 Mail", eventType: "Interactive user sign-in", outcome: "Success; MFA completed (Nimbus Authenticator push)", ...OFFICE, userAgent: NMAIL, sessionId: S_R, details: "Device: EL-NB-0198 (joined, compliant); Correlation ID: 3fb9bcff-c9ff-4dac-9486-3bde708edb09" },
        { spot: "e20", time: "2026-12-08 09:05:12", user: "m.dhaliwal@ellerwyn-legal.ca", app: "Inkpath for Nimbus 365", resource: "Nimbus 365 Graph", eventType: "Non-interactive user sign-in", outcome: "Success", ...INK, sessionId: S_M, details: `Client app ID: ${INK_APP_ID}; grant: refresh_token; client authentication: certificate` },
        { spot: "e21", time: "2026-12-08 10:12:57", user: "r.thibodeau@ellerwyn-legal.ca", app: "Clausewren Assistant", resource: "Nimbus 365 Graph", eventType: "Interactive user sign-in", outcome: "Failure; error consent_declined", ...OFFICE, userAgent: CHROME, sessionId: S_RB, details: `Client app ID: ${APP_ID}; requested: ${PERMS}; Device: EL-NB-0198 (joined, compliant)` },
        { spot: "e22", time: "2026-12-08 10:31:45", user: "k.amsel@ellerwyn-legal.ca", app: "Clausewren Assistant", resource: "Nimbus 365 Graph", eventType: "Interactive user sign-in", outcome: "Success; MFA requirement satisfied by claim in the token", ...OFFICE, userAgent: EDGE, sessionId: S_KB, details: `Client app ID: ${APP_ID}; consent: granted by the user (${PERMS}); Device: EL-NB-0231 (joined, compliant)` },
        { spot: "e23", time: "2026-12-08 10:31:47", user: "k.amsel@ellerwyn-legal.ca", app: "Clausewren Assistant", resource: "Nimbus 365 Graph", eventType: "Non-interactive user sign-in", outcome: "Success", ...VPS, sessionId: S_KB, details: `Client app ID: ${APP_ID}; grant: authorization_code; client authentication: client secret; Device: (none)` },
        { spot: "e24", time: "2026-12-08 10:55:08", user: "m.dhaliwal@ellerwyn-legal.ca", app: "Inkpath for Nimbus 365", resource: "Nimbus 365 Graph", eventType: "Non-interactive user sign-in", outcome: "Success", ...INK, sessionId: S_M, details: `Client app ID: ${INK_APP_ID}; grant: refresh_token; client authentication: certificate` },
        { spot: "e25", time: "2026-12-08 11:02:30", user: "k.amsel@ellerwyn-legal.ca", app: "Nimbus Mail for Windows", resource: "Nimbus 365 Mail", eventType: "Non-interactive user sign-in", outcome: "Success; MFA requirement satisfied by claim in the token", ...OFFICE, userAgent: NMAIL, sessionId: S_K, details: "Device: EL-NB-0231 (joined, compliant); Correlation ID: 0f83a8b5-50a2-411a-b646-fd6070c71848" },
        { spot: "e26", time: "2026-12-08 11:31:52", user: "k.amsel@ellerwyn-legal.ca", app: "Clausewren Assistant", resource: "Nimbus 365 Graph", eventType: "Non-interactive user sign-in", outcome: "Success", ...VPS, sessionId: S_KB, details: `Client app ID: ${APP_ID}; grant: refresh_token; client authentication: client secret; Device: (none)` },
      ],
    },
    businessRecords: [
      {
        spot: "e27",
        system: "Nimbus 365 admin centre (Enterprise apps)",
        title: "Clausewren Assistant",
        fields: [
          { k: "Application (client) ID", v: APP_ID },
          { k: "Publisher (as the app declares it)", v: "Clausewren" },
          { k: "Publisher verification", v: "Not verified" },
          { k: "Home tenant", v: `clausewren.nimbus365.net (${APP_TENANT}), created 2026-12-03, country Denmark` },
          { k: "App registered in its home tenant", v: "2026-12-03 19:42 (UTC)" },
          { k: "Sign-in audience", v: "Accounts in any Nimbus 365 organisation (multi-tenant)" },
          { k: "Reply URLs", v: "https://clausewren.app/auth/nimbus/callback" },
          { k: "Homepage", v: "https://clausewren.app" },
          { k: "Credentials", v: "1 client secret" },
          { k: "Added to this tenant", v: "2026-12-08 10:31:46 (EST), by user consent" },
          { k: "Delegated permissions granted", v: "openid, profile, email, offline_access, mail.read (user consent: k.amsel@ellerwyn-legal.ca)" },
          { k: "Users with consent", v: "1" },
        ],
      },
      {
        spot: "e28",
        system: "Nimbus 365 admin centre (Enterprise apps)",
        title: "Inkpath for Nimbus 365",
        fields: [
          { k: "Application (client) ID", v: INK_APP_ID },
          { k: "Publisher (as the app declares it)", v: "Inkpath Systems Ltd." },
          { k: "Publisher verification", v: "Verified (Nimbus partner 4410287, publisher domain inkpath.net)" },
          { k: "Home tenant", v: `inkpath.nimbus365.net (${INK_TENANT}), created 2017-05-22, country Ireland` },
          { k: "App registered in its home tenant", v: "2019-03-11 09:15 (UTC)" },
          { k: "Sign-in audience", v: "Accounts in any Nimbus 365 organisation (multi-tenant)" },
          { k: "Reply URLs", v: "https://app.inkpath.net/oauth/nimbus/callback" },
          { k: "Homepage", v: "https://www.inkpath.net" },
          { k: "Credentials", v: "1 certificate" },
          { k: "Added to this tenant", v: "2026-11-12 14:20:09 (EST), by user consent" },
          { k: "Delegated permissions granted", v: "openid, profile, offline_access, files.read (user consent: m.dhaliwal@ellerwyn-legal.ca)" },
          { k: "Users with consent", v: "1" },
        ],
      },
      {
        spot: "e29",
        system: "Nimbus 365 audit log",
        title: "Consent to application, 2026-12-08 10:31:46 (EST)",
        fields: [
          { k: "Actor", v: "k.amsel@ellerwyn-legal.ca" },
          { k: "Operation", v: "Consent to application" },
          { k: "Target", v: `Clausewren Assistant (${APP_ID})` },
          { k: "ConsentContext.IsAdminConsent", v: "False" },
          { k: "ConsentContext.OnBehalfOfAll", v: "False" },
          { k: "ConsentAction.Permissions", v: PERMS },
          { k: "Related operations (same correlation ID)", v: "Add service principal; Add delegated permission grant" },
          { k: "Client IP", v: "192.0.2.101" },
          { k: "Correlation ID", v: "1b954197-9f94-4db3-b174-6f0d364fe02e" },
          { k: "Result", v: "Success" },
        ],
      },
      {
        spot: "e30",
        system: "Nimbus 365 audit log",
        title: "Consent to application, 2026-11-12 14:20:09 (EST)",
        fields: [
          { k: "Actor", v: "m.dhaliwal@ellerwyn-legal.ca" },
          { k: "Operation", v: "Consent to application" },
          { k: "Target", v: `Inkpath for Nimbus 365 (${INK_APP_ID})` },
          { k: "ConsentContext.IsAdminConsent", v: "False" },
          { k: "ConsentContext.OnBehalfOfAll", v: "False" },
          { k: "ConsentAction.Permissions", v: "openid profile offline_access files.read" },
          { k: "Related operations (same correlation ID)", v: "Add service principal; Add delegated permission grant" },
          { k: "Client IP", v: "192.0.2.101" },
          { k: "Correlation ID", v: "70aecff7-1b69-480c-af95-737c6c0dc2ad" },
          { k: "Result", v: "Success" },
        ],
      },
      {
        spot: "e31",
        system: "Nimbus 365 audit log (mailbox auditing)",
        title: "MailItemsAccessed, 2026-12-08 10:32:10 to 10:51:37 (EST), 14 aggregated records",
        fields: [
          { k: "User", v: "k.amsel@ellerwyn-legal.ca" },
          { k: "AppId", v: APP_ID },
          { k: "ClientAppName", v: "Clausewren Assistant" },
          { k: "ClientIPAddress", v: "203.0.113.23" },
          { k: "MailAccessType", v: "Bind" },
          { k: "Folders", v: "Inbox (2,318 items), Sent Items (1,104 items), Matters/2026-0412 (86 items), Matters/2026-0377 (51 items)" },
          { k: "OperationCount", v: "3,559" },
        ],
      },
      {
        spot: "e32",
        system: "Nimbus 365 audit log (mailbox auditing)",
        title: "MailItemsAccessed, 2026-12-08 11:32:20 to 11:38:05 (EST), 6 aggregated records",
        fields: [
          { k: "User", v: "k.amsel@ellerwyn-legal.ca" },
          { k: "AppId", v: APP_ID },
          { k: "ClientAppName", v: "Clausewren Assistant" },
          { k: "ClientIPAddress", v: "203.0.113.23" },
          { k: "MailAccessType", v: "Bind" },
          { k: "Folders", v: "Inbox (41 items), Matters/2026-0412 (22 items)" },
          { k: "OperationCount", v: "63" },
        ],
      },
      {
        spot: "e33",
        system: "Nimbus 365 audit log (mailbox auditing)",
        title: "MailItemsAccessed, 2026-12-08 08:47:03 to 11:40:12 (EST), 9 aggregated records",
        fields: [
          { k: "User", v: "k.amsel@ellerwyn-legal.ca" },
          { k: "AppId", v: MAIL_APP_ID },
          { k: "ClientAppName", v: "Nimbus Mail for Windows" },
          { k: "ClientIPAddress", v: "192.0.2.101" },
          { k: "MailAccessType", v: "Bind" },
          { k: "Folders", v: "Inbox (38 items), Matters/2026-0412 (7 items)" },
          { k: "OperationCount", v: "45" },
        ],
      },
      {
        spot: "e34",
        system: "Nimbus 365 admin centre (Enterprise apps > Consent and permissions)",
        title: "User consent settings",
        fields: [
          { k: "User consent for applications", v: "Allow user consent for apps from any publisher" },
          { k: "Admin consent requests", v: "Off" },
          { k: "Last changed", v: "2021-05-19 (tenant set-up)" },
        ],
      },
    ],
  },
};
