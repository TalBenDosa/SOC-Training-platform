import type { PhishCase } from "../types";

const LINK = "https://jobs.workvine-careers.com/r/48213?m=dm";
const POST = "https://jobs.workvine-careers.com/session";
const JOB = "https://www.workvine.io/jobs/view/48213";
const LOGIN = "https://www.workvine.io/login?session_redirect=%2Fjobs%2Fview%2F48213";
const SIGNIN = "https://www.workvine.io/login";
const SUBMIT = "https://www.workvine.io/login/submit";
const RESET = "https://www.workvine.io/password/reset";
const SIGNUP = "https://www.workvine.io/signup";
const FEED = "https://www.workvine.io/feed/";
const WIN_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";
const LNX_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";

export const case_: PhishCase = {
  id: "recruiter-message-link",
  title: "Recruiter message link",
  channel: "web",
  level: "expert",
  org: { name: "Kelvara Trading", sector: "Commodity trading house (edible oils and grains)", country: "Singapore", size: "about 140 staff", mailPlatform: "Exchange Online (Asia Pacific region)", domain: "kelvara.sg" },
  brief:
    "Ticket INC-30815, opened at 10:21 by s.ong (Head of Treasury, laptop KT-LT-0112) through the service portal. Her words: " +
    "'I clicked a link in a recruiter message on Workvine, the page looked normal, then it sent me to my feed. Just letting you know.' " +
    "Decide what happened, mark what supports your decision and choose the response.",
  artifact: {
    kind: "web",
    url: SIGNIN,
    urlSpot: "s1",
    secure: true,
    tabTitle: "Sign in | Workvine",
    favicon: "W",
    faviconBrand: "workvine",
    theme: { page: "#f4f2ee", text: "#1d2226", font: "sans" },
    arrivedFrom:
      "Ticket INC-30815 holds no link. The analysis browser (cloud sandbox) opened www.workvine.io at 10:34: the site the user names, shown for comparison. It is not a capture of the page she saw.",
    body: [
      { t: "brandmark", spot: "s2", brand: "workvine", size: 28 },
      { t: "h", inl: [{ t: "spot", spot: "s3", text: "Sign in" }] },
      { t: "p", inl: [{ t: "spot", spot: "s4", text: "Stay updated on your professional world" }] },
      {
        t: "form", spot: "s5", action: SUBMIT, submit: "Sign in", submitColor: "#166534",
        fields: [
          { label: "Email or phone", type: "email", spot: "s6" },
          { label: "Password", type: "password", spot: "s7" },
        ],
      },
      { t: "small", inl: [{ t: "link", spot: "s8", text: "Forgot password?", href: RESET }] },
      { t: "small", inl: [{ t: "spot", spot: "s9", text: "Keep me signed in on this device" }] },
      { t: "p", inl: ["New to Workvine? ", { t: "link", spot: "s10", text: "Join now", href: SIGNUP }] },
      { t: "hr" },
      { t: "footerlinks", links: [
        { spot: "s11", text: "User Agreement", href: "https://www.workvine.io/legal/user-agreement" },
        { spot: "s12", text: "Privacy Policy", href: "https://www.workvine.io/legal/privacy" },
        { spot: "s13", text: "Cookie Policy", href: "https://www.workvine.io/legal/cookies" },
      ] },
    ],
    source: `<!-- ${SIGNIN} (excerpt, as saved by the analysis browser at 10:34) -->
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Sign in | Workvine</title>
<link rel="icon" href="https://static.workvine.io/favicon.ico">
<link rel="stylesheet" href="https://static.workvine.io/sc/h/login.8f2c41.css">
</head>
<body>
<main class="card">
  <img src="https://static.workvine.io/brand/wv-wordmark.svg" alt="Workvine">
  <h1>Sign in</h1>
  <p>Stay updated on your professional world</p>
  <form method="POST" action="${SUBMIT}" id="login">
    <input type="email" name="session_key" autocomplete="username">
    <input type="password" name="session_password" autocomplete="current-password">
    <input type="hidden" name="loginCsrfParam" value="b7c41e06-5d2a-4f3e-8a19-60c2d9e1f4a7">
    <button type="submit">Sign in</button>
  </form>
  <a href="${RESET}">Forgot password?</a>
  <p>New to Workvine? <a href="${SIGNUP}">Join now</a></p>
</main>
<footer>
  <a href="/legal/user-agreement">User Agreement</a> <a href="/legal/privacy">Privacy Policy</a> <a href="/legal/cookies">Cookie Policy</a>
</footer>
<!-- 23 resources referenced (CSS, scripts, fonts, images), all on www.workvine.io and static.workvine.io -->
</body>
</html>`,
  },
  tools: {
    people: [
      { user: "s.ong", role: "Head of Treasury (opened the ticket)" },
      { user: "d.nair", role: "Grains trader" },
      { user: "w.chua", role: "Risk analyst" },
      { user: "k.rajan", role: "Treasury operations officer" },
    ],
    urls: [
      {
        url: SIGNIN,
        finalUrl: SIGNIN,
        finalTitle: "Sign in | Workvine",
        httpRequests: [
          { method: "GET", url: SIGNIN, status: 200, note: "text/html, 41,877 bytes; served from 192.0.2.180" },
          { method: "GET", url: "https://static.workvine.io/sc/h/login.8f2c41.css", status: 200, note: "text/css, 18 KB" },
        ],
        formAction: SUBMIT,
        screenshotNote: "The Workvine sign-in page on www.workvine.io: green wordmark, empty email and password boxes, 'Sign in' button, 'Join now' link.",
      },
      {
        url: LINK,
        redirects: [
          { url: LINK, status: 302 },
          { url: JOB, status: 302 },
          { url: LOGIN, status: 200 },
        ],
        finalUrl: LOGIN,
        finalTitle: "Sign in | Workvine",
        httpRequests: [
          { method: "GET", url: LINK, status: 302, note: "Server: nginx; Location: https://www.workvine.io/jobs/view/48213; 0 bytes; requested from the sandbox's cloud egress address" },
          { method: "GET", url: JOB, status: 302, note: "Location: /login?session_redirect=%2Fjobs%2Fview%2F48213 (no Workvine session in the sandbox)" },
          { method: "GET", url: LOGIN, status: 200, note: "text/html, 41,877 bytes" },
        ],
        screenshotNote: "The sandbox was sent on to www.workvine.io and shows the Workvine sign-in page.",
      },
      {
        url: POST,
        redirects: [
          { url: POST, status: 302 },
          { url: "https://www.workvine.io/", status: 200 },
        ],
        finalUrl: "https://www.workvine.io/",
        finalTitle: "Workvine: your professional world",
        httpRequests: [
          { method: "GET", url: POST, status: 302, note: "Server: nginx; Location: https://www.workvine.io/; 0 bytes" },
          { method: "GET", url: "https://www.workvine.io/", status: 200, note: "text/html, 96 KB" },
        ],
        screenshotNote: "A GET from the sandbox is sent to the Workvine home page.",
      },
      {
        url: SUBMIT,
        redirects: [
          { url: SUBMIT, status: 303 },
          { url: "https://www.workvine.io/login", status: 200 },
        ],
        finalUrl: "https://www.workvine.io/login",
        finalTitle: "Sign in | Workvine",
        httpRequests: [
          { method: "GET", url: SUBMIT, status: 303, note: "Location: /login (the endpoint answers POST from the sign-in form)" },
          { method: "GET", url: "https://www.workvine.io/login", status: 200, note: "text/html, 41,877 bytes" },
        ],
        screenshotNote: "A GET to the sign-in endpoint returns to the Workvine sign-in page on www.workvine.io.",
      },
      {
        url: RESET,
        finalUrl: RESET,
        finalTitle: "Reset password | Workvine",
        httpRequests: [{ method: "GET", url: RESET, status: 200, note: "text/html, 38 KB" }],
        screenshotNote: "The password reset page on www.workvine.io.",
      },
      {
        url: SIGNUP,
        finalUrl: SIGNUP,
        finalTitle: "Join Workvine | Workvine",
        httpRequests: [{ method: "GET", url: SIGNUP, status: 200, note: "text/html, 52 KB" }],
        screenshotNote: "The Workvine sign-up page on www.workvine.io with an email and a password box.",
      },
      {
        url: "https://www.workvine.io/legal/user-agreement",
        finalUrl: "https://www.workvine.io/legal/user-agreement",
        finalTitle: "User Agreement | Workvine",
        httpRequests: [{ method: "GET", url: "https://www.workvine.io/legal/user-agreement", status: 200, note: "text/html, 88 KB" }],
        screenshotNote: "The Workvine User Agreement, effective 3 March 2026. No form.",
      },
      {
        url: "https://www.workvine.io/legal/privacy",
        redirects: [
          { url: "https://www.workvine.io/legal/privacy", status: 301 },
          { url: "https://www.workvine.io/legal/privacy-policy", status: 200 },
        ],
        finalUrl: "https://www.workvine.io/legal/privacy-policy",
        finalTitle: "Privacy Policy | Workvine",
        httpRequests: [
          { method: "GET", url: "https://www.workvine.io/legal/privacy", status: 301, note: "Location: /legal/privacy-policy" },
          { method: "GET", url: "https://www.workvine.io/legal/privacy-policy", status: 200, note: "text/html, 97 KB" },
        ],
        screenshotNote: "The Workvine Privacy Policy.",
      },
      {
        url: "https://www.workvine.io/legal/cookies",
        finalUrl: "https://www.workvine.io/legal/cookies",
        finalTitle: "Cookie Policy | Workvine",
        httpRequests: [{ method: "GET", url: "https://www.workvine.io/legal/cookies", status: 200, note: "text/html, 41 KB; set-cookie: wv_consent=pending" }],
        screenshotNote: "The Workvine Cookie Policy with a consent dialog.",
      },
    ],
    domains: [
      {
        domain: "workvine.io",
        registered: "2012-09-05",
        registrar: "MarkMonitor Inc.",
        registrant: "Workvine Inc.",
        nameServers: ["ns1.workvine.io", "ns2.workvine.io", "ns3.workvine.io"],
        mx: ["10 mx1.workvine.io", "10 mx2.workvine.io"],
        spf: "v=spf1 include:_spf.workvine.io -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@workvine.io",
        a: ["192.0.2.180"],
        asn: "AS64632 (Workvine Inc., US)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Professional networking"],
      },
      {
        domain: "mail.workvine.io",
        mx: ["10 mta-07.mail.workvine.io", "10 mta-08.mail.workvine.io"],
        spf: "v=spf1 ip4:198.51.100.101 ip4:198.51.100.102 -all",
        dkim: [{ selector: "wv2026", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAjToJo+KwR6dm0q1l84GXW8b7r7ABfvemBIq4a1liVG7L4cphF0N9uhe4RfEfL4WMGYU8CmOJ9UUh/GWplLnYidDPoYytv26nXuGV7OiXfTSWvpsR0E1sFOz/H0lFpALYZ88n/7kdM112rylNAeh0szXsTHiBWtj9YPfOMGEEVLdg4ZaigY3kgifP58POtBrq5PNq1/iZMaPHytUD4yl4ednlGnpEluHtH/l5BgMguxrl4HH+pK6z9G7thSL/FYNMB9PpAXfDqBfPMuHfzaihGjn/FmfzWqFdXx7SWyRdaDY9WMH/r6LczTdmyaAhqQk8vRturEAm6eOkx7Dsnn1jkwIDAQAB" }],
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Professional networking", "Transactional email"],
      },
      {
        domain: "workvine-careers.com",
        registered: "2026-12-06",
        registrar: "NameSilo, LLC",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.dnsowl.com", "ns2.dnsowl.com", "ns3.dnsowl.com"],
        a: ["203.0.113.230"],
        asn: "AS64596 (Quarrion Hosting LLC, US)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Job search"],
        firstSeen: "2026-12-06",
        cert: {
          issuer: "Let's Encrypt YE1",
          subject: "CN=jobs.workvine-careers.com",
          san: ["jobs.workvine-careers.com", "workvine-careers.com"],
          notBefore: "2026-12-06T19:40:11Z",
          notAfter: "2027-03-06T19:40:10Z",
          ctFirstSeen: "2026-12-06",
        },
      },
      {
        domain: "kelvara.sg",
        registered: "2009-03-17",
        a: ["198.51.100.249"],
        asn: "AS64810 (Merlintide Hosting Pte. Ltd., SG)",
        registrar: "Singnet Pte Ltd",
        registrant: "Kelvara Trading Pte. Ltd.",
        nameServers: ["ns-201.awsdns-25.com", "ns-736.awsdns-28.net", "ns-1180.awsdns-19.org", "ns-1822.awsdns-35.co.uk"],
        mx: ["0 kelvara-sg.mail.protection.outlook.com"],
        spf: "v=spf1 include:spf.protection.outlook.com -all",
        dmarc: "v=DMARC1; p=quarantine; rua=mailto:dmarc@kelvara.sg",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Business"],
      },
    ],
    ips: [
      {
        ip: "203.0.113.230",
        asn: "AS64596 (Quarrion Hosting LLC)",
        country: "United States",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
      {
        ip: "203.0.113.232",
        asn: "AS64597 (Brennholt Rechenzentrum GmbH)",
        country: "Germany",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated", note: "ASN type: hosting. Address in the published server list of 1 commercial VPN service" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
      {
        ip: "192.0.2.60",
        asn: "AS64595 (Tembalink Pte. Ltd.)",
        country: "Singapore",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
    ],
    proxyTz: "SGT (UTC+8)",
    proxyLogs: [
      { spot: "e1", time: "2026-12-08 08:58:20", user: "s.ong@kelvara.sg", host: "KT-LT-0112", clientIp: "10.88.1.112", method: "GET", url: "https://erp.kelvara.sg/fin/positions", status: 200, bytes: 63902, action: "allowed", userAgent: WIN_UA, category: "Business" },
      { spot: "e2", time: "2026-12-08 09:40:52", user: "s.ong@kelvara.sg", host: "KT-LT-0112", clientIp: "10.88.1.112", method: "GET", url: "https://www.workvine.io/messaging/thread/2-MTQ4MjEzX2RtX3Nvbmc/", status: 200, bytes: 118402, action: "allowed", userAgent: WIN_UA, category: "Professional Networking" },
      { spot: "e3", time: "2026-12-08 10:05:12", user: "s.ong@kelvara.sg", host: "KT-LT-0112", clientIp: "10.88.1.112", method: "GET", url: LINK, status: 200, bytes: 8163, referer: "https://www.workvine.io/", action: "allowed", userAgent: WIN_UA, category: "Newly Registered Domains" },
      { spot: "e4", time: "2026-12-08 10:05:13", user: "s.ong@kelvara.sg", host: "KT-LT-0112", clientIp: "10.88.1.112", method: "GET", url: "https://jobs.workvine-careers.com/static/wv.css", status: 200, bytes: 5120, referer: "https://jobs.workvine-careers.com/", action: "allowed", userAgent: WIN_UA, category: "Newly Registered Domains" },
      { spot: "e5", time: "2026-12-08 10:05:58", user: "s.ong@kelvara.sg", host: "KT-LT-0112", clientIp: "10.88.1.112", method: "POST", url: POST, status: 302, bytes: 297, requestBytes: 118, location: FEED, referer: "https://jobs.workvine-careers.com/", action: "allowed", userAgent: WIN_UA, category: "Newly Registered Domains" },
      { spot: "e6", time: "2026-12-08 10:05:59", user: "s.ong@kelvara.sg", host: "KT-LT-0112", clientIp: "10.88.1.112", method: "GET", url: FEED, status: 200, bytes: 231904, action: "allowed", userAgent: WIN_UA, category: "Professional Networking" },
      { spot: "e7", time: "2026-12-08 10:14:36", user: "s.ong@kelvara.sg", host: "KT-LT-0112", clientIp: "10.88.1.112", method: "GET", url: "https://erp.kelvara.sg/fin/fx-exposure", status: 200, bytes: 48217, action: "allowed", userAgent: WIN_UA, category: "Business" },
    ],
    signInLog: {
      source: "Microsoft Entra ID sign-in logs (interactive)",
      tz: "SGT (UTC+8)",
      rows: [
        { spot: "e8", time: "2026-12-08 08:52:10", user: "s.ong@kelvara.sg", app: "OfficeHome", eventType: "Interactive user sign-in", outcome: "Success (MFA: Authenticator app, number matching)", clientIp: "192.0.2.60", userAgent: WIN_UA, sessionId: "4c1e9a07-62d8-4b5f-9e31-0a7d2c58b9f4", asn: "AS64595 (Tembalink Pte. Ltd.)", location: "Singapore, SG" },
        { spot: "e9", time: "2026-12-08 09:30:44", user: "d.nair@kelvara.sg", app: "Microsoft Teams", eventType: "Interactive user sign-in", outcome: "Success (MFA: Authenticator app, number matching)", clientIp: "192.0.2.60", userAgent: WIN_UA, sessionId: "a95f20c3-17be-4d0e-b6a4-3e8d71c0f2a9", asn: "AS64595 (Tembalink Pte. Ltd.)", location: "Singapore, SG" },
        { spot: "e10", time: "2026-12-08 10:12:03", user: "s.ong@kelvara.sg", app: "OfficeHome", eventType: "Interactive user sign-in", outcome: "Interrupted (50074: Strong Authentication is required)", clientIp: "203.0.113.232", userAgent: LNX_UA, sessionId: "e2b7c914-08af-4f6d-a3c5-9d1e6f04b28a", asn: "AS64597 (Brennholt Rechenzentrum GmbH)", location: "Frankfurt am Main, DE" },
        { spot: "e11", time: "2026-12-08 10:12:47", user: "s.ong@kelvara.sg", app: "OfficeHome", eventType: "Interactive user sign-in", outcome: "Failure (500121: Authentication failed during strong authentication request; number not entered)", clientIp: "203.0.113.232", userAgent: LNX_UA, sessionId: "e2b7c914-08af-4f6d-a3c5-9d1e6f04b28a", asn: "AS64597 (Brennholt Rechenzentrum GmbH)", location: "Frankfurt am Main, DE" },
        { spot: "e12", time: "2026-12-08 10:20:15", user: "w.chua@kelvara.sg", app: "Office 365 Exchange Online", eventType: "Interactive user sign-in", outcome: "Success (MFA: Authenticator app, number matching)", clientIp: "192.0.2.60", userAgent: WIN_UA, sessionId: "7d03f6b1-c4a2-4e98-8b57-21f9e0d3a6c5", asn: "AS64595 (Tembalink Pte. Ltd.)", location: "Singapore, SG" },
      ],
    },
    mailboxSearch: {
      tz: "SGT (UTC+8)",
      rows: [
        { spot: "e13", time: "2026-12-08 08:05:12", recipient: "k.rajan@kelvara.sg", sender: "jobs-noreply@workvine.io", subject: "Your job alert: 12 new treasury roles", status: "Delivered", messageId: "<1796688311402.2207.wv-jobs@workvine.io>" },
        { spot: "e14", time: "2026-12-08 09:38:19", recipient: "s.ong@kelvara.sg", sender: "messages-noreply@workvine.io", subject: "Marcus Wee sent you a new message", status: "Delivered", messageId: "<1796693898124.5591.wv-notify@workvine.io>", open: "m2" },
        { spot: "e15", time: "2026-12-08 09:41:02", recipient: "d.nair@kelvara.sg", sender: "messages-noreply@workvine.io", subject: "Marcus Wee sent you a new message", status: "Delivered", messageId: "<1796694061588.5604.wv-notify@workvine.io>" },
        { spot: "e16", time: "2026-12-08 09:44:37", recipient: "w.chua@kelvara.sg", sender: "messages-noreply@workvine.io", subject: "Marcus Wee sent you a new message", status: "Delivered", messageId: "<1796694276930.5617.wv-notify@workvine.io>" },
        { spot: "e17", time: "2026-12-08 10:07:44", recipient: "s.ong@kelvara.sg", sender: "security-noreply@workvine.io", subject: "New sign-in to your Workvine account", status: "Delivered", messageId: "<1796695663317.8840.wv-sec@workvine.io>", open: "m1" },
      ],
      messages: [
        {
          id: "m1",
          from: "Workvine <security-noreply@workvine.io>",
          to: "Serena Ong <s.ong@kelvara.sg>",
          date: "Tue, 8 Dec 2026 02:07:43 +0000 (UTC)",
          subject: "New sign-in to your Workvine account",
          rawHeaders: `Received: from SG2PR04MB9811.apcprd04.prod.outlook.com (2603:1096:4:1d2::9) by
 SEZPR04MB6930.apcprd04.prod.outlook.com with HTTPS; Tue, 8 Dec 2026 02:07:44
 +0000
Received: from SG2PEPF000B66CD.apcprd03.prod.outlook.com (2603:1096:4:1ab::8)
 by SG2PR04MB9811.apcprd04.prod.outlook.com (2603:1096:4:1d2::9) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.10412.21;
 Tue, 8 Dec 2026 02:07:44 +0000
Authentication-Results: spf=pass (sender IP is 198.51.100.101)
 smtp.mailfrom=mail.workvine.io; dkim=pass (signature was verified)
 header.d=mail.workvine.io;dmarc=pass action=none
 header.from=workvine.io;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of mail.workvine.io
 designates 198.51.100.101 as permitted sender)
 receiver=protection.outlook.com; client-ip=198.51.100.101;
 helo=mta-07.mail.workvine.io; pr=C
Received: from mta-07.mail.workvine.io (198.51.100.101) by
 SG2PEPF000B66CD.mail.protection.outlook.com (10.167.240.26) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.10412.21
 via Frontend Transport; Tue, 8 Dec 2026 02:07:44 +0000
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=mail.workvine.io; s=wv2026;
 t=1796695663; h=From:To:Subject:Date:Message-ID:MIME-Version:Content-Type;
 bh=O/jqH+lNMYk6o0WJfpM9Fu5CoQzcCslway4qWaDmths=;
 b=klqfmZJz8Rua4C92SXz9G2eHIXtArOI9jx9VamuqwvN6B8sJz/5I2CIAWlU/ksqGWFkslB
 rYKZjMzHx/DNfjXGZkK0+6kfngALj3pAiF5ye95FEtXO8EQl3BuSDAKZdHVLZwmwIcFsv3
 DelvEEUZttIYLuDUcHCUb8XdZX4215tW3VNrKEfo5eBX6xGJRKuc0hnPGDdI+C3oNwX3ls
 lmteCgCSz4eSdP0PGV95aydJLbf6rwAFuPzjpKz42D8+pFvJnShXqXxO4+LGyViO/1uFQK
 7Bd5Srnsei0HZPChUpONzopGszlQVINrNzgPnYXjBiCEkky/CyrLTPg94ssYcw==
From: Workvine <security-noreply@workvine.io>
To: Serena Ong <s.ong@kelvara.sg>
Subject: New sign-in to your Workvine account
Date: Tue, 8 Dec 2026 02:07:43 +0000 (UTC)
Message-ID: <1796695663317.8840.wv-sec@workvine.io>
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="----=_Part_8840_1196254410.1796695663317"
Return-Path: <s-7hq2mz4kd1xc@mail.workvine.io>
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Exchange-Organization-Network-Message-Id: 3f9c6d21-8a4e-4b07-d2f5-08df54d00bee
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|1800799024|376014|82310400026;
X-Forefront-Antispam-Report:
 CIP:198.51.100.101;CTRY:US;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mta-07.mail.workvine.io;PTR:mta-07.mail.workvine.io;CAT:NONE;SFS:(13230040)(1800799024)(376014)(82310400026);DIR:INB;`,
          body:
            "Hi Serena,\n\nWe noticed a new sign-in to your Workvine account.\n\n" +
            "When: Tuesday, 8 December 2026, 10:07 (UTC+8)\nDevice: Chrome on Linux\nApproximate location: Frankfurt am Main, Germany\nIP address: 203.0.113.232\n\n" +
            "If this was you, you do not need to do anything. If it was not, change your password in Settings > Sign-in and security and sign out of all other sessions.\n\n" +
            "The Workvine Team\nWorkvine Inc., 880 Market Row, San Francisco, CA 94103",
        },
        {
          id: "m2",
          from: "Workvine <messages-noreply@workvine.io>",
          to: "Serena Ong <s.ong@kelvara.sg>",
          date: "Tue, 8 Dec 2026 01:38:18 +0000 (UTC)",
          subject: "Marcus Wee sent you a new message",
          rawHeaders: `Received: from SG2PR04MB9811.apcprd04.prod.outlook.com (2603:1096:4:1d2::9) by
 SEZPR04MB6930.apcprd04.prod.outlook.com with HTTPS; Tue, 8 Dec 2026 01:38:19
 +0000
Received: from SG2PEPF000B66CD.apcprd03.prod.outlook.com (2603:1096:4:1ab::8)
 by SG2PR04MB9811.apcprd04.prod.outlook.com (2603:1096:4:1d2::9) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.10412.21;
 Tue, 8 Dec 2026 01:38:19 +0000
Authentication-Results: spf=pass (sender IP is 198.51.100.101)
 smtp.mailfrom=mail.workvine.io; dkim=pass (signature was verified)
 header.d=mail.workvine.io;dmarc=pass action=none
 header.from=workvine.io;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of mail.workvine.io
 designates 198.51.100.101 as permitted sender)
 receiver=protection.outlook.com; client-ip=198.51.100.101;
 helo=mta-07.mail.workvine.io; pr=C
Received: from mta-07.mail.workvine.io (198.51.100.101) by
 SG2PEPF000B66CD.mail.protection.outlook.com (10.167.240.26) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.10412.21
 via Frontend Transport; Tue, 8 Dec 2026 01:38:19 +0000
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=mail.workvine.io; s=wv2026;
 t=1796693898; h=From:To:Subject:Date:Message-ID:MIME-Version:Content-Type;
 bh=tNRkblsPvAdZL+Cs+fUZh2M14v4k3keuOquRsiJ7Yyo=;
 b=yXe72QXzaYxMTkP7/GCu/NEqURVOoky3BVCwmVytr98+7729RapaQdbV3axCQIL0rD382v
 v0JcyAU9o3wW4YE8sBlgdqTo1HlRu8BRYFy9lyYQMpIcNd0JBy0JT+vqc9T7csDyQcOIfM
 1h0rVKsHc0ruTjkn5VAzG7I/62GeuPNS69jQUzHziLb55LyVPiD0NO7hGt+A2ncOsLwTTb
 m+9LjGdxuCNCoa28MzXkd5XKS8+WSXMfwPVdb/QjE/vnVhqX5yl9HiI++L2hSbOUT9HMR1
 vdheE1GgRWOkt4E3r3QpUXWnFmwpd+80pq7SNx+U+VbYmOr/QP5VBUfelP1cOQ==
From: Workvine <messages-noreply@workvine.io>
To: Serena Ong <s.ong@kelvara.sg>
Subject: Marcus Wee sent you a new message
Date: Tue, 8 Dec 2026 01:38:18 +0000 (UTC)
Message-ID: <1796693898124.5591.wv-notify@workvine.io>
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="----=_Part_5591_1022684317.1796693898124"
Return-Path: <s-2kq7xw3v9mtd@mail.workvine.io>
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Exchange-Organization-Network-Message-Id: 9b41e7c0-2d5f-4a13-71c8-08df54cbefe8
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|1800799024|376014|82310400026;
X-Forefront-Antispam-Report:
 CIP:198.51.100.101;CTRY:US;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mta-07.mail.workvine.io;PTR:mta-07.mail.workvine.io;CAT:NONE;SFS:(13230040)(1800799024)(376014)(82310400026);DIR:INB;`,
          body:
            "Marcus Wee, Partner at Straitsgate Search, sent you a message:\n\n" +
            "\"Hi Serena, I am leading a confidential search for a Group Treasurer at a listed agri-commodities group. Your background looks like a close fit. I have put the full role brief on our portal...\"\n\n" +
            "View message on Workvine\n\nYou are receiving message notifications. Unsubscribe or change notification settings in Settings > Communications.\n" +
            "Workvine Inc., 880 Market Row, San Francisco, CA 94103",
        },
      ],
    },
  },
};
