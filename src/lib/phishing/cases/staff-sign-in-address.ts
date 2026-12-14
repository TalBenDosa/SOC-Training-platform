import type { PhishCase } from "../types";

const HOST = "login.kaurivale-id.nz";
const PAGE = `https://${HOST}/`;
const IDENTIFY = `https://${HOST}/idp/idx/identify`;
const HELP = `https://${HOST}/help/login`;
const IT_HELP = "https://kaurivale.nz/staff/it-help";
const PRIVACY = "https://kaurivale.nz/privacy";
const WIDGET = "https://global.oktacdn.com/okta-signin-widget/7.27.2/js/okta-sign-in.min.js";
const WIN_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";
const KEY =
  "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtFhUlkOaDurcAaMuiziWr40fp0BjpdOyy+5nF4LjpZxNLDH/qojdXua3OfRaOwx/KWk96h3ZfB6wexabKOAt" +
  "7CuETQSjFltZhPK0MYvZG7n45zuqgc/x5YAUikzTmdJcotiR3J1XqtngwLqhQX0w08v7hQdpJ8F6PgxuvaHxU7VJANOOkjYLFULXOWMguJsbR9co4PDCxEoeaA1sldLv" +
  "Zh5P84nrer3tLG5Kng+07id3Y+aqb5a7WGZ2kLq0Qm01gmFg+fTLgqHSbf4g0ifec3/OHzWXxSFUsc1z2c12fLTcwaS70rC3sx1f7V1CGmD6P1Bb5R6sD0pVkrOynrnjwQIDAQAB";
const NS = ["ns-93.awsdns-11.com", "ns-1003.awsdns-61.net", "ns-1410.awsdns-48.org", "ns-1985.awsdns-56.co.uk"];
const CLEAN = [
  { engine: "Arclight" },
  { engine: "Vigilo" },
  { engine: "Northwatch" },
  { engine: "Kestrel" },
  { engine: "Bastion" },
];

export const case_: PhishCase = {
  id: "staff-sign-in-address",
  title: "Staff sign-in page",
  channel: "web",
  level: "expert",
  org: { name: "Kaurivale Growers", sector: "Horticultural export cooperative (kiwifruit and avocados)", country: "New Zealand", size: "about 600 staff", mailPlatform: "Google Workspace with Okta single sign-on", domain: "kaurivale.nz" },
  brief:
    "j.mcalister (Packhouse Planner, Te Puke site, workstation KG-TP-WS-044) reported the page below with the Report button at 08:52 (ticket INC-55210). Her words: " +
    "'The sign-in page this morning had a different address, kaurivale-id.nz. I typed my password and approved the push before I noticed the address.' " +
    "Decide, mark what supports your decision and choose the response.",
  artifact: {
    kind: "web",
    url: PAGE,
    urlSpot: "s1",
    secure: true,
    tabTitle: "Kaurivale Growers - Sign In",
    favicon: "K",
    theme: { page: "#eef3ee", text: "#1f2a22", font: "sans" },
    arrivedFrom:
      "Reported from the user's own browser at 08:52. The analysis browser opened the same address at 09:05; the page below is that replay.",
    body: [
      { t: "logo", spot: "s2", brand: "Kaurivale Growers", color: "#2f6b3a", sub: "Staff sign-in" },
      { t: "h", inl: [{ t: "spot", spot: "s3", text: "Sign in" }] },
      { t: "p", inl: [{ t: "spot", spot: "s4", text: "From Tuesday 8 December staff sign in here. Your username, password and push approval stay the same." }] },
      {
        t: "form", spot: "s5", action: IDENTIFY, submit: "Sign in",
        fields: [
          { label: "Username", type: "email", spot: "s6" },
          { label: "Password", type: "password", spot: "s7" },
        ],
      },
      { t: "p", inl: [{ t: "spot", spot: "s8", text: "Keep me signed in" }] },
      { t: "small", inl: [
        { t: "link", spot: "s9", text: "Need help signing in?", href: HELP }, " | ",
        { t: "link", spot: "s10", text: "IT Service Desk", href: IT_HELP },
      ] },
      { t: "hr" },
      { t: "small", inl: [{ t: "spot", spot: "s11", text: "Kaurivale Growers Cooperative Limited, Te Puke. Authorised staff only." }] },
      { t: "small", inl: [{ t: "link", spot: "s12", text: "Privacy", href: PRIVACY }] },
    ],
    source: `<!-- ${PAGE} (excerpt, as saved by the analysis browser at 09:05) -->
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Kaurivale Growers - Sign In</title>
<link rel="icon" href="https://${HOST}/favicon.ico">
<link rel="stylesheet" href="https://global.oktacdn.com/okta-signin-widget/7.27.2/css/okta-sign-in.min.css">
<script src="${WIDGET}"></script>
</head>
<body>
<div id="okta-login-container"></div>
<script type="text/javascript">
  var config = OktaUtil.getSignInWidgetConfig();
  config.baseUrl = "https://${HOST}";
  config.logo = "https://${HOST}/fs/bco/1/fs07k2q9Lm4Rw8Zt5d7";
  config.i18n = { en: { "primaryauth.title": "Sign in" } };
  // the widget sends each step with fetch() as JSON to /idp/idx/introspect, /idp/idx/identify, /idp/idx/challenge
  var oktaSignIn = new OktaSignIn(config);
  oktaSignIn.renderEl({ el: "#okta-login-container" }, OktaUtil.completeLogin, function (error) { console.log(error); });
</script>
<footer>Kaurivale Growers Cooperative Limited, Te Puke. Authorised staff only. <a href="${PRIVACY}">Privacy</a></footer>
</body>
</html>`,
  },
  tools: {
    people: [
      { user: "j.mcalister", role: "Packhouse planner, Te Puke site (reported the page)" },
      { user: "a.ngata", role: "Identity and access team (IT)" },
      { user: "t.harland", role: "Packhouse supervisor" },
      { user: "r.devlin", role: "Export logistics coordinator" },
    ],
    urls: [
      {
        url: PAGE,
        finalUrl: PAGE,
        finalTitle: "Kaurivale Growers - Sign In",
        httpRequests: [
          { method: "GET", url: PAGE, status: 200, note: "text/html, 61,204 bytes; Server: nginx; x-okta-request-id: aZ2b7kVq4cR9mT1xW8pL3nYhQ" },
          { method: "GET", url: WIDGET, status: 200, note: "application/javascript, 1.2 MB" },
          { method: "POST", url: `https://${HOST}/idp/idx/introspect`, status: 200, note: "application/ion+json, 3.1 KB, sent by the page script" },
          { method: "GET", url: `https://${HOST}/fs/bco/1/fs07k2q9Lm4Rw8Zt5d7`, status: 200, note: "image/png, 14 KB" },
        ],
        formAction: IDENTIFY,
        screenshotNote:
          "A pale green page with a 'Kaurivale Growers' logo and the line 'Staff sign-in'. Username and password boxes, 'Keep me signed in', 'Sign in' button, links 'Need help signing in?' and 'IT Service Desk'. " +
          "All requests go to login.kaurivale-id.nz and global.oktacdn.com.",
      },
      {
        url: IDENTIFY,
        finalUrl: IDENTIFY,
        finalTitle: "405 Method Not Allowed",
        httpRequests: [{ method: "GET", url: IDENTIFY, status: 405, note: "Allow: POST; application/json, 124 bytes" }],
        screenshotNote: "A JSON error for a GET on an endpoint that takes only POST.",
      },
      {
        url: HELP,
        finalUrl: HELP,
        finalTitle: "Kaurivale Growers - Help",
        httpRequests: [{ method: "GET", url: HELP, status: 200, note: "text/html, 22 KB" }],
        screenshotNote: "A help page on login.kaurivale-id.nz: 'Forgot your password? Call the IT Service Desk on extension 4400 or use the self-service reset with your push approval.'",
      },
      {
        url: IT_HELP,
        finalUrl: IT_HELP,
        finalTitle: "IT help | Kaurivale Growers",
        httpRequests: [{ method: "GET", url: IT_HELP, status: 200, note: "text/html, 37 KB; served from 198.51.100.100" }],
        screenshotNote:
          "A page on the cooperative's public website with the IT Service Desk hours and extension 4400, and a notice dated 4 December: 'Staff sign-in moves to login.kaurivale-id.nz on Tuesday 8 December.'",
      },
      {
        url: PRIVACY,
        finalUrl: PRIVACY,
        finalTitle: "Privacy | Kaurivale Growers",
        httpRequests: [{ method: "GET", url: PRIVACY, status: 200, note: "text/html, 41 KB" }],
        screenshotNote: "The cooperative's privacy statement on kaurivale.nz.",
      },
    ],
    domains: [
      {
        domain: "kaurivale-id.nz",
        registered: "2026-12-01",
        registrar: "MarkMonitor Inc.",
        registrant: "Kaurivale Growers Cooperative Limited",
        nameServers: NS,
        spf: "v=spf1 -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@kaurivale.nz",
        lastSeen: "2026-12-08", reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel", note: "Registered 2026-12-01" },
          { engine: "Bastion" },
        ],
        categories: ["Business", "Newly Registered Domains"],
        firstSeen: "2026-12-02",
      },
      {
        domain: "kaurivale.nz",
        registered: "2011-07-19",
        registrar: "MarkMonitor Inc.",
        registrant: "Kaurivale Growers Cooperative Limited",
        nameServers: NS,
        mx: ["1 smtp.google.com"],
        spf: "v=spf1 include:_spf.google.com -all",
        dmarc: "v=DMARC1; p=quarantine; rua=mailto:dmarc@kaurivale.nz",
        a: ["198.51.100.100"],
        asn: "AS64601 (Harakeke Webworks Ltd, NZ)",
        firstSeen: "2011-07-22", lastSeen: "2026-12-08", reputation: CLEAN,
        categories: ["Agriculture", "Business"],
        dkim: [{ selector: "google", record: `v=DKIM1; k=rsa; p=${KEY}` }],
      },
      {
        domain: "login.kaurivale-id.nz",
        cname: ["login.kaurivale-id.nz. CNAME kaurivale.customdomains.okta.com. (the A below is the answer through the CNAME)"],
        a: ["198.51.100.214"],
        asn: "AS16509 (Amazon.com, Inc., US)",
        firstSeen: "2026-12-02",
        lastSeen: "2026-12-08",
        categories: ["Business", "Newly Registered Domains"],
        cert: {
          issuer: "Let's Encrypt YR1",
          subject: "CN=login.kaurivale-id.nz",
          san: ["login.kaurivale-id.nz"],
          notBefore: "2026-12-02T03:18:44Z",
          notAfter: "2027-03-02T03:18:43Z",
          ctFirstSeen: "2026-12-02",
        },
        reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
      },
    ],
    ips: [
      {
        ip: "192.0.2.62",
        asn: "AS64599 (Southfern Broadband Ltd)",
        country: "New Zealand",
        category: "Broadband", sharedDomains: 0, reputation: CLEAN,
      },
      {
        ip: "192.0.2.64",
        asn: "AS64599 (Southfern Broadband Ltd)",
        country: "New Zealand",
        category: "Broadband", sharedDomains: 0, reputation: CLEAN,
      },
      {
        ip: "198.51.100.214",
        asn: "AS16509 (Amazon.com, Inc.)",
        country: "United States",
        category: "Cloud hosting", sharedDomains: 1, reputation: CLEAN,
      },
      {
        ip: "198.51.100.100",
        asn: "AS64601 (Harakeke Webworks Ltd)",
        country: "New Zealand",
        category: "Hosting", sharedDomains: 1, reputation: CLEAN,
      },
    ],
    proxyTz: "NZDT (UTC+13)",
    proxyLogs: [
      { time: "2026-12-08 07:31:02", user: "t.harland@kaurivale.nz", host: "KG-TP-WS-017", clientIp: "10.64.1.17", method: "GET", url: PAGE, status: 200, bytes: 61498, action: "allowed", userAgent: WIN_UA, category: "Newly Registered Domains" },
      { time: "2026-12-08 08:46:58", user: "j.mcalister@kaurivale.nz", host: "KG-TP-WS-044", clientIp: "10.64.1.44", method: "GET", url: "https://intranet.kaurivale.nz/", status: 200, bytes: 48113, action: "allowed", userAgent: WIN_UA, category: "Business" },
      { spot: "e1", time: "2026-12-08 08:47:05", user: "j.mcalister@kaurivale.nz", host: "KG-TP-WS-044", clientIp: "10.64.1.44", method: "GET", url: PAGE, status: 200, bytes: 61469, referer: "https://intranet.kaurivale.nz/", action: "allowed", userAgent: WIN_UA, category: "Newly Registered Domains" },
      { time: "2026-12-08 08:47:06", user: "j.mcalister@kaurivale.nz", host: "KG-TP-WS-044", clientIp: "10.64.1.44", method: "GET", url: WIDGET, status: 200, bytes: 1203447, action: "allowed", userAgent: WIN_UA, category: "Content Delivery Networks" },
      { time: "2026-12-08 08:47:07", user: "j.mcalister@kaurivale.nz", host: "KG-TP-WS-044", clientIp: "10.64.1.44", method: "POST", url: `https://${HOST}/idp/idx/introspect`, status: 200, bytes: 3164, requestBytes: 187, action: "allowed", userAgent: WIN_UA, category: "Newly Registered Domains" },
      { spot: "e2", time: "2026-12-08 08:47:21", user: "j.mcalister@kaurivale.nz", host: "KG-TP-WS-044", clientIp: "10.64.1.44", method: "POST", url: IDENTIFY, status: 200, bytes: 4810, requestBytes: 412, action: "allowed", userAgent: WIN_UA, category: "Newly Registered Domains" },
      { time: "2026-12-08 08:47:24", user: "j.mcalister@kaurivale.nz", host: "KG-TP-WS-044", clientIp: "10.64.1.44", method: "POST", url: `https://${HOST}/idp/idx/challenge`, status: 200, bytes: 3977, requestBytes: 96, action: "allowed", userAgent: WIN_UA, category: "Newly Registered Domains" },
      { time: "2026-12-08 08:47:28", user: "j.mcalister@kaurivale.nz", host: "KG-TP-WS-044", clientIp: "10.64.1.44", method: "POST", url: `https://${HOST}/idp/idx/authenticators/poll`, status: 200, bytes: 2214, requestBytes: 88, action: "allowed", userAgent: WIN_UA, category: "Newly Registered Domains" },
      { time: "2026-12-08 08:47:30", user: "j.mcalister@kaurivale.nz", host: "KG-TP-WS-044", clientIp: "10.64.1.44", method: "GET", url: `https://${HOST}/app/UserHome`, status: 200, bytes: 88305, action: "allowed", userAgent: WIN_UA, category: "Newly Registered Domains" },
    ],
    signInLog: {
      source: "Okta System Log (tenant kaurivale)",
      tz: "NZDT (UTC+13)",
      rows: [
        { time: "2026-12-08 07:31:19", user: "t.harland@kaurivale.nz", app: "Okta Verify", eventType: "user.authentication.auth_via_mfa (Okta Verify push)", outcome: "SUCCESS", clientIp: "192.0.2.62", userAgent: WIN_UA, sessionId: "102Fq3Lw8Yt2Np6RvXqP3KFJg", asn: "AS64599 (Southfern Broadband Ltd)", location: "Te Puke, NZ" },
        { time: "2026-12-08 07:58:44", user: "r.devlin@kaurivale.nz", app: "Okta Verify", eventType: "user.authentication.auth_via_mfa (Okta Verify push)", outcome: "SUCCESS", clientIp: "192.0.2.64", userAgent: WIN_UA, sessionId: "102Hd9Mx4Kc7Sb1QzRZxjw1M7", asn: "AS64599 (Southfern Broadband Ltd)", location: "Hastings, NZ" },
        { spot: "e4", time: "2026-12-08 08:47:22", user: "j.mcalister@kaurivale.nz", app: "-", eventType: "user.session.start", outcome: "SUCCESS", clientIp: "192.0.2.62", userAgent: WIN_UA, sessionId: "102Kv7Wm3Qa9Tz4PeUoKheyld", asn: "AS64599 (Southfern Broadband Ltd)", location: "Te Puke, NZ" },
        { spot: "e3", time: "2026-12-08 08:47:29", user: "j.mcalister@kaurivale.nz", app: "Okta Verify", eventType: "user.authentication.auth_via_mfa (Okta Verify push)", outcome: "SUCCESS", clientIp: "192.0.2.62", userAgent: WIN_UA, sessionId: "102Kv7Wm3Qa9Tz4PeUoKheyld", asn: "AS64599 (Southfern Broadband Ltd)", location: "Te Puke, NZ" },
        { time: "2026-12-08 08:47:36", user: "j.mcalister@kaurivale.nz", app: "Google Workspace", eventType: "user.authentication.sso", outcome: "SUCCESS", clientIp: "192.0.2.62", userAgent: WIN_UA, sessionId: "102Kv7Wm3Qa9Tz4PeUoKheyld", asn: "AS64599 (Southfern Broadband Ltd)", location: "Te Puke, NZ" },
        { time: "2026-12-08 08:58:12", user: "j.mcalister@kaurivale.nz", app: "Packhouse Planning (SAML)", eventType: "user.authentication.sso", outcome: "SUCCESS", clientIp: "192.0.2.62", userAgent: WIN_UA, sessionId: "102Kv7Wm3Qa9Tz4PeUoKheyld", asn: "AS64599 (Southfern Broadband Ltd)", location: "Te Puke, NZ" },
      ],
    },
    mailboxSearch: {
      tz: "NZDT (UTC+13)",
      rows: [
        { spot: "e6", time: "2026-12-04 09:15:09", recipient: "j.mcalister@kaurivale.nz", sender: "it-servicedesk@kaurivale.nz", subject: "Staff sign-in moves to login.kaurivale-id.nz on Tuesday 8 December", status: "Delivered", messageId: "<CAH7pQx3Lr9vK2mW8tZ5nB4cY6dF1gJ0sE7aU3iO9pXqR2wT5vN@mail.gmail.com>", open: "m1" },
        { time: "2026-12-04 09:15:09", recipient: "t.harland@kaurivale.nz", sender: "it-servicedesk@kaurivale.nz", subject: "Staff sign-in moves to login.kaurivale-id.nz on Tuesday 8 December", status: "Delivered", messageId: "<CAH7pQx3Lr9vK2mW8tZ5nB4cY6dF1gJ0sE7aU3iO9pXqR2wT5vN@mail.gmail.com>" },
        { time: "2026-12-04 09:15:09", recipient: "r.devlin@kaurivale.nz", sender: "it-servicedesk@kaurivale.nz", subject: "Staff sign-in moves to login.kaurivale-id.nz on Tuesday 8 December", status: "Delivered", messageId: "<CAH7pQx3Lr9vK2mW8tZ5nB4cY6dF1gJ0sE7aU3iO9pXqR2wT5vN@mail.gmail.com>" },
        { spot: "e7", time: "2026-12-07 16:30:04", recipient: "j.mcalister@kaurivale.nz", sender: "it-servicedesk@kaurivale.nz", subject: "Reminder: new sign-in address from tomorrow morning", status: "Delivered", messageId: "<CAH7pQx0Bn5tM8eR2wK7yV3aL9sD4fG6hJ1qP0zX8cU5iT2oE3w@mail.gmail.com>" },
      ],
      messages: [
        {
          id: "m1",
          from: "Kaurivale IT Service Desk <it-servicedesk@kaurivale.nz>",
          to: "All staff <all-staff@kaurivale.nz>",
          date: "Fri, 4 Dec 2026 09:15:08 +1300",
          subject: "Staff sign-in moves to login.kaurivale-id.nz on Tuesday 8 December",
          rawHeaders: `Delivered-To: j.mcalister@kaurivale.nz
Received: by 2002:a05:7208:3184:b0:a1:5c2e:9d07 with SMTP id k4csp712093rbf;
        Thu, 3 Dec 2026 12:15:09 -0800 (PST)
X-Received: by 2002:a17:90a:c88:b0:2fe:91d3:6a14 with SMTP id 98e67ed59e1d1-30a8c41b2c7mr2214871a91.12.1796328909113;
        Thu, 03 Dec 2026 12:15:09 -0800 (PST)
Return-Path: <all-staff+bncBDK7RZ3MXQFBBG4T2YMQMGQE5NV3JSA@kaurivale.nz>
Received: from mail-sor-f69.google.com (mail-sor-f69.google.com. [209.85.220.69])
        by mx.google.com with SMTPS id 98e67ed59e1d1-30a8b9f2d14sor1182736a91.9.2026.12.03.12.15.08
        for <j.mcalister@kaurivale.nz>
        (Google Transport Security);
        Thu, 03 Dec 2026 12:15:09 -0800 (PST)
Received-SPF: pass (google.com: domain of all-staff+bncBDK7RZ3MXQFBBG4T2YMQMGQE5NV3JSA@kaurivale.nz designates 209.85.220.69 as permitted sender) client-ip=209.85.220.69;
Authentication-Results: mx.google.com;
       dkim=pass header.i=@kaurivale.nz header.s=google header.b=0dM2ewwO;
       spf=pass (google.com: domain of all-staff+bncBDK7RZ3MXQFBBG4T2YMQMGQE5NV3JSA@kaurivale.nz designates 209.85.220.69 as permitted sender) smtp.mailfrom=all-staff+bncBDK7RZ3MXQFBBG4T2YMQMGQE5NV3JSA@kaurivale.nz;
       dmarc=pass (p=QUARANTINE sp=QUARANTINE dis=NONE) header.from=kaurivale.nz
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;
        d=kaurivale.nz; s=google; t=1796328908; x=1796933708;
        h=to:subject:message-id:date:from:mime-version:from:to:cc:subject
         :date:message-id:reply-to;
        bh=xevI37sC2MSrwwsYnKE9aDpPCIb+s2nYSC4QJjQaFBk=;
        b=0dM2ewwOFRDQaSwblO2HLm5ACQx7VZIXvUc63sn9kN7pL+DY08A//5/OFoyFPXyGqEesKe
         DoC7JNKgZMNbxNRQk0PucQddBtsChgYxIGkL8dn59KKIgtfqKPxAVbSdQZcLosWEd+RCdK
         PdNGDZ8r0xY76i2bsDzqNQgdp/YtzKKowhcQiPhjgTQmHsRcm+ytK+S6O+5/TVi2Fws17X
         /113hKzwYL1v51s3cDEIDvPOxR0BGZDjPeKMeH594QLTZWrZfuX209PrYOFJ273rApgThx
         IdieQtYlRtBhdCZDmTGp4Cu4JeX+sYVwKncgHy21oeka9deApCnn4PsAlqnLog==
MIME-Version: 1.0
From: Kaurivale IT Service Desk <it-servicedesk@kaurivale.nz>
Date: Fri, 4 Dec 2026 09:15:08 +1300
Message-ID: <CAH7pQx3Lr9vK2mW8tZ5nB4cY6dF1gJ0sE7aU3iO9pXqR2wT5vN@mail.gmail.com>
Subject: Staff sign-in moves to login.kaurivale-id.nz on Tuesday 8 December
To: All staff <all-staff@kaurivale.nz>
X-Original-Sender: it-servicedesk@kaurivale.nz
X-Original-Authentication-Results: mx.google.com;
       dkim=pass header.i=@kaurivale.nz header.s=google;
       spf=pass (google.com: domain of it-servicedesk@kaurivale.nz designates 209.85.220.41 as permitted sender) smtp.mailfrom=it-servicedesk@kaurivale.nz;
       dmarc=pass (p=QUARANTINE sp=QUARANTINE dis=NONE) header.from=kaurivale.nz
Precedence: list
Mailing-list: list all-staff@kaurivale.nz; contact all-staff+owners@kaurivale.nz
List-ID: <all-staff.kaurivale.nz>
X-Spam-Checked-In-Group: all-staff@kaurivale.nz
X-Google-Group-Id: 508214379936
List-Post: <https://groups.google.com/a/kaurivale.nz/group/all-staff/post>, <mailto:all-staff@kaurivale.nz>
List-Help: <https://support.google.com/a/kaurivale.nz/bin/topic.py?topic=25838>, <mailto:all-staff+help@kaurivale.nz>
List-Archive: <https://groups.google.com/a/kaurivale.nz/group/all-staff/>
List-Unsubscribe: <mailto:googlegroups-manage+508214379936+unsubscribe@googlegroups.com>,
 <https://groups.google.com/a/kaurivale.nz/group/all-staff/subscribe>
Content-Type: multipart/alternative; boundary="000000000000a41c7e0618d2b5f3"`,
          body:
            "Kia ora koutou,\n\nFrom Tuesday 8 December you will sign in to staff apps at https://login.kaurivale-id.nz instead of the old address. " +
            "The 'Staff apps' tile on the intranet already points there from Monday night. The page looks the same as before, and your username, password and push approval do not change.\n\n" +
            "Why a new address? Our public website on kaurivale.nz is run by an outside web agency. Keeping sign-in on its own domain keeps your sign-in cookies away from the website.\n\n" +
            "If a page at any other address asks for your password, do not type it and report it with the Report button.\n\n" +
            "Change reference CHG0041187. Questions: IT Service Desk, extension 4400.\n\nNgā mihi,\nKaurivale IT Service Desk",
        },
      ],
    },
    businessRecords: [
      {
        spot: "e8",
        system: "IT service management (change record)",
        title: "CHG0041187 Staff sign-in on a separate identity domain",
        fields: [
          { k: "Requested by", v: "Identity and Access team (a.ngata)" },
          { k: "Approved", v: "Change Advisory Board, 2026-11-26" },
          { k: "Reason", v: "Sign-in cookies separated from the public website on kaurivale.nz, which an outside web agency runs" },
          { k: "Step 1", v: "Register kaurivale-id.nz through the cooperative's MarkMonitor account (done 2026-12-01 14:02)" },
          { k: "Step 2", v: "Route 53 hosted zone kaurivale-id.nz on the reusable delegation set of kaurivale.nz" },
          { k: "Step 3", v: "CNAME login.kaurivale-id.nz to kaurivale.customdomains.okta.com; TXT _oktaverification.login; certificate managed by the identity provider (issued 2026-12-02)" },
          { k: "Step 4", v: "Intranet 'Staff apps' tile and browser bookmarks policy changed to https://login.kaurivale-id.nz/ (2026-12-07 22:40)" },
          { k: "Step 5", v: "Staff announcement 2026-12-04, reminder 2026-12-07" },
          { k: "Status", v: "Implemented 2026-12-07 22:41 NZDT" },
        ],
      },
      {
        spot: "e9",
        system: "Amazon Route 53 (hosted zone export, 2026-12-08 09:10 NZDT)",
        title: "Hosted zone kaurivale-id.nz",
        fields: [
          { k: "kaurivale-id.nz. NS", v: NS.join(", ") },
          { k: "kaurivale-id.nz. TXT", v: "\"v=spf1 -all\"" },
          { k: "_dmarc.kaurivale-id.nz. TXT", v: "\"v=DMARC1; p=reject; rua=mailto:dmarc@kaurivale.nz\"" },
          { k: "login.kaurivale-id.nz. CNAME (TTL 300)", v: "kaurivale.customdomains.okta.com." },
          { k: "_oktaverification.login.kaurivale-id.nz. TXT", v: "\"5c0e9a2d71b84f36a8d1e7c4b2f0963a\"" },
          { k: "Delegation set", v: "N2KX7RW4Q9LMV3 (also used by kaurivale.nz)" },
        ],
      },
      {
        spot: "e10",
        system: "Identity provider admin console (Customizations > Domains)",
        title: "Custom URL domain login.kaurivale-id.nz",
        fields: [
          { k: "Status", v: "Verified; in use as the sign-in domain since 2026-12-07 22:38 NZDT" },
          { k: "Certificate", v: "Managed by the identity provider; issued 2026-12-02; renews automatically" },
          { k: "Added by", v: "a.ngata@kaurivale.nz, 2026-12-01 14:31" },
          { k: "Default domain", v: "kaurivale.okta.com (kept for administrators)" },
        ],
      },
    ],
  },
};
