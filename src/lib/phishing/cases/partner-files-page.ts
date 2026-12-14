import type { PhishCase } from "../types";

const TOKEN = "Hk7vQ2mR9xLw4TzP";
const INV = "c8Fq3Zp1Wd6Ns0Yb";
const PAGE = `https://share.boxlane.net/s/${TOKEN}?inv=${INV}`;
const OTP_REQ = "https://api.boxlane.net/guest/v1/otp/request";
const OTP_VERIFY = "https://api.boxlane.net/guest/v1/otp/verify";
const FILES = `https://share.boxlane.net/s/${TOKEN}/files`;
const PDF1 = `https://dl.boxlane.net/s/${TOKEN}/0001/Interim_audit_findings_2026.pdf?dl=1`;
const PDF2 = `https://dl.boxlane.net/s/${TOKEN}/0002/Open_requests_list_2026-12-08.pdf?dl=1`;
const HELP = "https://www.boxlane.net/help/guest-access";
const PRIVACY = "https://www.boxlane.net/legal/privacy";
const ABUSE = `https://www.boxlane.net/abuse/report?share=${TOKEN}`;
const JS = "https://share.boxlane.net/static/guest.4f1c9.js";
const CSS = "https://share.boxlane.net/static/guest.7d21c.css";
const U = "i.carvalhal@marsaleira.pt";
const CFO = "r.queimado@marsaleira.pt";
const WS = "MC-WS-021";
const WS_IP = "10.31.4.21";
const EDGE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0";
const OFFICE = { clientIp: "203.0.113.212", asn: "AS64761 (Mondegal Fibra S.A.)", location: "Matosinhos, PT" };
const SIGNIN = "Login success (login_type google_password)";
const SUBJ_M1 = "Interim audit 2026: findings and open requests";
const SUBJ_INV = "Leonor Brásio shared \"Marsaleira interim audit 2026\" with you";
const ID_M1 = "<afa1276edfcd990e00822d4f674d93be@esterlim.pt>";
const ID_INV = `<inv.${INV}.1796720533@mail.boxlane.net>`;
const BX_KEY = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsob502dTuSvX95jsXmvqFXwhqYb33hSoaEWQJCtunjxzA30cTfoX/uoURmSauZ1r+BuTw8cCRy9SyjJWQ6GtODDgP7dsKbou2sUbdMI8wdgsdZxd+7vKcMEEJ4rvKJ2WBRfXmmRdCw+K80fI6qYZzLKHuK1hTY81+lYYvKBgZry9/vAuxDbKXFVDGrc/G38CJMWgynCzMUdi/nwVvA6WKhlJWlZ7mCTPLmvLDIOQO5aHmoalLQwfenewVuLp6OxUHjza+lgSz89oqfURbtGvlcV4NRPYgzfz6lODyTWJ9j3Spn7w5GLOdbqYMb4bMKiczwksO4czV4yzqM3bugJhDQIDAQAB";
const VH_KEY = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA4cdsxDOtFCVex9nCB/8mFWDMFZ1SeS8vgELBUOo8vY+UHAXrQvZy86LEWB8v7LHQGYKRC6XTUC27gpTGYrM041USOJbWuEfsupCuqyDlBR/jkKWwiPV1dMGXc4xO0Cal8I+m58mu8GZ1qnpwli2JZxNRH730FRqfWwqo2G79rtYZG8giy7mRqUCMOgcUhD6eR7covrEO6PRdeJ7eIZNY+or8ntv47JWH5akFGJwg0fEA1BcGgO7iDLWVcSwF6SKOZg7qK3Mn6vIETn7KWwi5WiJgA3pIXiExgs5cLsQfy11FnmpB3Fdl8clh5s/LdbNvarH5PxBnoTEKQ59T4ygf6wIDAQAB";
const SHA_1 = "8e0b020da85d308c165e5964f6b76bef720f61f1af5a84f6fe13a29d5ac3666a";
const SHA_2 = "28787f326971ccdaa922ce8f6a84cbc58061e11175d9111997d5330af1c1805d";
const CLEAN = [
  { engine: "Arclight" },
  { engine: "Vigilo" },
  { engine: "Northwatch" },
  { engine: "Kestrel" },
  { engine: "Bastion" },
];
const BX_CERT = {
  issuer: "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
  subject: "CN=*.boxlane.net, O=Boxlane Inc., C=US",
  san: ["*.boxlane.net", "boxlane.net"],
  notBefore: "2026-08-26",
  notAfter: "2027-03-13",
  ctFirstSeen: "2026-08-26",
};

export const case_: PhishCase = {
  id: "partner-files-page",
  title: "Shared folder page",
  channel: "web",
  level: "expert",
  org: { name: "Marsaleira Conservas", sector: "Canned fish producer (sardines, mackerel and tuna)", country: "Portugal", size: "about 260 staff", mailPlatform: "Google Workspace", domain: "marsaleira.pt" },
  brief:
    "i.carvalhal (Financial Controller, workstation MC-WS-021) reported the page below with the Report button in her browser at 09:47 (ticket INC-30418). Her words: " +
    "'A Boxlane mail this morning said Leonor from Esterlim had shared a folder with me. The page already had my email address in it and asked me to get a code, so I asked for the code, typed it in and downloaded the two PDFs. " +
    "Afterwards I was not sure the page was what it said. Is it real, and do I need to do anything?' " +
    "Decide, mark what supports your decision and choose the response.",
  artifact: {
    kind: "web",
    url: PAGE,
    urlSpot: "s1",
    secure: true,
    tabTitle: "Shared with you | Boxlane",
    favicon: "B",
    faviconBrand: "boxlane",
    theme: { page: "#f7f9fb", text: "#0f172a", font: "sans" },
    arrivedFrom:
      "Reported from the user's own browser at 09:47. The analysis browser opened the same link from her Boxlane mail at 10:05; the page below is that replay.",
    body: [
      { t: "brandmark", spot: "s2", brand: "boxlane", size: 26 },
      { t: "h", inl: [{ t: "spot", spot: "s3", text: "View the files shared with you" }] },
      { t: "p", inl: [
        { t: "spot", spot: "s4", text: "Leonor Brásio (l.brasio@esterlim.pt) at Esterlim & Associados, SROC, Lda." },
        " shared the folder ",
        { t: "spot", spot: "s5", text: "\"Marsaleira interim audit 2026\" (2 files)", bold: true },
        " with you.",
      ] },
      { t: "p", inl: [{ t: "spot", spot: "s6", text: "To open it, confirm your email address. We will send a one-time code to this address. You do not need a Boxlane account or a password." }] },
      {
        t: "form", spot: "s7", action: OTP_REQ, submit: "Send code", submitColor: "#0369A1",
        fields: [{ label: "Email", type: "email", value: U, spot: "s8" }],
      },
      { t: "small", inl: [{ t: "spot", spot: "s9", text: "The code is valid for 10 minutes." }] },
      { t: "small", inl: [{ t: "spot", spot: "s10", text: "This invitation expires on 7 January 2027." }] },
      { t: "hr" },
      { t: "footerlinks", links: [
        { spot: "s11", text: "Help", href: HELP },
        { spot: "s12", text: "Privacy", href: PRIVACY },
        { spot: "s13", text: "Report abuse", href: ABUSE },
      ] },
      { t: "small", inl: [{ t: "spot", spot: "s14", text: "© 2026 Boxlane Inc." }] },
    ],
    source: `<!-- ${PAGE} (excerpt, as saved by the analysis browser at 10:05) -->
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Shared with you | Boxlane</title>
<link rel="icon" href="https://share.boxlane.net/static/favicon-32.png">
<link rel="stylesheet" href="${CSS}">
<script src="${JS}" defer></script>
</head>
<body class="bx-guest">
<main class="bx-card">
  <img src="https://share.boxlane.net/static/boxlane-mark.svg" alt="Boxlane">
  <h1>View the files shared with you</h1>
  <p>Leonor Br&aacute;sio (l.brasio@esterlim.pt) at Esterlim &amp; Associados, SROC, Lda. shared the folder <b>"Marsaleira interim audit 2026" (2 files)</b> with you.</p>
  <p>To open it, confirm your email address. We will send a one-time code to this address. You do not need a Boxlane account or a password.</p>
  <form id="guest-otp" method="post" action="${OTP_REQ}">
    <label for="email">Email</label>
    <input type="email" id="email" name="email" value="${U}" readonly>
    <input type="hidden" name="share" value="${TOKEN}">
    <input type="hidden" name="inv" value="${INV}">
    <input type="hidden" name="csrf" value="23496f7af0f3f9c0">
    <button type="submit" class="bx-btn-primary">Send code</button>
  </form>
  <p class="bx-small">The code is valid for 10 minutes.</p>
  <p class="bx-small">This invitation expires on 7 January 2027.</p>
</main>
<script>
  // guest.4f1c9.js: sends #guest-otp with fetch(form.action, { method: "POST", body: new URLSearchParams(new FormData(form)), credentials: "include" }),
  // then replaces the form with a 6-digit code box that is sent the same way to ${OTP_VERIFY}
</script>
<footer><a href="/help/guest-access">Help</a> <a href="${PRIVACY}">Privacy</a> <a href="${ABUSE}">Report abuse</a> &copy; 2026 Boxlane Inc.</footer>
</body>
</html>`,
  },
  tools: {
    // Wave O (R9 playtest): the staff directory, reporter first.
    people: [
      { user: "i.carvalhal", role: "Financial controller (reported the page)" },
      { user: "r.queimado", role: "Chief financial officer" },
      { user: "l.brasio", role: "Audit manager at Esterlim & Associados, our external auditor (outside our directory)" },
    ],
    urls: [
      {
        url: PAGE,
        finalUrl: PAGE,
        finalTitle: "Shared with you | Boxlane",
        httpRequests: [
          { method: "GET", url: PAGE, status: 200, note: "text/html, 18,734 bytes; Server: BoxlaneEdge; x-bx-service: share-guest; x-bx-request-id: c9262c8284e84ef8cf5921eb; set-cookie: bx_gs=(value); Secure; HttpOnly; SameSite=Lax" },
          { method: "GET", url: CSS, status: 200, note: "text/css, 9.8 KB" },
          { method: "GET", url: JS, status: 200, note: "application/javascript, 60.4 KB" },
          { method: "GET", url: "https://share.boxlane.net/static/boxlane-mark.svg", status: 200, note: "image/svg+xml, 1.1 KB" },
        ],
        formAction: OTP_REQ,
        screenshotNote:
          "A light grey page with the blue Boxlane mark and a white card: 'View the files shared with you', the line naming Leonor Brásio (l.brasio@esterlim.pt) at Esterlim & Associados, SROC, Lda. and the folder 'Marsaleira interim audit 2026' (2 files), " +
          "an Email box holding i.carvalhal@marsaleira.pt (read-only, the value is in the HTML as served) and a blue 'Send code' button, left unpressed. Form fields: email, share, inv, csrf. Hosts requested: share.boxlane.net (4 requests).",
      },
      {
        url: OTP_REQ,
        finalUrl: OTP_REQ,
        finalTitle: "405 Method Not Allowed",
        httpRequests: [{ method: "GET", url: OTP_REQ, status: 405, note: "Allow: POST; application/json, 58 bytes; Server: BoxlaneEdge; x-bx-service: guest-auth" }],
        screenshotNote: "A JSON body {\"error\":\"method_not_allowed\"} for a GET on an endpoint that takes POST.",
      },
      {
        url: HELP,
        finalUrl: HELP,
        finalTitle: "Opening a folder someone shared with you | Boxlane Help",
        httpRequests: [{ method: "GET", url: HELP, status: 200, note: "text/html, 33 KB; Server: BoxlaneEdge" }],
        screenshotNote:
          "A Boxlane help article on www.boxlane.net: 'When someone shares a folder with an email address that has no Boxlane account, Boxlane sends an invitation from no-reply@mail.boxlane.net that names the person who shared it. " +
          "The share page shows the address the invitation was sent to. Select Send code and enter the 6-digit code we email to that address within 10 minutes. The guest session lasts 7 days in that browser.'",
      },
      {
        url: PRIVACY,
        finalUrl: PRIVACY,
        finalTitle: "Privacy Policy | Boxlane",
        httpRequests: [{ method: "GET", url: PRIVACY, status: 200, note: "text/html, 71 KB" }],
        screenshotNote: "Boxlane's privacy policy on www.boxlane.net, effective 1 June 2026.",
      },
      {
        url: ABUSE,
        finalUrl: ABUSE,
        finalTitle: "Report a share | Boxlane",
        httpRequests: [{ method: "GET", url: ABUSE, status: 200, note: "text/html, 21 KB" }],
        screenshotNote: `Boxlane's abuse report form for shares, with the share id ${TOKEN} filled in.`,
      },
    ],
    domains: [
      {
        domain: "boxlane.net",
        registered: "2012-02-21",
        registrar: "MarkMonitor Inc.",
        registrant: "Boxlane Inc.",
        nameServers: ["ns-310.awsdns-38.com", "ns-1544.awsdns-01.co.uk"],
        a: ["192.0.2.70"],
        asn: "AS64544 (Boxlane Inc.)",
        firstSeen: "2012-02-24", lastSeen: "2026-12-08", reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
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
        domain: "share.boxlane.net",
        a: ["192.0.2.70"],
        asn: "AS64544 (Boxlane Inc.)",
        firstSeen: "2012-02-24", lastSeen: "2026-12-08", reputation: CLEAN,
        categories: ["File sharing"],
        cert: BX_CERT,
      },
      {
        domain: "api.boxlane.net",
        a: ["192.0.2.70"],
        asn: "AS64544 (Boxlane Inc.)",
        firstSeen: "2012-02-24", lastSeen: "2026-12-08", reputation: CLEAN,
        categories: ["File sharing"],
        cert: BX_CERT,
      },
      {
        domain: "mail.boxlane.net",
        spf: "v=spf1 ip4:192.0.2.182 ip4:192.0.2.183 -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc-rua@boxlane.net",
        dkim: [{ selector: "bx2026", record: `v=DKIM1; k=rsa; p=${BX_KEY}` }],
        firstSeen: "2012-02-24", lastSeen: "2026-12-08", reputation: CLEAN,
        categories: ["File sharing", "Email (transactional)"],
      },
      {
        domain: "esterlim.pt",
        registered: "2011-04-12",
        registrant: "Esterlim & Associados, SROC, Lda.",
        nameServers: ["ns1.calhandra-host.pt", "ns2.calhandra-host.pt"],
        mx: ["10 mail.esterlim.pt"],
        spf: "v=spf1 ip4:198.51.100.186 -all",
        dmarc: "v=DMARC1; p=quarantine; rua=mailto:dmarc@esterlim.pt",
        dkim: [{ selector: "mail2026", record: `v=DKIM1; k=rsa; p=${VH_KEY}` }],
        a: ["198.51.100.187"],
        asn: "AS64760 (Calhandra Hosting, Lda., PT)",
        lastSeen: "2026-12-08", reputation: CLEAN,
        categories: ["Business", "Accounting and auditing"],
        firstSeen: "2011-05-02",
      },
    ],
    ips: [
      { ip: "192.0.2.70", asn: "AS64544 (Boxlane Inc.)", country: "United States", rdns: "edge-70.boxlane.net", category: "Business network", sharedDomains: 1, reputation: CLEAN },
      { ip: "192.0.2.183", asn: "AS64544 (Boxlane Inc.)", country: "United States", rdns: "mta-out-03.mail.boxlane.net", category: "Email (transactional)", sharedDomains: 0, reputation: CLEAN },
      { ip: "198.51.100.186", asn: "AS64760 (Calhandra Hosting, Lda.)", country: "Portugal", rdns: "mail.esterlim.pt", category: "Hosting", sharedDomains: 0, reputation: CLEAN },
      { ip: "203.0.113.212", asn: "AS64761 (Mondegal Fibra S.A.)", country: "Portugal", category: "Broadband", sharedDomains: 0, reputation: CLEAN },
    ],
    proxyTz: "WET (UTC+0)",
    proxyLogs: [
      { spot: "e1", time: "2026-12-08 09:31:02", user: U, host: WS, clientIp: WS_IP, method: "GET", url: PAGE, status: 200, bytes: 19011, referer: "https://mail.google.com/", action: "allowed", userAgent: EDGE, category: "File Sharing" },
      { spot: "e2", time: "2026-12-08 09:31:03", user: U, host: WS, clientIp: WS_IP, method: "GET", url: JS, status: 200, bytes: 61852, referer: PAGE, action: "allowed", userAgent: EDGE, category: "File Sharing" },
      { spot: "e3", time: "2026-12-08 09:31:38", user: U, host: WS, clientIp: WS_IP, method: "POST", url: OTP_REQ, status: 200, bytes: 212, requestBytes: 96, referer: "https://share.boxlane.net/", action: "allowed", userAgent: EDGE, category: "File Sharing" },
      { spot: "e4", time: "2026-12-08 09:32:19", user: U, host: WS, clientIp: WS_IP, method: "POST", url: OTP_VERIFY, status: 200, bytes: 486, requestBytes: 71, referer: "https://share.boxlane.net/", action: "allowed", userAgent: EDGE, category: "File Sharing" },
      { spot: "e5", time: "2026-12-08 09:32:20", user: U, host: WS, clientIp: WS_IP, method: "GET", url: FILES, status: 200, bytes: 24118, referer: PAGE, action: "allowed", userAgent: EDGE, category: "File Sharing" },
      { spot: "e6", time: "2026-12-08 09:33:04", user: U, host: WS, clientIp: WS_IP, method: "GET", url: PDF1, status: 200, bytes: 486212, referer: "https://share.boxlane.net/", action: "allowed", userAgent: EDGE, category: "File Sharing" },
      { spot: "e7", time: "2026-12-08 09:33:41", user: U, host: WS, clientIp: WS_IP, method: "GET", url: PDF2, status: 200, bytes: 211309, referer: "https://share.boxlane.net/", action: "allowed", userAgent: EDGE, category: "File Sharing" },
    ],
    signInLog: {
      source: "Google Workspace audit and investigation, user log events (login), marsaleira.pt, 2026-12-07 to 2026-12-08 10:00",
      tz: "WET (UTC+0)",
      rows: [
        { spot: "e8", time: "2026-12-07 08:01:47", user: U, app: "Google Workspace (accounts.google.com)", eventType: SIGNIN, outcome: "Success; 2-Step Verification: passkey", ...OFFICE, userAgent: EDGE, details: "Device: MC-WS-021 (company-owned, endpoint verification)" },
        { spot: "e9", time: "2026-12-08 07:58:22", user: U, app: "Google Workspace (accounts.google.com)", eventType: SIGNIN, outcome: "Success; 2-Step Verification: passkey", ...OFFICE, userAgent: EDGE, details: "Device: MC-WS-021 (company-owned, endpoint verification)" },
        { spot: "e10", time: "2026-12-08 08:14:05", user: CFO, app: "Google Workspace (accounts.google.com)", eventType: SIGNIN, outcome: "Success; 2-Step Verification: passkey", ...OFFICE, userAgent: EDGE, details: "Device: MC-WS-004 (company-owned, endpoint verification)" },
      ],
    },
    endpointEvents: {
      source: "EDR device timeline, MC-WS-021 (repeat connections of one process to one address are folded into their first row)",
      tz: "WET (UTC+0)",
      rows: [
        { spot: "e11", time: "2026-12-08 09:33:05", host: WS, user: "i.carvalhal", kind: "file", action: "FileCreated", process: "msedge.exe", path: "C:\\Users\\i.carvalhal\\Downloads\\Interim_audit_findings_2026.pdf", sha256: SHA_1 },
        { spot: "e12", time: "2026-12-08 09:33:42", host: WS, user: "i.carvalhal", kind: "file", action: "FileCreated", process: "msedge.exe", path: "C:\\Users\\i.carvalhal\\Downloads\\Open_requests_list_2026-12-08.pdf", sha256: SHA_2 },
      ],
    },
    mailboxSearch: {
      tz: "WET (UTC+0)",
      rows: [
        { spot: "e13", time: "2026-12-03 14:12:31", recipient: U, sender: "l.brasio@esterlim.pt", subject: SUBJ_M1, status: "Delivered (Inbox)", messageId: ID_M1, open: "m1" },
        { spot: "e14", time: "2026-12-03 14:12:31", recipient: CFO, sender: "l.brasio@esterlim.pt", subject: SUBJ_M1, status: "Delivered (Inbox)", messageId: ID_M1 },
        { spot: "e15", time: "2026-12-08 09:02:15", recipient: U, sender: "no-reply@mail.boxlane.net", subject: SUBJ_INV, status: "Delivered (Inbox)", messageId: ID_INV, open: "m2" },
        { spot: "e16", time: "2026-12-08 09:02:16", recipient: CFO, sender: "no-reply@mail.boxlane.net", subject: SUBJ_INV, status: "Delivered (Inbox)", messageId: "<inv.R2mW8xVc5Tq1Lb7J.1796720534@mail.boxlane.net>" },
        { spot: "e17", time: "2026-12-08 09:31:40", recipient: U, sender: "no-reply@mail.boxlane.net", subject: "Your Boxlane verification code", status: "Delivered (Inbox)", messageId: `<otp.${INV}.1796722298@mail.boxlane.net>` },
      ],
      messages: [
        {
          id: "m1",
          from: "Leonor Brásio <l.brasio@esterlim.pt>",
          to: "i.carvalhal@marsaleira.pt; cc r.queimado@marsaleira.pt",
          date: "Thu, 3 Dec 2026 14:12:28 +0000",
          subject: SUBJ_M1,
          rawHeaders: `Delivered-To: i.carvalhal@marsaleira.pt
Received: by 2002:a05:7208:4b17:b0:a4:2c9e:71d3 with SMTP id q7csp1176203rbk;
        Thu, 3 Dec 2026 06:12:31 -0800 (PST)
X-Received: by 2002:a05:6000:1f8c:b0:43a:d1e4:9b07 with SMTP id ffacd0b85a97d-43ae2c51f04mr6612087f8f.27.1796307151027;
        Thu, 03 Dec 2026 06:12:31 -0800 (PST)
ARC-Seal: i=1; a=rsa-sha256; t=1796307150; cv=none;
        d=google.com; s=arc-20240605;
        b=PSDye+jkuhBJS51ulU2RRr6ZCub+ZqsTi+R1IoTVaTZW9rlNw6qWkIMu
	 sNPOlA72mn33kWfZUoomBaaefD4pm8Mw9/szFi3j+eRSHz8wwOi+mhFPBX68NBmj/DhFVu
	 nyizuuqLbaxzs69U2XB3H6vWaeVVtXdApgQtsxcdcMeFtZ049LoXjZUXrVPlaVq8Jm0eI3
	 0+j3CIZNsY8rEGRVJOIw3k5HTgPsryBpr61BQ6Agt/PFV9GnD600MpGNSETDqO+fDuxIDc
	 vWNefaUnCFUimscEQlcVO3PM9u79ZdRxK4JObenHzCcn9W6o2XROAcZxU2P1l8Qyb9vExR
	 6uyZqQ==
ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=google.com; s=arc-20240605;
        h=content-transfer-encoding:user-agent:message-id:subject:cc:to:from
         :date:mime-version:dkim-signature;
        bh=PxE+tL6Km/FVPgi7VVUs710Z2je0Nxm87+SCo+siCyo=;
        fh=bf08MhPtRM7JPzp3UWCb7OXFy7YAc9KNZ+1HFy017Rk=;
        b=4cOIjhsaS9zlBqlzkiN5u0MDtzlDlho5/b10rcRsZJ6TEf6Z9ipD2sVh
	 BLn6b3ZbRUXRtW9r4lXJeH0VhDH6Hsagx9I2behoqZLsi44ALYd2aFi9epZ2NtLNUyi11j
	 fHxbM3dZpMRWdsNckpEkXWocDhW6A8y6O09Wh7lcmtFlHOnkidmmQtX/G92xAgr8y4K4vT
	 jbDP9wrkQyiHiEbjYIELDo/05agwYD4COBSPTmaOTtbv7Q83k6VTrlhsi2WKvEFZ68goJV
	 mzzfKcZpcff4qvKZW1uhSFbIImDh7bqaiiHxLEeMCp7qL2yqvBBQ+736Z1Bl9S3gSLhEDQ
	 1/xoMg==
ARC-Authentication-Results: i=1; mx.google.com;
       dkim=pass header.i=@esterlim.pt header.s=mail2026 header.b=2E2Tzpt4;
       spf=pass (google.com: domain of l.brasio@esterlim.pt designates 198.51.100.186 as permitted sender) smtp.mailfrom=l.brasio@esterlim.pt;
       dmarc=pass (p=QUARANTINE sp=QUARANTINE dis=NONE) header.from=esterlim.pt
Return-Path: <l.brasio@esterlim.pt>
Received: from mail.esterlim.pt (mail.esterlim.pt. [198.51.100.186])
        by mx.google.com with ESMTPS id ffacd0b85a97d-43ae1b9e7a2si2904115f8f.171.2026.12.03.06.12.30
        for <i.carvalhal@marsaleira.pt>
        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);
        Thu, 03 Dec 2026 06:12:30 -0800 (PST)
Received-SPF: pass (google.com: domain of l.brasio@esterlim.pt designates 198.51.100.186 as permitted sender) client-ip=198.51.100.186;
Authentication-Results: mx.google.com;
       dkim=pass header.i=@esterlim.pt header.s=mail2026 header.b=2E2Tzpt4;
       spf=pass (google.com: domain of l.brasio@esterlim.pt designates 198.51.100.186 as permitted sender) smtp.mailfrom=l.brasio@esterlim.pt;
       dmarc=pass (p=QUARANTINE sp=QUARANTINE dis=NONE) header.from=esterlim.pt
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=esterlim.pt;
	s=mail2026; t=1796307148;
	bh=PxE+tL6Km/FVPgi7VVUs710Z2je0Nxm87+SCo+siCyo=;
	h=Date:From:To:Cc:Subject:From;
	b=2E2Tzpt432XixN/CM5RFgDFSE+yy956sJO3K0uEtPE+6YdWPt0CtDciP
	 TN3RvUJqb2dQ2khKHMw+NEDjS22lgTladj5MNRbdMBO55MC5QcS7GVvnhwBZx61IBoxKvB
	 ANjrisTmZNDbkU3QSOuvTYx5hrwI8DDKAqm1NIvuiQwnkvc5TOCZmgF4/qaA0UfDa1sAjG
	 993dlB+Qb77GSHylIyC4GRGfzqzo0WmAdFlRwsMkqVFDoUG4g+pA9KFki3akk9Ip/5aY15
	 9wUoSnygwTQMGDUkLBCkiVn/D9SgnsyRBroQ+yyjr7mDEtkT/C9yzt5A8BbPXfFS4ugb5s
	 1fPSbw==
Received: from webmail.esterlim.pt (localhost [127.0.0.1])
	(Authenticated sender: l.brasio)
	by mail.esterlim.pt (Postfix) with ESMTPSA id 3B9F21A04C;
	Thu,  3 Dec 2026 14:12:28 +0000 (WET)
MIME-Version: 1.0
Date: Thu, 03 Dec 2026 14:12:28 +0000
From: =?UTF-8?Q?Leonor_Br=C3=A1sio?= <l.brasio@esterlim.pt>
To: i.carvalhal@marsaleira.pt
Cc: r.queimado@marsaleira.pt
Subject: ${SUBJ_M1}
Message-ID: ${ID_M1}
X-Sender: l.brasio@esterlim.pt
User-Agent: Roundcube Webmail/1.6.11
Content-Type: text/plain; charset=UTF-8;
 format=flowed
Content-Transfer-Encoding: 8bit`,
          body:
            "Dear Inês,\n\n" +
            "Thank you for all the material during the interim fieldwork. Our interim findings and the list of open requests for the year-end audit will be ready early next week.\n\n" +
            "As in the engagement letter, we will not send them as attachments. We will share them in our Boxlane folder \"Marsaleira interim audit 2026\": you and Rui will each get an invitation from Boxlane (no-reply@mail.boxlane.net) with my name on it. " +
            "Boxlane asks guests to confirm their email address with a one-time code the first time they open a share; you do not need a Boxlane account.\n\n" +
            "Could you upload the open items to the same folder by 18 December?\n\n" +
            "Best regards,\nLeonor\n\n" +
            "Leonor Brásio | Audit Manager | Esterlim & Associados, SROC, Lda. | Porto",
        },
        {
          id: "m2",
          from: "Leonor Brásio via Boxlane <no-reply@mail.boxlane.net>",
          to: "i.carvalhal@marsaleira.pt",
          date: "Tue, 8 Dec 2026 09:02:13 +0000",
          subject: SUBJ_INV,
          rawHeaders: `Delivered-To: i.carvalhal@marsaleira.pt
Received: by 2002:a05:7208:4b17:b0:a4:2c9e:71d3 with SMTP id q7csp1904226rbk;
        Tue, 8 Dec 2026 01:02:15 -0800 (PST)
X-Received: by 2002:a05:6000:18a3:b0:43b:5e07:c2f1 with SMTP id ffacd0b85a97d-43b61d0a7e2mr4419036f8f.18.1796720535412;
        Tue, 08 Dec 2026 01:02:15 -0800 (PST)
ARC-Seal: i=1; a=rsa-sha256; t=1796720534; cv=none;
        d=google.com; s=arc-20240605;
        b=dAqBNDKcWKP/T/vmLYFAlUvr+pGn7USWkPd6Gnd4vqSqAN8N33ZhEjgE
	 gXIZQRJhuSDW0Lk4P16FoT2T+9FiDpVxh8nJmSUMeuKFXtY+nM84fNYIMlCseQ9gK3l5Od
	 CzvhDKJGJ2LJ2AAz88kWVRKC8KD+HuHcViFWc199fqlmVgecrkSOLdl6U64DzqiykEKaDo
	 NLe1ibRLN+9bpuLPn1pmFQu6NqSqYgoP3ffeaKJzl6hW2bU8pDv1DAH4B/uzAaBjHdRT3J
	 YZiUcdFg6epRHBfIVjLWj/00tsGtc93DkzSkpPHb6E03wlAOF3asZ/xbOwU7pwesL4vyuk
	 Ym6edQ==
ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=google.com; s=arc-20240605;
        h=content-transfer-encoding:auto-submitted:message-id:subject:to:reply-to
         :from:date:mime-version:dkim-signature;
        bh=Mvn4kg24VdoD/R/uXoR0g7JaNdHI2jBF4Hstf+0cBDY=;
        fh=iS0pDk1nFV2vrvbTQa+VT30ziOihgFBk1rCAB+zNJVE=;
        b=axI4whJYRq0j8xasCGQgCeQWizLjhtMJE+Y+BrFcrk91w/BcXrCA78FK
	 sbZ2qGnT6wUolZVb5YhbDRBd0KhchBW9tKGJZCCdEt/qFoc8X3Xk6vJ1LyH6sN/wMrrgaQ
	 jIGBIrEkuLCcJhs3Tdn8wm3TP+X9eDSyuSISlO0K5jXst3iqrsnlk1sUoeFi7or6ZVuN/q
	 c7Hg6t2Gkn7ozHRPgZyEiFdsF1kaxzmV4ev0TXYoc19mXpvIyb2RzCoVuZqb7Mn1T2BCZA
	 rgeqrndrNCVzMOvUiyjPw5ksb6vja8n15P3cOiiYScgl9gVvuq5aRtTAGK3NtA6QeD+NuU
	 LQWC0g==
ARC-Authentication-Results: i=1; mx.google.com;
       dkim=pass header.i=@mail.boxlane.net header.s=bx2026 header.b=bmZmtiQQ;
       spf=pass (google.com: domain of bounce+inv.${INV.toLowerCase()}@mail.boxlane.net designates 192.0.2.183 as permitted sender) smtp.mailfrom="bounce+inv.${INV.toLowerCase()}@mail.boxlane.net";
       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=mail.boxlane.net
Return-Path: <bounce+inv.${INV.toLowerCase()}@mail.boxlane.net>
Received: from mta-out-03.mail.boxlane.net (mta-out-03.mail.boxlane.net. [192.0.2.183])
        by mx.google.com with ESMTPS id ffacd0b85a97d-43b60e7c118si2287114f8f.402.2026.12.08.01.02.14
        for <i.carvalhal@marsaleira.pt>
        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);
        Tue, 08 Dec 2026 01:02:14 -0800 (PST)
Received-SPF: pass (google.com: domain of bounce+inv.${INV.toLowerCase()}@mail.boxlane.net designates 192.0.2.183 as permitted sender) client-ip=192.0.2.183;
Authentication-Results: mx.google.com;
       dkim=pass header.i=@mail.boxlane.net header.s=bx2026 header.b=bmZmtiQQ;
       spf=pass (google.com: domain of bounce+inv.${INV.toLowerCase()}@mail.boxlane.net designates 192.0.2.183 as permitted sender) smtp.mailfrom="bounce+inv.${INV.toLowerCase()}@mail.boxlane.net";
       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=mail.boxlane.net
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=mail.boxlane.net;
	s=bx2026; t=1796720533;
	h=from:reply-to:to:subject:date:message-id:auto-submitted:mime-version:content-type;
	bh=Mvn4kg24VdoD/R/uXoR0g7JaNdHI2jBF4Hstf+0cBDY=;
	b=bmZmtiQQZ1ZbStdVGstRzXFaX3sDfOUkax2PF6maywWxYNrd7r5XZXc4
	 xLMY6SD3WyQ9UF0TWx5EBjL4vBc7qO1X4eKw2QGogwLKmyaWOBop8CcEzK3oNZQj2gmtSU
	 QESQpHUNS910JIZ0C+pEj8Q8xyXISVN4CVV8lF89Aayeb+wlQhgtrprPXq1hah31jKUacf
	 9JEVDylKu06N95D3ASgSsoOm49zwvuHBLsvbr0kYWglkrEbzEFki7tRYga6mY7AuUD2Me3
	 iR0EW61tb1SOXYhcSZNOMQG7Lj7eX0vnUt+h78xd5FmYd70WzpMjfBDyY+L5VhQbE/MJOY
	 CC71YQ==
Received: from notify-worker-17.int.boxlane.net (notify-worker-17.int.boxlane.net [10.12.40.17])
	by mta-out-03.mail.boxlane.net (Postfix) with ESMTP id 8C1E2410A7
	for <i.carvalhal@marsaleira.pt>; Tue,  8 Dec 2026 09:02:13 +0000 (UTC)
MIME-Version: 1.0
Date: Tue, 08 Dec 2026 09:02:13 +0000
From: =?UTF-8?Q?Leonor_Br=C3=A1sio_via_Boxlane?= <no-reply@mail.boxlane.net>
Reply-To: =?UTF-8?Q?Leonor_Br=C3=A1sio?= <l.brasio@esterlim.pt>
To: i.carvalhal@marsaleira.pt
Subject: =?UTF-8?Q?Leonor_Br=C3=A1sio_shared_=22Marsaleira_interim_audit_2026=22_with_you?=
Message-ID: ${ID_INV}
Auto-Submitted: auto-generated
X-Boxlane-Notification: share.invite.guest
Content-Type: multipart/alternative; boundary="bx-5f2c8e1a0d7b4c93"`,
          body:
            "Leonor Brásio (l.brasio@esterlim.pt) shared a folder with you.\n\n" +
            "Marsaleira interim audit 2026\n2 files\n\n" +
            "Message from Leonor: \"Inês, Rui: the interim findings and the open requests list, as I wrote on Thursday. Leonor\"\n\n" +
            `Open folder: ${PAGE}\n\n` +
            "This invitation was sent to i.carvalhal@marsaleira.pt and expires on 7 January 2027. To open the folder you confirm this address with a one-time code.\n\n" +
            "Boxlane Inc. | Help: https://www.boxlane.net/help/guest-access | Privacy: https://www.boxlane.net/legal/privacy",
        },
      ],
    },
    businessRecords: [
      {
        spot: "e18",
        system: "Contract register",
        title: "Engagement letter: statutory audit, financial year 2026 (Esterlim & Associados, SROC, Lda.)",
        fields: [
          { k: "Signed", v: "2026-09-15 by r.queimado (CFO) and the engagement partner of Esterlim & Associados, SROC, Lda." },
          { k: "Statutory auditor since", v: "Financial year 2020 (appointed by the general meeting)" },
          { k: "Scope", v: "Statutory audit of Marsaleira Conservas, S.A., financial year 2026; interim fieldwork 23 November to 4 December 2026; final fieldwork from 18 January 2027" },
          { k: "Auditor contacts", v: "Leonor Brásio (Audit Manager), l.brasio@esterlim.pt" },
          { k: "Client contacts", v: "i.carvalhal (Financial Controller); r.queimado (CFO)" },
          { k: "Clause 7.2, document exchange", v: "Working papers, findings and request lists through the auditor's Boxlane workspace, shared with the named client contacts; correspondence by email" },
        ],
      },
      {
        spot: "e19",
        system: "EDR file page (MC-WS-021)",
        title: "Interim_audit_findings_2026.pdf",
        fields: [
          { k: "SHA-256", v: SHA_1 },
          { k: "Size", v: "486,212 bytes" },
          { k: "Path", v: "C:\\Users\\i.carvalhal\\Downloads\\Interim_audit_findings_2026.pdf" },
          { k: "File header", v: "%PDF-1.7; 14 pages; not encrypted" },
          { k: "Document properties", v: "Title 'Marsaleira Conservas, S.A.: interim audit findings 2026'; Author 'Leonor Brásio'; created 2026-12-07 16:48" },
          { k: "PDF keywords (pdfid)", v: "/JS 0, /JavaScript 0, /AA 0, /OpenAction 0, /Launch 0, /EmbeddedFile 0, /AcroForm 0, /URI 0" },
          { k: "Prevalence", v: "1 device in the organisation; first seen 2026-12-08 09:33:05" },
          { k: "Opened by", v: "msedge.exe (PDF viewer), 2026-12-08 09:33:09" },
        ],
      },
      {
        spot: "e20",
        system: "EDR file page (MC-WS-021)",
        title: "Open_requests_list_2026-12-08.pdf",
        fields: [
          { k: "SHA-256", v: SHA_2 },
          { k: "Size", v: "211,309 bytes" },
          { k: "Path", v: "C:\\Users\\i.carvalhal\\Downloads\\Open_requests_list_2026-12-08.pdf" },
          { k: "File header", v: "%PDF-1.7; 4 pages; not encrypted" },
          { k: "Document properties", v: "Title 'Open requests, year-end audit 2026'; Author 'Leonor Brásio'; created 2026-12-08 08:41" },
          { k: "PDF keywords (pdfid)", v: "/JS 0, /JavaScript 0, /AA 0, /OpenAction 0, /Launch 0, /EmbeddedFile 0, /AcroForm 0, /URI 0" },
          { k: "Prevalence", v: "1 device in the organisation; first seen 2026-12-08 09:33:42" },
          { k: "Opened by", v: "msedge.exe (PDF viewer), 2026-12-08 09:33:46" },
        ],
      },
    ],
  },
};
