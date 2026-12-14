import type { PhishCase } from "../types";

const CLIENT = "5b1e8f3c-2d47-4a9e-b6c1-0f83d2a7e914";
const REQ = "8c4f2a91-7d3e-4b60-a5e8-1f9c03b7d264";
const PAGE = `https://sts.osmarby.se/adfs/oauth2/authorize/?client_id=${CLIENT}&response_type=code&response_mode=form_post&redirect_uri=https%3A%2F%2Frota.osmarby.se%2Fsignin-oidc&scope=openid%20profile&login_hint=e.sjoberg%40osmarby.se&client-request-id=${REQ}`;
// The sign-in form posts back to the same address on the same host (AD FS forms sign-in).
const ACTION = PAGE;
const AFTER = `https://sts.osmarby.se/adfs/oauth2/authorize/?client_id=${CLIENT}&response_type=code&response_mode=form_post&redirect_uri=https%3A%2F%2Frota.osmarby.se%2Fsignin-oidc&scope=openid%20profile&client-request-id=${REQ}`;
const ROTA = "https://rota.osmarby.se/schema/norra/2026-12";
const SIGNIN_OIDC = "https://rota.osmarby.se/signin-oidc";
const RESET = "https://www.osmarby.se/ict/losenord";
const PRIVACY = "https://www.osmarby.se/personuppgifter";
const OWA = "https://mail.osmarby.se/";
const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0";

export const case_: PhishCase = {
  id: "staff-portal-login",
  title: "Staff portal page",
  channel: "web",
  level: "beginner",
  org: { name: "Ösmarby kommun", sector: "Municipality", country: "Sweden", size: "about 5,500 staff", mailPlatform: "Exchange Server 2019 on premises behind a Postfix and rspamd gateway", domain: "osmarby.se" },
  brief:
    "e.sjoberg (Home Care Nurse) asked the ICT service desk at 09:22 whether the staff portal page linked in this morning's rota email is ours. " +
    "Her words: 'The rota link opened a sign-in page I have never seen for the rota, with my address already filled in, and it wanted my password. I typed it and the rota opened. Was that right?' " +
    "The page she opened on WS-HC-033 was captured in the analysis browser. Review it, decide what happened, mark what supports your decision and choose the response.",
  artifact: {
    kind: "web",
    url: PAGE,
    urlSpot: "s1",
    secure: true,
    tabTitle: "Sign in | Ösmarby Staff Portal",
    favicon: "Ö",
    theme: { page: "#eef4f3", text: "#1f2937", font: "sans" },
    arrivedFrom:
      "Check Point gateway GW-OSM-01 log: URL Filtering blade, rule 'Staff web access', action Accept: e.sjoberg on WS-HC-033 (10.42.16.33) opened this page at 09:14, " +
      "after a link in the municipal web mail (Outlook on the web). The gateway's rows for the host are under Proxy logs.",
    body: [
      { t: "logo", spot: "s2", brand: "Ösmarby", color: "#1d4e89", sub: "Staff Portal" },
      { t: "p", inl: [{ t: "spot", spot: "s14", text: "Sign in with your Ösmarby account", bold: true }] },
      { t: "banner", spot: "s3", tone: "info", text: "From 7 December the rota opens with your Ösmarby account. Sign in with the password you use on the staff computers." },
      { t: "h", inl: [{ t: "spot", spot: "s4", text: "Sign in" }] },
      { t: "p", inl: [{ t: "spot", spot: "s5", text: "Sign in to continue to Rota." }] },
      {
        t: "form", spot: "s7", action: ACTION, submit: "Sign in", submitColor: "#1d4e89",
        fields: [
          { label: "Email address", type: "email", value: "e.sjoberg@osmarby.se", spot: "s8" },
          { label: "Password", type: "password", spot: "s9" },
        ],
      },
      { t: "p", inl: [{ t: "link", spot: "s10", text: "Forgot your password?", href: RESET }] },
      { t: "small", inl: [{ t: "spot", spot: "s11", text: "For help, contact the ICT Service Desk on ext. 4100." }] },
      { t: "hr" },
      { t: "small", inl: [
        { t: "spot", spot: "s12", text: "© 2025 Ösmarby kommun" },
        " ",
        { t: "link", spot: "s13", text: "Privacy", href: PRIVACY },
      ] },
    ],
    source: `<!DOCTYPE html>
<html lang="sv" dir="ltr">
<head>
<meta http-equiv="X-UA-Compatible" content="IE=edge">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta http-equiv="content-type" content="text/html;charset=UTF-8">
<title>Sign in | Ösmarby Staff Portal</title>
<link rel="stylesheet" type="text/css" href="/adfs/portal/css/style.css?id=6B1F0E2A9C3D47A58E1B20F4C7D9A3E6">
<link rel="icon" href="/adfs/portal/illustration/favicon.ico">
</head>
<body dir="ltr" class="body">
<div id="fullPage">
  <div id="contentWrapper">
    <div id="content">
      <div id="header"><img class="logoImage" src="/adfs/portal/logo/logo.png?id=0C3E7F51A2B94D68" alt="Ösmarby Staff Portal"></div>
      <div id="workArea">
        <div id="authArea" class="groupMargin">
          <div id="loginArea">
            <div id="loginMessage" class="groupMargin">Sign in with your Ösmarby account</div>
            <div id="notice" class="groupMargin">From 7 December the rota opens with your Ösmarby account. Sign in with the password you use on the staff computers.</div>
            <form method="post" id="loginForm" autocomplete="off" novalidate="novalidate" onKeyPress="if (event &amp;&amp; event.keyCode == 13) Login.submitLoginRequest();" action="/adfs/oauth2/authorize/?client_id=${CLIENT}&amp;response_type=code&amp;response_mode=form_post&amp;redirect_uri=https%3A%2F%2Frota.osmarby.se%2Fsignin-oidc&amp;scope=openid%20profile&amp;login_hint=e.sjoberg%40osmarby.se&amp;client-request-id=${REQ}">
              <div id="error" class="fieldMargin error smallText"><span id="errorText" for=""></span></div>
              <div id="formsAuthenticationArea">
                <div id="userNameArea">
                  <label id="userNameInputLabel" for="userNameInput" class="hidden">Email address</label>
                  <input id="userNameInput" name="UserName" type="email" value="e.sjoberg@osmarby.se" tabindex="1" class="text fullWidth" spellcheck="false" placeholder="someone@osmarby.se" autocomplete="off">
                </div>
                <div id="passwordArea">
                  <label id="passwordInputLabel" for="passwordInput" class="hidden">Password</label>
                  <input id="passwordInput" name="Password" type="password" tabindex="2" class="text fullWidth" placeholder="Password" autocomplete="off">
                </div>
                <div id="submissionArea" class="submitMargin">
                  <span id="submitButton" class="submit" tabindex="4" role="button" onKeyPress="if (event &amp;&amp; event.keyCode == 32) Login.submitLoginRequest();" onclick="return Login.submitLoginRequest();">Sign in</span>
                </div>
              </div>
              <input id="optionForms" type="hidden" name="AuthMethod" value="FormsAuthentication">
            </form>
            <div id="introduction" class="groupMargin"><a href="https://www.osmarby.se/ict/losenord">Forgot your password?</a></div>
            <div class="smallText">For help, contact the ICT Service Desk on ext. 4100.</div>
          </div>
        </div>
      </div>
      <div id="footerPlaceholder"></div>
    </div>
    <div id="footer"><div id="footerLinks" class="floatReverse"><span id="copyright">&#169; 2025 Ösmarby kommun</span> <a href="https://www.osmarby.se/personuppgifter">Privacy</a></div></div>
  </div>
</div>
<script type="text/javascript" src="/adfs/portal/script/onload.js?id=91D2C4B07A3E45F8"></script>
</body>
</html>`,
  },
  tools: {
    people: [
      { user: "e.sjoberg", role: "Home care nurse, Norra district (asked the ICT service desk)" },
      { user: "h.wikstrom", role: "Home care assistant, Norra district" },
      { user: "a.lindgren", role: "ICT systems engineer (identity and sign-in)" },
    ],
    urls: [
      {
        url: PAGE,
        finalUrl: PAGE,
        finalTitle: "Sign in | Ösmarby Staff Portal",
        httpRequests: [
          { method: "GET", url: PAGE, status: 200, note: "text/html, 15 KB; TLS certificate for sts.osmarby.se issued to Ösmarby kommun" },
          { method: "GET", url: "https://sts.osmarby.se/adfs/portal/css/style.css?id=6B1F0E2A9C3D47A58E1B20F4C7D9A3E6", status: 200, note: "text/css, 11 KB" },
          { method: "GET", url: "https://sts.osmarby.se/adfs/portal/logo/logo.png?id=0C3E7F51A2B94D68", status: 200, note: "image/png, 6 KB" },
          { method: "GET", url: "https://sts.osmarby.se/adfs/portal/script/onload.js?id=91D2C4B07A3E45F8", status: 200, note: "application/x-javascript, 38 KB" },
        ],
        formAction: ACTION,
        screenshotNote:
          "A sign-in card with the dark blue Ösmarby logo and 'Staff Portal', on sts.osmarby.se with a valid certificate. The email box holds e.sjoberg@osmarby.se (login_hint in the address); the password box is empty. " +
          "Every request of the page goes to sts.osmarby.se, and the form posts to the same address on sts.osmarby.se.",
      },
      {
        url: RESET,
        finalUrl: RESET,
        finalTitle: "Forgotten password | Ösmarby kommun",
        httpRequests: [{ method: "GET", url: RESET, status: 200, note: "text/html, 41 KB" }],
        screenshotNote: "The municipality's web page on passwords: how to reset the staff password at the ICT Service Desk (ext. 4100) or in the self-service page. No form on the page.",
      },
      {
        url: PRIVACY,
        finalUrl: PRIVACY,
        finalTitle: "Personal data | Ösmarby kommun",
        httpRequests: [{ method: "GET", url: PRIVACY, status: 200, note: "text/html, 52 KB" }],
        screenshotNote: "The municipality's privacy page: how Ösmarby kommun handles personal data, with the data protection officer's contact details. No form on the page.",
      },
    ],
    domains: [
      {
        domain: "osmarby.se",
        registered: "1998-11-02",
        a: ["198.51.100.252"],
        asn: "AS64813 (Lingvik Drift AB, SE)",
        registrar: "Loopia AB",
        registrant: "Ösmarby kommun",
        nameServers: ["ns1.osmarby.se", "ns2.osmarby.se"],
        mx: ["10 mx1.osmarby.se", "20 mx2.osmarby.se"],
        spf: "v=spf1 mx -all",
        dmarc: "v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@osmarby.se",
        firstSeen: "1998-11-05", lastSeen: "2026-12-08", reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
        categories: ["Government"],
      },
      {
        domain: "sts.osmarby.se",
        a: ["198.51.100.252"],
        asn: "AS64813 (Lingvik Drift AB, SE)",
        firstSeen: "1998-11-05",
        lastSeen: "2026-12-08",
        categories: ["Government"],
        cert: {
          issuer: "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
          subject: "CN=sts.osmarby.se, O=Ösmarby kommun, L=Ösmarby, C=SE",
          san: ["sts.osmarby.se"],
          notBefore: "2026-03-09",
          notAfter: "2027-03-31",
          ctFirstSeen: "2026-03-09",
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
    proxySource: "Check Point GW-OSM-01 between the district offices and the data centre (URL Filtering and HTTPS Inspection), every staff workstation",
    proxyTz: "CET (UTC+1)",
    proxyLogs: [
      { spot: "e5", time: "2026-12-08 09:14:19", user: "e.sjoberg", host: "WS-HC-033", clientIp: "10.42.16.33", method: "GET", url: ROTA, status: 302, bytes: 1184, location: PAGE, referer: OWA, action: "allowed", userAgent: UA, category: "Government" },
      { spot: "e6", time: "2026-12-08 09:14:20", user: "e.sjoberg", host: "WS-HC-033", clientIp: "10.42.16.33", method: "GET", url: PAGE, status: 200, bytes: 15873, referer: OWA, action: "allowed", userAgent: UA, category: "Government" },
      { spot: "e7", time: "2026-12-08 09:15:07", user: "e.sjoberg", host: "WS-HC-033", clientIp: "10.42.16.33", method: "POST", url: ACTION, status: 302, bytes: 1406, requestBytes: 118, location: AFTER, referer: PAGE, action: "allowed", userAgent: UA, category: "Government" },
      { spot: "e8", time: "2026-12-08 09:15:07", user: "e.sjoberg", host: "WS-HC-033", clientIp: "10.42.16.33", method: "GET", url: AFTER, status: 200, bytes: 3712, referer: PAGE, action: "allowed", userAgent: UA, category: "Government" },
      { spot: "e9", time: "2026-12-08 09:15:08", user: "e.sjoberg", host: "WS-HC-033", clientIp: "10.42.16.33", method: "POST", url: SIGNIN_OIDC, status: 302, bytes: 1352, requestBytes: 2216, location: "/schema/norra/2026-12", referer: "https://sts.osmarby.se/", action: "allowed", userAgent: UA, category: "Government" },
      { spot: "e10", time: "2026-12-08 09:15:09", user: "e.sjoberg", host: "WS-HC-033", clientIp: "10.42.16.33", method: "GET", url: ROTA, status: 200, bytes: 48215, referer: "https://sts.osmarby.se/", action: "allowed", userAgent: UA, category: "Government" },
    ],
    signInLog: {
      source: "AD FS on sts.osmarby.se (event 1200, session = the event's ActivityId)",
      tz: "CET (UTC+1)",
      rows: [
        { spot: "e11", time: "2026-12-04 07:58:12", user: "e.sjoberg@osmarby.se", app: "Intranet (relying party https://intranet.osmarby.se/)", eventType: "Token issued (1200)", outcome: "Success; Forms authentication", clientIp: "10.42.16.33", userAgent: UA, sessionId: "3f6b1d82-9a4c-4e07-b5d1-c27e80a94f13", location: "Norra home-care base (internal network)" },
        { spot: "e12", time: "2026-12-08 07:51:40", user: "h.wikstrom@osmarby.se", app: "Rota (relying party https://rota.osmarby.se)", eventType: "Token issued (1200)", outcome: "Success; Forms authentication", clientIp: "10.42.16.31", userAgent: UA, sessionId: "a02e7c95-41b8-4d3f-9e6a-58d1f0b2c784", location: "Norra home-care base (internal network)" },
        { spot: "e13", time: "2026-12-08 09:15:07", user: "e.sjoberg@osmarby.se", app: "Rota (relying party https://rota.osmarby.se)", eventType: "Token issued (1200)", outcome: "Success; Forms authentication", clientIp: "10.42.16.33", userAgent: UA, sessionId: "c7d41e09-2b5f-4a86-93e0-6f18b2d5a37c", location: "Norra home-care base (internal network)" },
      ],
    },
    mailboxSearch: {
      tz: "CET (UTC+1)",
      rows: [
        { spot: "e1", time: "2026-12-08 09:02:41", recipient: "hemtjanst-norra@osmarby.se", sender: "schema@osmarby.se", subject: "December rota (Norra) published", status: "Delivered", messageId: "<9b27e4c1f05a4d3e8c61a7d2b03f9e58@EXCH01.osmarby.local>" },
        { spot: "e2", time: "2026-12-07 15:30:12", recipient: "hemtjanst-norra@osmarby.se", sender: "schema@osmarby.se", subject: "Rota changes week 50", status: "Delivered", messageId: "<4c91d0e2a7b34f6e8d15b2c09a7e3f61@EXCH01.osmarby.local>" },
        { spot: "e3", time: "2026-12-03 10:12:05", recipient: "alla-medarbetare@osmarby.se", sender: "ict@osmarby.se", subject: "The rota moves to the staff sign-in on 7 December", status: "Delivered", messageId: "<e5a08c3d71b24f96a0d4c8e1b27f6a39@EXCH02.osmarby.local>" },
      ],
    },
    businessRecords: [
      {
        spot: "e4",
        system: "ICT service management (change record)",
        title: "CHG0041127: Rota moves to the staff sign-in (AD FS)",
        fields: [
          { k: "State", v: "Implemented 2026-12-07 18:40" },
          { k: "Implemented by", v: "a.lindgren" },
          { k: "Change", v: "Rota (rota.osmarby.se) signs in through the staff sign-in on sts.osmarby.se; the old rota login with a user name and PIN is retired" },
          { k: "Sign-in page", v: "The 'Staff Portal' theme (dark blue Ösmarby logo, a notice about the rota) applied to sts.osmarby.se the same evening" },
          { k: "What staff see", v: "On a shared workstation the Ösmarby password is asked once per session; the rota link fills in the address (login_hint)" },
        ],
      },
      {
        spot: "e14",
        system: "AD FS management (application group)",
        title: "Rota",
        fields: [
          { k: "Client identifier", v: CLIENT },
          { k: "Redirect URI", v: SIGNIN_OIDC },
          { k: "Created", v: "2026-12-07 by a.lindgren" },
          { k: "Access control policy", v: "Permit everyone in the group Hemtjanst-Personal" },
        ],
      },
    ],
  },
};
