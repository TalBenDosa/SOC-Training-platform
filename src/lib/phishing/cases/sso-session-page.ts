import type { PhishCase } from "../types";

const HOST = "login.xn--pakkasrnta-kj3e.com";
const PAGE = `https://${HOST}/signin/verify?login_hint=t.salmi%40pakkasranta.com`;
const FIRST = `https://${HOST}/signin?login_hint=t.salmi%40pakkasranta.com`;
const REDIRECTOR =
  "https://go.meetro.io/r?u=https%3A%2F%2Flogin.xn--pakkasrnta-kj3e.com%2Fsignin%3Flogin_hint%3Dt.salmi%2540pakkasranta.com&cid=wbn-58213";
const FORM_ACTION = `https://${HOST}/idp/idx/identify`;
const FORGOT = `https://${HOST}/signin/forgot-password`;
const HELP = "https://www.pakkasranta.com/help/sign-in";
const HOME = "https://www.pakkasranta.com/";
const FIRST_MK = `https://${HOST}/signin?login_hint=m.korhonen%40pakkasranta.com`;
const PAGE_MK = `https://${HOST}/signin/verify?login_hint=m.korhonen%40pakkasranta.com`;
const REDIRECTOR_MK =
  "https://go.meetro.io/r?u=https%3A%2F%2Flogin.xn--pakkasrnta-kj3e.com%2Fsignin%3Flogin_hint%3Dm.korhonen%2540pakkasranta.com&cid=wbn-58213";
const WIN_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";
const ATT_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const MAC_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";

export const case_: PhishCase = {
  id: "sso-session-page",
  title: "Sign-in page from a webinar link",
  channel: "web",
  level: "advanced",
  org: { name: "Pakkasranta Games", sector: "Games studio", country: "Finland", size: "about 140 staff", mailPlatform: "Google Workspace with Okta single sign-on", domain: "pakkasranta.com" },
  brief:
    "t.salmi (DevOps) wrote to the SOC channel at 11:02: he followed a link in an email about his Pakkasranta session, signed in, approved the Okta Verify push, and the page then reloaded to the same screen. " +
    "He saved the page from his browser and attached it; that copy is shown below. The sandbox has also opened the link from the email, and the FortiGate web log is attached. " +
    "Decide, flag what supports your decision and choose the response.",
  artifact: {
    kind: "web",
    url: PAGE,
    urlSpot: "s1",
    secure: true,
    tabTitle: "Pakkasranta - Sign In",
    favicon: "P",
    arrivedFrom:
      "Saved by t.salmi from his own browser ('Save page as') after the link in an email 'Your Pakkasranta session expires today' sent to him at 10:51. " +
      "The link starts with go.meetro.io, a webinar platform the marketing team uses and our web filter allows. Sandbox replay of the same link at 11:09.",
    body: [
      { t: "logo", spot: "s2", brand: "Pakkasranta", color: "#2b6cb0", sub: "Single sign-on" },
      { t: "h", inl: [{ t: "spot", spot: "s3", text: "Sign in" }] },
      { t: "p", inl: [{ t: "spot", spot: "s4", text: "Your session has ended. Sign in again to continue to your apps." }] },
      {
        t: "form", spot: "s5", action: FORM_ACTION, submit: "Sign in",
        fields: [
          { label: "Username", type: "email", value: "t.salmi@pakkasranta.com", spot: "s6" },
          { label: "Password", type: "password", spot: "s7" },
        ],
      },
      { t: "p", inl: [{ t: "spot", spot: "s8", text: "Keep me signed in" }] },
      { t: "small", inl: [
        { t: "link", spot: "s9", text: "Forgot password?", href: FORGOT }, " | ",
        { t: "link", spot: "s10", text: "Help", href: HELP },
      ] },
      { t: "hr" },
      { t: "small", inl: [{ t: "spot", spot: "s11", text: "Protected by Pakkasranta Identity. Use of this system is limited to authorised Pakkasranta staff." }] },
      { t: "small", inl: [{ t: "spot", spot: "s12", text: "© 2026 Pakkasranta Games Oy, Oulu" }] },
    ],
    source: `<!-- ${PAGE} (excerpt, as saved by t.salmi's browser at 11:00) -->
<title>Pakkasranta - Sign In</title>
<link rel="icon" href="https://${HOST}/favicon.ico">
<div class="auth-container">
  <img class="auth-org-logo" src="https://${HOST}/fs/bco/1/fs0pk7a2LqWm8PkGa417" alt="Pakkasranta">
  <h2>Sign in</h2>
  <form id="form19" method="POST" action="${FORM_ACTION}">
    <input type="text" name="identifier" value="t.salmi@pakkasranta.com" autocomplete="username">
    <input type="password" name="credentials.passcode" autocomplete="current-password">
    <input type="checkbox" name="rememberMe"> Keep me signed in
    <input type="submit" value="Sign in">
  </form>
  <a href="${FORGOT}">Forgot password?</a> | <a href="${HELP}">Help</a>
</div>
<!-- 14 resources referenced (logo, CSS, two scripts, fonts), all on ${HOST} -->`,
  },
  tools: {
    urls: [
      {
        url: REDIRECTOR,
        redirects: [
          { url: REDIRECTOR, status: 302 },
          { url: FIRST, status: 302 },
          { url: HOME, status: 200 },
        ],
        finalUrl: HOME,
        finalTitle: "Pakkasranta Games | Winter worlds, made in Oulu",
        httpRequests: [
          { method: "GET", url: REDIRECTOR, status: 302, note: "Location is the value of the u= parameter; no interstitial page" },
          { method: "GET", url: FIRST, status: 302, note: "From the sandbox egress (hosting provider ASN). 0 bytes, no Set-Cookie; Location: https://www.pakkasranta.com/" },
          { method: "GET", url: HOME, status: 200, note: "text/html, 112 KB, Pakkasranta public website" },
        ],
        screenshotNote: "The public Pakkasranta homepage on www.pakkasranta.com: product overview, 'Our games' and 'Careers' sections. Password fields: 0. Requests after the 302: www.pakkasranta.com only.",
      },
      {
        url: FIRST,
        redirects: [
          { url: FIRST, status: 302 },
          { url: HOME, status: 200 },
        ],
        finalUrl: HOME,
        finalTitle: "Pakkasranta Games | Winter worlds, made in Oulu",
        httpRequests: [
          { method: "GET", url: FIRST, status: 302, note: "From the sandbox egress (hosting provider ASN): Location: https://www.pakkasranta.com/" },
          { method: "GET", url: FIRST, status: 200, note: "Repeated from a residential proxy exit in Finland: text/html, 3.1 KB, title 'Checking your browser', one CAPTCHA widget; the sandbox did not get past it" },
        ],
        screenshotNote: "From the hosting egress: the public Pakkasranta homepage. From the residential exit: a page 'Checking your browser' with a CAPTCHA box and no other content.",
      },
      {
        url: PAGE,
        redirects: [
          { url: PAGE, status: 302 },
          { url: HOME, status: 200 },
        ],
        finalUrl: HOME,
        finalTitle: "Pakkasranta Games | Winter worlds, made in Oulu",
        httpRequests: [
          { method: "GET", url: PAGE, status: 302, note: "No sid cookie; Location: https://www.pakkasranta.com/" },
          { method: "GET", url: HOME, status: 200, note: "text/html, 112 KB" },
        ],
        screenshotNote: "Opened directly, the address sends the sandbox to the public Pakkasranta homepage.",
      },
      {
        url: FORM_ACTION,
        redirects: [
          { url: FORM_ACTION, status: 302 },
          { url: HOME, status: 200 },
        ],
        finalUrl: HOME,
        finalTitle: "Pakkasranta Games | Winter worlds, made in Oulu",
        httpRequests: [
          { method: "GET", url: FORM_ACTION, status: 302, note: "Location: https://www.pakkasranta.com/" },
        ],
        screenshotNote: "A GET to the form address also lands on the public Pakkasranta homepage.",
      },
      {
        url: FORGOT,
        redirects: [
          { url: FORGOT, status: 302 },
          { url: HOME, status: 200 },
        ],
        finalUrl: HOME,
        finalTitle: "Pakkasranta Games | Winter worlds, made in Oulu",
        httpRequests: [
          { method: "GET", url: FORGOT, status: 302, note: "Location: https://www.pakkasranta.com/" },
        ],
        screenshotNote: "Lands on the public Pakkasranta homepage.",
      },
      {
        url: HELP,
        finalUrl: HELP,
        finalTitle: "Signing in to Pakkasranta apps | Pakkasranta Help",
        httpRequests: [{ method: "GET", url: HELP, status: 200, note: "text/html, 36 KB" }],
        screenshotNote: "Help article on www.pakkasranta.com: 'Always sign in at login.pakkasranta.com'.",
      },
    ],
    domains: [
      {
        domain: "xn--pakkasrnta-kj3e.com",
        registered: "2026-12-07",
        registrar: "NiceNIC International Group Co., Limited",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.dravonhost.net", "ns2.dravonhost.net"],
        a: ["203.0.113.160"],
        asn: "AS64543 (Dravon Hosting B.V., NL)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "suspicious", note: "IDN; Unicode form pakkasrạnta.com (U+1EA1 LATIN SMALL LETTER A WITH DOT BELOW)" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Newly registered domain"],
        firstSeen: "2026-12-07",
        cert: {
          issuer: "Let's Encrypt YE2",
          subject: "CN=login.xn--pakkasrnta-kj3e.com",
          san: ["login.xn--pakkasrnta-kj3e.com"],
          notBefore: "2026-12-07",
          notAfter: "2027-03-07",
          ctFirstSeen: "2026-12-07",
        },
      },
      {
        domain: "meetro.io",
        registered: "2015-09-03",
        registrar: "GoDaddy.com, LLC",
        registrant: "Meetro Inc.",
        nameServers: ["ns-77.awsdns-09.com", "ns-1630.awsdns-11.co.uk"],
        a: ["192.0.2.80"],
        asn: "AS64546 (Meetro Inc.)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Business", "Webinars and online meetings"],
        cert: {
          issuer: "Amazon RSA 2048 M02",
          subject: "CN=*.meetro.io",
          san: ["*.meetro.io", "meetro.io"],
          notBefore: "2026-08-19",
          notAfter: "2027-03-06",
          ctFirstSeen: "2026-08-19",
        },
      },
      {
        domain: "pakkasranta.com",
        registered: "2014-03-27",
        registrar: "Gandi SAS",
        registrant: "Pakkasranta Games Oy",
        nameServers: ["ns-cloud-c1.googledomains.com", "ns-cloud-c2.googledomains.com"],
        mx: ["1 aspmx.l.google.com", "5 alt1.aspmx.l.google.com"],
        spf: "v=spf1 include:_spf.google.com -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@pakkasranta.com",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Games"],
        cert: {
          issuer: "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
          subject: "CN=login.pakkasranta.com",
          san: ["login.pakkasranta.com"],
          notBefore: "2026-09-29",
          notAfter: "2027-04-16",
          ctFirstSeen: "2026-09-29",
        },
      },
    ],
    ips: [
      {
        ip: "203.0.113.160",
        asn: "AS64543 (Dravon Hosting B.V.)",
        country: "Netherlands",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "suspicious", note: "Hosts several IDN domains registered 2026-12-06 to 2026-12-07" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
    ],
    proxyTz: "EET (UTC+2)",
    proxyLogs: [
      { spot: "e11", time: "2026-12-08 08:41:09", user: "t.salmi", clientIp: "10.40.12.37", method: "GET", url: "https://login.pakkasranta.com/app/UserHome", status: 200, bytes: 38214, action: "allowed", userAgent: MAC_UA, category: "Information Technology" },
      { spot: "e31", time: "2026-12-08 09:02:15", user: "t.salmi", clientIp: "10.40.12.37", method: "GET", url: "https://wiki.pakkasranta.com/ops/release-checklist", status: 200, bytes: 46120, action: "allowed", userAgent: MAC_UA, category: "Information Technology" },
      { spot: "e32", time: "2026-12-08 09:40:33", user: "t.salmi", clientIp: "10.40.12.37", method: "GET", url: "https://build.pakkasranta.com/job/client-nightly/", status: 200, bytes: 88341, action: "allowed", userAgent: MAC_UA, category: "Information Technology" },
      { spot: "e33", time: "2026-12-08 10:14:08", user: "t.salmi", clientIp: "10.40.12.37", method: "POST", url: "https://build.pakkasranta.com/job/client-nightly/build", status: 201, bytes: 512, requestBytes: 214, action: "allowed", userAgent: MAC_UA, category: "Information Technology" },
      { spot: "e34", time: "2026-12-08 10:31:52", user: "t.salmi", clientIp: "10.40.12.37", method: "GET", url: "https://www.pakkasranta.com/news/", status: 200, bytes: 61877, action: "allowed", userAgent: MAC_UA, category: "Information Technology" },
      { spot: "e35", time: "2026-12-08 10:48:20", user: "t.salmi", clientIp: "10.40.12.37", method: "GET", url: "https://wiki.pakkasranta.com/ops/on-call", status: 200, bytes: 39950, action: "allowed", userAgent: MAC_UA, category: "Information Technology" },
      { spot: "e1", time: "2026-12-08 10:55:31", user: "t.salmi", clientIp: "10.40.12.37", method: "GET", url: REDIRECTOR, status: 302, bytes: 0, location: FIRST, action: "allowed", userAgent: MAC_UA, category: "Business" },
      { spot: "e12", time: "2026-12-08 10:55:31", user: "t.salmi", clientIp: "10.40.12.37", method: "GET", url: FIRST, status: 302, bytes: 0, location: PAGE, action: "allowed", userAgent: MAC_UA, category: "Newly Registered Domain" },
      { spot: "e13", time: "2026-12-08 10:55:32", user: "t.salmi", clientIp: "10.40.12.37", method: "GET", url: PAGE, status: 200, bytes: 14822, action: "allowed", userAgent: MAC_UA, category: "Newly Registered Domain" },
      { spot: "e14", time: "2026-12-08 10:55:32", user: "t.salmi", clientIp: "10.40.12.37", method: "GET", url: `https://${HOST}/fs/bco/1/fs0pk7a2LqWm8PkGa417`, status: 200, bytes: 7408, action: "allowed", userAgent: MAC_UA, category: "Newly Registered Domain" },
      { spot: "e2", time: "2026-12-08 10:56:04", user: "t.salmi", clientIp: "10.40.12.37", method: "POST", url: FORM_ACTION, status: 200, bytes: 1204, requestBytes: 486, action: "allowed", userAgent: MAC_UA, category: "Newly Registered Domain" },
      { spot: "e15", time: "2026-12-08 10:56:05", user: "t.salmi", clientIp: "10.40.12.37", method: "POST", url: `https://${HOST}/idp/idx/challenge`, status: 200, bytes: 611, requestBytes: 142, action: "allowed", userAgent: MAC_UA, category: "Newly Registered Domain" },
      { spot: "e16", time: "2026-12-08 10:56:09", user: "t.salmi", clientIp: "10.40.12.37", method: "POST", url: `https://${HOST}/idp/idx/authenticators/poll`, status: 200, bytes: 611, requestBytes: 118, action: "allowed", userAgent: MAC_UA, category: "Newly Registered Domain" },
      { spot: "e3", time: "2026-12-08 10:56:13", user: "t.salmi", clientIp: "10.40.12.37", method: "POST", url: `https://${HOST}/idp/idx/authenticators/poll`, status: 200, bytes: 1890, requestBytes: 118, action: "allowed", userAgent: MAC_UA, category: "Newly Registered Domain" },
      { spot: "e17", time: "2026-12-08 10:56:14", user: "t.salmi", clientIp: "10.40.12.37", method: "GET", url: PAGE, status: 200, bytes: 14822, action: "allowed", userAgent: MAC_UA, category: "Newly Registered Domain" },
      { spot: "e18", time: "2026-12-08 10:58:07", user: "m.korhonen", clientIp: "10.40.14.112", method: "GET", url: REDIRECTOR_MK, status: 302, bytes: 0, location: FIRST_MK, action: "allowed", userAgent: WIN_UA, category: "Business" },
      { spot: "e19", time: "2026-12-08 10:58:07", user: "m.korhonen", clientIp: "10.40.14.112", method: "GET", url: FIRST_MK, status: 302, bytes: 0, location: PAGE_MK, action: "allowed", userAgent: WIN_UA, category: "Newly Registered Domain" },
      { spot: "e20", time: "2026-12-08 10:58:08", user: "m.korhonen", clientIp: "10.40.14.112", method: "GET", url: PAGE_MK, status: 200, bytes: 14822, action: "allowed", userAgent: WIN_UA, category: "Newly Registered Domain" },
    ],
    messageTrace: { recipients: 10, delivered: 9 },
    mailboxSearch: {
      tz: "EET (UTC+2)",
      rows: [
        { spot: "e4", time: "2026-12-08 10:51:12", recipient: "t.salmi@pakkasranta.com", sender: "noreply@xn--pakkasrnta-kj3e.com", subject: "Your Pakkasranta session expires today", status: "Delivered (Inbox)", messageId: "<eee65f53e9421ce50211670e@xn--pakkasrnta-kj3e.com>" },
        { spot: "e22", time: "2026-12-08 10:51:14", recipient: "m.korhonen@pakkasranta.com", sender: "noreply@xn--pakkasrnta-kj3e.com", subject: "Your Pakkasranta session expires today", status: "Delivered (Inbox)", messageId: "<ae679f02e8d28a79023c39c2@xn--pakkasrnta-kj3e.com>" },
        { spot: "e23", time: "2026-12-08 10:51:16", recipient: "j.nieminen@pakkasranta.com", sender: "noreply@xn--pakkasrnta-kj3e.com", subject: "Your Pakkasranta session expires today", status: "Delivered (Inbox)", messageId: "<00661fccd268a29a0d347301@xn--pakkasrnta-kj3e.com>" },
        { spot: "e24", time: "2026-12-08 10:51:18", recipient: "s.lahtinen@pakkasranta.com", sender: "noreply@xn--pakkasrnta-kj3e.com", subject: "Your Pakkasranta session expires today", status: "Delivered (Inbox)", messageId: "<ef56e64dc3cd6089065c3146@xn--pakkasrnta-kj3e.com>" },
        { spot: "e25", time: "2026-12-08 10:51:20", recipient: "o.vuorela@pakkasranta.com", sender: "noreply@xn--pakkasrnta-kj3e.com", subject: "Your Pakkasranta session expires today", status: "Delivered (Inbox)", messageId: "<e80a9c222670bbe4f4c54977@xn--pakkasrnta-kj3e.com>" },
        { spot: "e26", time: "2026-12-08 10:51:22", recipient: "k.hamalainen@pakkasranta.com", sender: "noreply@xn--pakkasrnta-kj3e.com", subject: "Your Pakkasranta session expires today", status: "Delivered (Inbox)", messageId: "<656cf2d133187c8df95247f2@xn--pakkasrnta-kj3e.com>" },
        { spot: "e27", time: "2026-12-08 10:51:24", recipient: "p.anttila@pakkasranta.com", sender: "noreply@xn--pakkasrnta-kj3e.com", subject: "Your Pakkasranta session expires today", status: "Delivered (Inbox)", messageId: "<866028de71159b42b4ea410f@xn--pakkasrnta-kj3e.com>" },
        { spot: "e28", time: "2026-12-08 10:51:26", recipient: "sre-oncall@pakkasranta.com", sender: "noreply@xn--pakkasrnta-kj3e.com", subject: "Your Pakkasranta session expires today", status: "Delivered (Inbox)", messageId: "<b9102f29a422eb14ab2f2d0f@xn--pakkasrnta-kj3e.com>" },
        { spot: "e29", time: "2026-12-08 10:51:27", recipient: "a.koskinen@pakkasranta.com", sender: "noreply@xn--pakkasrnta-kj3e.com", subject: "Your Pakkasranta session expires today", status: "Bounced (550 5.1.1 The email account that you tried to reach does not exist)", messageId: "<5b2d90e4c17f38a6e01d9c43@xn--pakkasrnta-kj3e.com>" },
        { spot: "e30", time: "2026-12-08 10:51:28", recipient: "l.ruotsalainen@pakkasranta.com", sender: "noreply@xn--pakkasrnta-kj3e.com", subject: "Your Pakkasranta session expires today", status: "Delivered (Inbox)", messageId: "<0cc022238daceee2092f073f@xn--pakkasrnta-kj3e.com>" },
      ],
    },
    signInLog: {
      source: "Okta System Log",
      tz: "EET (UTC+2)",
      rows: [
        { spot: "e5", time: "2026-12-08 08:41:02", user: "t.salmi@pakkasranta.com", app: "Okta Dashboard", eventType: "user.authentication.auth_via_mfa (Okta Verify push)", outcome: "SUCCESS", clientIp: "192.0.2.58", userAgent: MAC_UA, sessionId: "102b7Yq3nTfR8kWmnDVLoGwxw", asn: "AS64584 (Arktinen Kuitu Oy)", location: "Oulu, FI" },
        { spot: "e36", time: "2026-12-08 08:52:17", user: "j.nieminen@pakkasranta.com", app: "Okta Dashboard", eventType: "user.authentication.auth_via_mfa (Okta Verify push)", outcome: "SUCCESS", clientIp: "192.0.2.58", userAgent: MAC_UA, sessionId: "1028lSliBx5hoUiwlB1gQ9JNM", asn: "AS64584 (Arktinen Kuitu Oy)", location: "Oulu, FI" },
        { spot: "e21", time: "2026-12-08 09:12:44", user: "m.korhonen@pakkasranta.com", app: "Okta Dashboard", eventType: "user.authentication.auth_via_mfa (Okta Verify push)", outcome: "SUCCESS", clientIp: "192.0.2.58", userAgent: WIN_UA, sessionId: "102Hc4pVd9sLq2ZeUJrfueqde", asn: "AS64584 (Arktinen Kuitu Oy)", location: "Oulu, FI" },
        { spot: "e37", time: "2026-12-08 09:31:05", user: "s.lahtinen@pakkasranta.com", app: "Okta Dashboard", eventType: "user.authentication.auth_via_mfa (Okta Verify push)", outcome: "SUCCESS", clientIp: "192.0.2.58", userAgent: WIN_UA, sessionId: "1024wHiEeTPNOirtjBHAy14GL", asn: "AS64584 (Arktinen Kuitu Oy)", location: "Oulu, FI" },
        { spot: "e38", time: "2026-12-08 09:47:50", user: "o.vuorela@pakkasranta.com", app: "Okta Dashboard", eventType: "user.authentication.auth_via_mfa (Okta Verify push)", outcome: "SUCCESS", clientIp: "192.0.2.58", userAgent: WIN_UA, sessionId: "102LM0usJUsV1I5V7UbiBaqDS", asn: "AS64584 (Arktinen Kuitu Oy)", location: "Oulu, FI" },
        { spot: "e39", time: "2026-12-08 10:12:26", user: "k.hamalainen@pakkasranta.com", app: "Okta Dashboard", eventType: "user.authentication.auth_via_mfa (Okta Verify push)", outcome: "SUCCESS", clientIp: "192.0.2.58", userAgent: MAC_UA, sessionId: "10290a4xrux7Iy639LE0kETji", asn: "AS64584 (Arktinen Kuitu Oy)", location: "Oulu, FI" },
        { spot: "e40", time: "2026-12-08 10:31:44", user: "p.anttila@pakkasranta.com", app: "Okta Dashboard", eventType: "user.authentication.auth_via_mfa (Okta Verify push)", outcome: "SUCCESS", clientIp: "192.0.2.58", userAgent: WIN_UA, sessionId: "102fFsljpQUzuaEsrMi6cyJHK", asn: "AS64584 (Arktinen Kuitu Oy)", location: "Oulu, FI" },
        { spot: "e6", time: "2026-12-08 10:56:12", user: "t.salmi@pakkasranta.com", app: "Okta Dashboard", eventType: "user.authentication.auth_via_mfa (Okta Verify push)", outcome: "SUCCESS", clientIp: "203.0.113.160", userAgent: MAC_UA, sessionId: "102Rk8wXe5JmN0aBbX37kaBed", asn: "AS64543 (Dravon Hosting B.V.)", location: "Amsterdam, NL" },
        { spot: "e10", time: "2026-12-08 10:56:12", user: "t.salmi@pakkasranta.com", app: "Okta Dashboard", eventType: "user.session.start", outcome: "SUCCESS", clientIp: "203.0.113.160", userAgent: MAC_UA, sessionId: "102Rk8wXe5JmN0aBbX37kaBed", asn: "AS64543 (Dravon Hosting B.V.)", location: "Amsterdam, NL" },
        { spot: "e7", time: "2026-12-08 10:56:40", user: "t.salmi@pakkasranta.com", app: "Okta Dashboard", eventType: "policy.evaluate_sign_on", outcome: "ALLOW", clientIp: "203.0.113.160", userAgent: ATT_UA, sessionId: "102Rk8wXe5JmN0aBbX37kaBed", asn: "AS64543 (Dravon Hosting B.V.)", location: "Amsterdam, NL" },
        { spot: "e8", time: "2026-12-08 10:57:02", user: "t.salmi@pakkasranta.com", app: "AWS IAM Identity Center", eventType: "user.authentication.sso", outcome: "SUCCESS", clientIp: "203.0.113.160", userAgent: ATT_UA, sessionId: "102Rk8wXe5JmN0aBbX37kaBed", asn: "AS64543 (Dravon Hosting B.V.)", location: "Amsterdam, NL" },
        { spot: "e9", time: "2026-12-08 10:58:31", user: "t.salmi@pakkasranta.com", app: "GitHub Enterprise Cloud", eventType: "user.authentication.sso", outcome: "SUCCESS", clientIp: "203.0.113.160", userAgent: ATT_UA, sessionId: "102Rk8wXe5JmN0aBbX37kaBed", asn: "AS64543 (Dravon Hosting B.V.)", location: "Amsterdam, NL" },
      ],
    },
  },
};
