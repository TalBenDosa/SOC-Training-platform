import type { PhishCase } from "../types";

const HOST = "login.xn--rocketstck-6qi.io";
const PAGE = `https://${HOST}/signin/verify?login_hint=j.lee%40rocketstack.io`;
const FIRST = `https://${HOST}/signin?login_hint=j.lee%40rocketstack.io`;
const REDIRECTOR =
  "https://go.webinarly.com/r?u=https%3A%2F%2Flogin.xn--rocketstck-6qi.io%2Fsignin%3Flogin_hint%3Dj.lee%2540rocketstack.io&cid=wbn-58213";
const FORM_ACTION = `https://${HOST}/api/v1/authn`;
const FORGOT = `https://${HOST}/signin/forgot-password`;
const HELP = "https://www.rocketstack.io/help/sign-in";
const HOME = "https://www.rocketstack.io/";
const MAC_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

export const case_: PhishCase = {
  id: "sso-session-page",
  title: "Sign-in page from a webinar link",
  channel: "web",
  level: "advanced",
  company: "rocketstack",
  brief:
    "j.lee (DevOps) wrote to the SOC channel at 11:02: he followed a link in an email about his RocketStack session, signed in, approved the Okta Verify push, and the page then reloaded to the same screen. " +
    "He saved the page from his browser and attached it; that copy is shown below. The sandbox has also opened the link from the email, and his FortiGate web log is attached. " +
    "Decide, flag what supports your decision and choose the response.",
  artifact: {
    kind: "web",
    url: PAGE,
    urlSpot: "s1",
    secure: true,
    tabTitle: "RocketStack - Sign In",
    favicon: "R",
    arrivedFrom:
      "Saved by j.lee from his own browser ('Save page as') after the link in an email 'Your RocketStack session expires today' sent to him at 10:51. " +
      "The link starts with go.webinarly.com, a webinar platform the marketing team uses and our web filter allows. Sandbox replay of the same link at 11:09.",
    body: [
      { t: "logo", spot: "s2", brand: "RocketStack", color: "#f05a28", sub: "Single sign-on" },
      { t: "h", inl: [{ t: "spot", spot: "s3", text: "Sign in" }] },
      { t: "p", inl: [{ t: "spot", spot: "s4", text: "Your session has ended. Sign in again to continue to your apps." }] },
      {
        t: "form", spot: "s5", action: FORM_ACTION, submit: "Sign in",
        fields: [
          { label: "Username", type: "email", value: "j.lee@rocketstack.io", spot: "s6" },
          { label: "Password", type: "password", spot: "s7" },
        ],
      },
      { t: "p", inl: [{ t: "spot", spot: "s8", text: "Keep me signed in" }] },
      { t: "small", inl: [
        { t: "link", spot: "s9", text: "Forgot password?", href: FORGOT }, " | ",
        { t: "link", spot: "s10", text: "Help", href: HELP },
      ] },
      { t: "hr" },
      { t: "small", inl: [{ t: "spot", spot: "s11", text: "Protected by RocketStack Identity. Use of this system is limited to authorised RocketStack staff." }] },
      { t: "small", inl: [{ t: "spot", spot: "s12", text: "© 2026 RocketStack Technologies Ltd., Tel Aviv" }] },
    ],
    source: `<!-- ${PAGE} (excerpt, as saved by j.lee's browser at 11:00) -->
<title>RocketStack - Sign In</title>
<link rel="icon" href="https://${HOST}/favicon.ico">
<div class="auth-container">
  <img class="auth-org-logo" src="https://${HOST}/fs/bco/1/fs0rk7a2LqWm8RocK417" alt="RocketStack">
  <h2>Sign in</h2>
  <form id="form19" method="POST" action="${FORM_ACTION}">
    <input type="text" name="identifier" value="j.lee@rocketstack.io" autocomplete="username">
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
        finalTitle: "RocketStack | Build, ship and run developer platforms",
        httpRequests: [
          { method: "GET", url: REDIRECTOR, status: 302, note: "Location is the value of the u= parameter; no interstitial page" },
          { method: "GET", url: FIRST, status: 302, note: "From the sandbox egress (hosting provider ASN). 0 bytes, no Set-Cookie; Location: https://www.rocketstack.io/" },
          { method: "GET", url: HOME, status: 200, note: "text/html, 112 KB, RocketStack public website" },
        ],
        screenshotNote: "The public RocketStack homepage on www.rocketstack.io: product overview, 'Request a demo' button, no sign-in form. After the redirect no request went to login.xn--rocketstck-6qi.io.",
      },
      {
        url: FIRST,
        redirects: [
          { url: FIRST, status: 302 },
          { url: HOME, status: 200 },
        ],
        finalUrl: HOME,
        finalTitle: "RocketStack | Build, ship and run developer platforms",
        httpRequests: [
          { method: "GET", url: FIRST, status: 302, note: "From the sandbox egress (hosting provider ASN): Location: https://www.rocketstack.io/" },
          { method: "GET", url: FIRST, status: 200, note: "Repeated from a residential proxy exit in Israel: text/html, 3.1 KB, title 'Checking your browser', one CAPTCHA widget; the sandbox did not get past it" },
        ],
        screenshotNote: "From the hosting egress: the public RocketStack homepage. From the residential exit: a page 'Checking your browser' with a CAPTCHA box and no other content.",
      },
      {
        url: PAGE,
        redirects: [
          { url: PAGE, status: 302 },
          { url: HOME, status: 200 },
        ],
        finalUrl: HOME,
        finalTitle: "RocketStack | Build, ship and run developer platforms",
        httpRequests: [
          { method: "GET", url: PAGE, status: 302, note: "No sid cookie; Location: https://www.rocketstack.io/" },
          { method: "GET", url: HOME, status: 200, note: "text/html, 112 KB" },
        ],
        screenshotNote: "Opened directly, the address sends the sandbox to the public RocketStack homepage.",
      },
      {
        url: FORM_ACTION,
        redirects: [
          { url: FORM_ACTION, status: 302 },
          { url: HOME, status: 200 },
        ],
        finalUrl: HOME,
        finalTitle: "RocketStack | Build, ship and run developer platforms",
        httpRequests: [
          { method: "GET", url: FORM_ACTION, status: 302, note: "Location: https://www.rocketstack.io/" },
        ],
        screenshotNote: "A GET to the form address also lands on the public RocketStack homepage.",
      },
      {
        url: FORGOT,
        redirects: [
          { url: FORGOT, status: 302 },
          { url: HOME, status: 200 },
        ],
        finalUrl: HOME,
        finalTitle: "RocketStack | Build, ship and run developer platforms",
        httpRequests: [
          { method: "GET", url: FORGOT, status: 302, note: "Location: https://www.rocketstack.io/" },
        ],
        screenshotNote: "Lands on the public RocketStack homepage.",
      },
      {
        url: HELP,
        finalUrl: HELP,
        finalTitle: "Signing in to RocketStack apps | RocketStack Help",
        httpRequests: [{ method: "GET", url: HELP, status: 200, note: "text/html, 36 KB" }],
        screenshotNote: "Help article on www.rocketstack.io: 'Always sign in at login.rocketstack.io'.",
      },
    ],
    domains: [
      {
        domain: "xn--rocketstck-6qi.io",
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
          { engine: "Kestrel", verdict: "suspicious", note: "IDN; Unicode form rocketstаck.io (U+0430 CYRILLIC SMALL LETTER A)" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Newly registered domain"],
        firstSeen: "2026-12-07",
        cert: {
          issuer: "R10 (Let's Encrypt)",
          subject: "CN=login.xn--rocketstck-6qi.io",
          san: ["login.xn--rocketstck-6qi.io"],
          notBefore: "2026-12-07",
          notAfter: "2027-03-07",
          ctFirstSeen: "2026-12-07",
        },
      },
      {
        domain: "webinarly.com",
        registered: "2015-09-03",
        registrar: "GoDaddy.com, LLC",
        registrant: "Webinarly Inc.",
        nameServers: ["ns-77.awsdns-09.com", "ns-1630.awsdns-11.co.uk"],
        a: ["192.0.2.80"],
        asn: "AS64546 (Webinarly Inc.)",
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
          subject: "CN=*.webinarly.com",
          san: ["*.webinarly.com", "webinarly.com"],
          notBefore: "2026-08-19",
          notAfter: "2027-09-17",
          ctFirstSeen: "2026-08-19",
        },
      },
      {
        domain: "rocketstack.io",
        registered: "2018-02-12",
        registrar: "Gandi SAS",
        registrant: "RocketStack Technologies Ltd.",
        nameServers: ["ns-cloud-c1.googledomains.com", "ns-cloud-c2.googledomains.com"],
        mx: ["1 aspmx.l.google.com", "5 alt1.aspmx.l.google.com"],
        spf: "v=spf1 include:_spf.google.com -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@rocketstack.io",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Technology"],
        cert: {
          issuer: "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
          subject: "CN=login.rocketstack.io",
          san: ["login.rocketstack.io"],
          notBefore: "2026-03-30",
          notAfter: "2027-03-29",
          ctFirstSeen: "2026-03-30",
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
    proxyLogs: [
      { time: "2026-12-08 08:41:09", user: "j.lee", method: "GET", url: "https://login.rocketstack.io/app/UserHome", status: 200, bytes: 38214, userAgent: MAC_UA, category: "Information Technology" },
      { time: "2026-12-08 10:55:31", user: "j.lee", method: "GET", url: REDIRECTOR, status: 302, bytes: 0, userAgent: MAC_UA, category: "Business" },
      { time: "2026-12-08 10:55:31", user: "j.lee", method: "GET", url: FIRST, status: 302, bytes: 0, userAgent: MAC_UA, category: "Newly Registered Domain" },
      { time: "2026-12-08 10:55:32", user: "j.lee", method: "GET", url: PAGE, status: 200, bytes: 14822, userAgent: MAC_UA, category: "Newly Registered Domain" },
      { time: "2026-12-08 10:55:32", user: "j.lee", method: "GET", url: `https://${HOST}/fs/bco/1/fs0rk7a2LqWm8RocK417`, status: 200, bytes: 7408, userAgent: MAC_UA, category: "Newly Registered Domain" },
      { time: "2026-12-08 10:56:04", user: "j.lee", method: "POST", url: FORM_ACTION, status: 200, bytes: 1204, userAgent: MAC_UA, category: "Newly Registered Domain" },
      { time: "2026-12-08 10:56:05", user: "j.lee", method: "POST", url: `https://${HOST}/api/v1/authn/factors/opf3k2vq7XwL/verify`, status: 200, bytes: 611, userAgent: MAC_UA, category: "Newly Registered Domain" },
      { time: "2026-12-08 10:56:09", user: "j.lee", method: "POST", url: `https://${HOST}/api/v1/authn/factors/opf3k2vq7XwL/verify`, status: 200, bytes: 611, userAgent: MAC_UA, category: "Newly Registered Domain" },
      { time: "2026-12-08 10:56:13", user: "j.lee", method: "POST", url: `https://${HOST}/api/v1/authn/factors/opf3k2vq7XwL/verify`, status: 200, bytes: 1890, userAgent: MAC_UA, category: "Newly Registered Domain" },
      { time: "2026-12-08 10:56:14", user: "j.lee", method: "GET", url: PAGE, status: 200, bytes: 14822, userAgent: MAC_UA, category: "Newly Registered Domain" },
    ],
    messageTrace: {
      recipients: 9,
      delivered: 9,
      clicked: 2,
      note:
        "The carrying email reached 9 mailboxes (DevOps and SRE). FortiGate: j.lee and n.shapiro opened go.webinarly.com at 10:55 and 10:58. " +
        "Okta System Log for j.lee: 08:56:12 UTC user.authentication.auth_via_mfa SUCCESS, client IP 203.0.113.160, user agent Chrome 131 on Windows 10 (j.lee works on a MacBook); " +
        "08:56:40 UTC new session, same IP, then app SSO to AWS and GitHub from 203.0.113.160. No sign-in for n.shapiro.",
    },
  },
  skills: ["Punycode and homoglyph domains", "Open redirects on allowed sites", "Certificate transparency dates", "Sandbox cloaking and the proxy log", "Reading the IdP sign-in log after a reported click"],
};
