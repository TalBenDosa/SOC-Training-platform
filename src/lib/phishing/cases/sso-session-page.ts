import type { PhishCase } from "../types";

const HOST = "login.xn--rocketstck-6qi.io";
const PAGE = `https://${HOST}/signin/verify?login_hint=j.lee%40rocketstack.io`;
const FIRST = `https://${HOST}/signin?login_hint=j.lee%40rocketstack.io`;
const REDIRECTOR =
  "https://go.webinarly.com/r?u=https%3A%2F%2Flogin.xn--rocketstck-6qi.io%2Fsignin%3Flogin_hint%3Dj.lee%2540rocketstack.io&cid=wbn-58213";
const FORM_ACTION = `https://${HOST}/api/v1/authn`;
const FORGOT = `https://${HOST}/signin/forgot-password`;
const HELP = "https://www.rocketstack.io/help/sign-in";

export const case_: PhishCase = {
  id: "sso-session-page",
  title: "Sign-in page from a webinar link",
  channel: "web",
  level: "advanced",
  company: "rocketstack",
  brief:
    "j.lee (DevOps) wrote to the SOC channel at 11:02: he followed a link in an email about his RocketStack session, signed in, approved the Okta Verify push, and the page then reloaded to the same screen. " +
    "The sandbox browser opened the link from that email; this is the page it landed on. Decide, flag what supports your decision and choose the response.",
  artifact: {
    kind: "web",
    url: PAGE,
    urlSpot: "s1",
    secure: true,
    tabTitle: "RocketStack - Sign In",
    favicon: "R",
    arrivedFrom:
      "Link in an email 'Your RocketStack session expires today' sent to j.lee at 10:51. The link starts with go.webinarly.com, a webinar platform the marketing team uses and our web filter allows. Sandbox replay at 11:09.",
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
    source: `<!-- ${PAGE} (excerpt, as saved by the sandbox browser) -->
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
<!-- every asset, script and form address on the page points at ${HOST}; the markup matches the login.rocketstack.io page element for element -->`,
  },
  tools: {
    urls: [
      {
        url: REDIRECTOR,
        redirects: [
          { url: REDIRECTOR, status: 302 },
          { url: FIRST, status: 302 },
          { url: PAGE, status: 200 },
        ],
        finalUrl: PAGE,
        finalTitle: "RocketStack - Sign In",
        screenshotNote:
          "go.webinarly.com answered 302 with Location set to the value of the u= parameter, without an interstitial. Next hop 302 to /signin/verify on the same host. Final page: sign-in form, username field filled with j.lee@rocketstack.io.",
      },
      {
        url: FIRST,
        redirects: [
          { url: FIRST, status: 302 },
          { url: PAGE, status: 200 },
        ],
        finalUrl: PAGE,
        finalTitle: "RocketStack - Sign In",
        screenshotNote: "302 to /signin/verify, then 200. Set-Cookie: sid (HttpOnly, Secure) for login.xn--rocketstck-6qi.io.",
      },
      {
        url: PAGE,
        finalUrl: PAGE,
        finalTitle: "RocketStack - Sign In",
        screenshotNote: "200 OK. Rendered: logo, username field pre-filled, password field, 'Keep me signed in', links 'Forgot password?' and 'Help'. 14 sub-requests, all to the same host.",
      },
      {
        url: FORM_ACTION,
        finalUrl: FORM_ACTION,
        finalTitle: "405 Method Not Allowed",
        screenshotNote: "GET returns 405 with a JSON body {\"errorCode\":\"E0000022\"}. The form submits here with POST.",
      },
      {
        url: FORGOT,
        finalUrl: FORGOT,
        finalTitle: "RocketStack - Reset Password",
        screenshotNote: "200 OK. A password reset form served from the same host as the sign-in page.",
      },
      {
        url: HELP,
        finalUrl: HELP,
        finalTitle: "Signing in to RocketStack apps | RocketStack Help",
        screenshotNote: "200 OK on www.rocketstack.io. Help article: 'Always sign in at login.rocketstack.io'.",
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
  skills: ["Punycode and homoglyph domains", "Open redirects on allowed sites", "Certificate transparency dates", "Reading the IdP sign-in log after a reported click"],
};
