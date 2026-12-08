import type { PhishCase } from "../types";

const PAGE = "https://filevane-share.com/s/7Kq2mX9aRb/view";
const SSO_BTN = "https://filevane-share.com/auth/sso?org=quantumbank.ch&file=7Kq2mX9aRb";
const EMAIL_SIGNIN = "https://filevane-share.com/auth/email?file=7Kq2mX9aRb";
const WINDOW_URL =
  "https://login.quantumbank.ch/oauth2/v1/authorize?client_id=0oa4fvn2k1TzQb7Xa417&response_type=code&scope=openid%20profile&redirect_uri=https%3A%2F%2Fapp.filevane.com%2Fsso%2Fcallback&state=7Kq2mX9aRb";
const FORM_ACTION = "https://filevane-share.com/auth/session";
const PRIVACY = "https://www.filevane.com/legal/privacy";

export const case_: PhishCase = {
  id: "shared-file-viewer",
  title: "Shared document page",
  channel: "web",
  level: "expert",
  company: "quantumbank",
  brief:
    "Zscaler showed p.meier (Operations Manager, WKS-QB-012) a caution page at 10:22 for a site she opened from a link in an email sent by an external asset manager; she continued. " +
    "The sandbox browser loaded the same link and pressed the page's main button; this is what it captured. Decide, flag what supports your decision and choose the response.",
  artifact: {
    kind: "web",
    url: PAGE,
    urlSpot: "s1",
    secure: true,
    tabTitle: "Q4 mandate review.pdf - Filevane",
    favicon: "F",
    arrivedFrom:
      "Link in an email from m.brunner@alpstein-vv.ch ('Q4 mandate review - please sign off by Thursday') to p.meier and three colleagues, opened at 10:22. Sandbox replay at 10:31.",
    body: [
      { t: "logo", spot: "s2", brand: "Filevane", color: "#0f7b6c" },
      { t: "h", inl: [{ t: "spot", spot: "s3", text: "Q4 mandate review.pdf" }] },
      { t: "p", inl: [
        "Shared with you by ", { t: "spot", spot: "s4", text: "Marco Brunner (Alpstein Vermögensverwaltung AG)" },
        " | 2.4 MB | PDF | ", { t: "spot", spot: "s5", text: "Link expires in 7 days" },
      ] },
      { t: "banner", spot: "s6", tone: "info", text: "This file is protected. Sign in with your organisation account to view it." },
      { t: "button", spot: "s7", text: "Continue with QuantumBank SSO", href: SSO_BTN, color: "#0f7b6c" },
      { t: "small", inl: [
        "Not with QuantumBank? ",
        { t: "link", spot: "s8", text: "Continue with email", href: EMAIL_SIGNIN },
      ] },
      {
        t: "popup", spot: "s9", title: "Sign in - QuantumBank", url: WINDOW_URL, urlSpot: "s10", secure: true,
        body: [
          { t: "logo", spot: "s11", brand: "QuantumBank", color: "#5b2a86", sub: "Private Banking & Asset Management" },
          { t: "h", inl: ["Sign in"] },
          {
            t: "form", spot: "s12", action: FORM_ACTION, submit: "Sign in",
            fields: [
              { label: "Username", type: "email", value: "p.meier@quantumbank.ch", spot: "s13" },
              { label: "Password", type: "password", spot: "s14" },
            ],
          },
          { t: "small", inl: [{ t: "spot", spot: "s15", text: "Need help signing in? Contact the IT Service Desk, ext. 4100." }] },
        ],
      },
      { t: "hr" },
      { t: "small", inl: [
        { t: "spot", spot: "s16", text: "© 2026 Filevane Inc. All rights reserved." }, " ",
        { t: "link", spot: "s17", text: "Privacy", href: PRIVACY },
      ] },
    ],
    source: `<!-- ${PAGE} (excerpt, as saved by the sandbox browser) -->
<title>Q4 mandate review.pdf - Filevane</title>
<button id="sso-btn" class="fv-btn-primary">Continue with QuantumBank SSO</button>

<div id="sso-window" class="win win-chrome-light" hidden>
  <div class="win-titlebar">
    <img class="win-favicon" src="/static/qb-favicon.png">
    <span class="win-title">Sign in - QuantumBank</span>
    <span class="win-controls">_ &#9633; &#10005;</span>
  </div>
  <div class="win-addressbar">
    <img class="win-lock" src="/static/lock.svg">
    <span class="win-url">https://login.quantumbank.ch/oauth2/v1/authorize?client_id=0oa4fvn2k1TzQb7Xa417&amp;...</span>
  </div>
  <div class="win-body">
    <img src="/static/qb-logo.svg" alt="QuantumBank">
    <h2>Sign in</h2>
    <form method="post" action="${FORM_ACTION}">
      <input type="email" name="username" value="p.meier@quantumbank.ch">
      <input type="password" name="password">
      <button type="submit">Sign in</button>
    </form>
  </div>
</div>
<footer>&copy; 2026 Filevane Inc. All rights reserved. <a href="${PRIVACY}">Privacy</a></footer>`,
  },
  tools: {
    urls: [
      {
        url: PAGE,
        finalUrl: PAGE,
        finalTitle: "Q4 mandate review.pdf - Filevane",
        screenshotNote: "A document viewer with a blurred first page behind a sign-in prompt. No PDF is downloaded at any point in the session.",
      },
      {
        url: SSO_BTN,
        finalUrl: SSO_BTN,
        finalTitle: "Q4 mandate review.pdf - Filevane",
        screenshotNote:
          "Pressing the button does not open a new browser window or tab. The page un-hides an element styled as a browser window, with a title bar, a padlock and an address line, inside the same tab.",
      },
      {
        url: EMAIL_SIGNIN,
        finalUrl: EMAIL_SIGNIN,
        finalTitle: "Sign in - Filevane",
        screenshotNote: "An email and password form on filevane-share.com that posts to /auth/session.",
      },
      {
        url: WINDOW_URL,
        finalUrl: WINDOW_URL,
        finalTitle: "QuantumBank - Sign In",
        screenshotNote:
          "Opened directly, this address shows the genuine QuantumBank sign-in on Okta: a username box, then a prompt to touch a FIDO2 security key. It has no password field. " +
          "During the sandbox session no request at all was made to login.quantumbank.ch: the address in the window was text drawn by filevane-share.com.",
      },
      {
        url: FORM_ACTION,
        finalUrl: FORM_ACTION,
        finalTitle: "405 Method Not Allowed",
        screenshotNote: "Endpoint on filevane-share.com that accepts only POST. It is where the username and password in the window are sent.",
      },
      {
        url: PRIVACY,
        finalUrl: PRIVACY,
        finalTitle: "Privacy Policy | Filevane",
        screenshotNote: "The genuine Filevane privacy policy on filevane.com, linked from the page footer.",
      },
    ],
    domains: [
      {
        domain: "filevane-share.com",
        registered: "2026-12-06",
        registrar: "Tucows Domains Inc.",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.hostvero.net", "ns2.hostvero.net"],
        a: ["203.0.113.150"],
        asn: "AS64542 (Hostvero SRL, RO)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "suspicious", note: "Newly registered; contains a SaaS brand name" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Newly registered domain"],
        firstSeen: "2026-12-07",
        cert: {
          issuer: "R11 (Let's Encrypt)",
          subject: "CN=filevane-share.com",
          san: ["filevane-share.com", "www.filevane-share.com"],
          notBefore: "2026-12-06",
          notAfter: "2027-03-06",
          ctFirstSeen: "2026-12-06",
        },
      },
      {
        domain: "filevane.com",
        registered: "2012-02-21",
        registrar: "MarkMonitor Inc.",
        registrant: "Filevane Inc.",
        nameServers: ["ns-310.awsdns-38.com", "ns-1544.awsdns-01.co.uk"],
        a: ["192.0.2.70"],
        asn: "AS64544 (Filevane Inc.)",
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
          subject: "CN=*.filevane.com, O=Filevane Inc., C=US",
          san: ["*.filevane.com", "filevane.com"],
          notBefore: "2026-05-02",
          notAfter: "2027-05-01",
          ctFirstSeen: "2026-05-02",
        },
      },
      {
        domain: "quantumbank.ch",
        registered: "1999-05-17",
        registrar: "SWITCH Registry (via Swisscom)",
        registrant: "QuantumBank Corp.",
        mx: ["0 quantumbank-ch.mail.protection.outlook.com"],
        spf: "v=spf1 include:spf.protection.outlook.com -all",
        dmarc: "v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@quantumbank.ch",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Finance", "Banking"],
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
          { engine: "Northwatch", verdict: "suspicious", note: "Shared hosting with other newly registered brand domains" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
    ],
    messageTrace: {
      recipients: 4,
      delivered: 4,
      clicked: 2,
      note:
        "The carrying email came from m.brunner@alpstein-vv.ch (SPF, DKIM and DMARC pass for alpstein-vv.ch, a partner we exchange mail with weekly). " +
        "Zscaler: p.meier and e.steiner opened filevane-share.com; p.meier sent one POST to /auth/session at 10:24. Okta: no sign-in attempt for p.meier since 08:02 (FIDO2).",
    },
  },
  skills: ["Browser-in-the-browser windows", "Reading page source for form targets", "Certificate and WHOIS age", "Matching a sign-in page against the company's real sign-in method"],
};
