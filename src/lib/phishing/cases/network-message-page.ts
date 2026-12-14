import type { PhishCase } from "../types";

const HOST = "view.wvmessages.com";
const PAGE = `https://${HOST}/m/7Qm2xWv9?u=i.haugen%40fjordrekrutt.no`;
const FORM = "https://inmail-relay.top/api/v2/collect";
const RESET = "https://www.workvine.io/password/reset";
const EDGE_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0";

export const case_: PhishCase = {
  id: "network-message-page",
  title: "Professional network sign-in page",
  channel: "web",
  level: "beginner",
  org: { name: "Fjordrekrutt", sector: "Recruitment agency", country: "Norway", size: "about 90 staff", mailPlatform: "Google Workspace", domain: "fjordrekrutt.no" },
  brief:
    "i.haugen (Recruitment Consultant, WKS-FR-031) reported a 'You have 1 new message from a recruiter' email at 09:58 and says she opened the link before reporting it. " +
    "The page she opened was replayed in the analysis browser. Decide what this is, mark what supports your decision and choose the response.",
  artifact: {
    kind: "web",
    url: PAGE,
    urlSpot: "s1",
    secure: true,
    tabTitle: "Sign in | Workvine",
    favicon: "W",
    faviconBrand: "workvine",
    theme: { page: "#f4f2ee", text: "#1d2226", font: "sans" },
    arrivedFrom:
      "Link in an email 'You have 1 new message from a recruiter' delivered to i.haugen at 09:39. Sandbox replay 10:12.",
    body: [
      { t: "brandmark", spot: "s2", brand: "workvine", size: 28 },
      { t: "h", inl: [{ t: "spot", spot: "s3", text: "Sign in to read your message" }] },
      { t: "p", inl: [
        { t: "spot", spot: "s4", text: "A recruiter at Halden Talent Partners sent you a message about a Head of People role." },
      ] },
      {
        t: "form", spot: "s5", action: FORM, submit: "Sign in", submitColor: "#166534",
        fields: [
          { label: "Email or phone", type: "email", value: "i.haugen@fjordrekrutt.no", spot: "s6" },
          { label: "Password", type: "password", spot: "s7" },
        ],
      },
      { t: "small", inl: [{ t: "link", spot: "s8", text: "Forgot password?", href: RESET }] },
      { t: "small", inl: [{ t: "spot", spot: "s9", text: "Keep me signed in on this device" }] },
      { t: "hr" },
      { t: "footerlinks", links: [
        { spot: "s10", text: "User Agreement", href: "https://www.workvine.io/legal/user-agreement" },
        { spot: "s11", text: "Privacy Policy", href: "https://www.workvine.io/legal/privacy" },
        { spot: "s12", text: "Cookie Policy", href: "https://www.workvine.io/legal/cookies" },
      ] },
    ],
    source: `<!-- ${PAGE} (as saved by the sandbox browser) -->
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Sign in | Workvine</title>
<link rel="icon" href="/m/assets/wv-favicon.png">
<link rel="stylesheet" href="/m/assets/wv-login.css">
</head>
<body>
<main class="card">
  <img src="/m/assets/wv-logo.svg" alt="Workvine">
  <h1>Sign in to read your message</h1>
  <p>A recruiter at Halden Talent Partners sent you a message about a Head of People role.</p>
  <form method="POST" action="${FORM}" id="login">
    <input type="email" name="session_key" id="u">
    <input type="password" name="session_password">
    <input type="hidden" name="src" value="7Qm2xWv9">
    <button type="submit">Sign in</button>
  </form>
  <a href="${RESET}">Forgot password?</a>
</main>
<script>
  var p = new URLSearchParams(location.search); document.getElementById('u').value = p.get('u') || '';
</script>
</body>
</html>`,
  },
  tools: {
    people: [
      { user: "i.haugen", role: "Recruitment consultant (reported the message)" },
      { user: "e.solberg", role: "Recruitment consultant" },
      { user: "k.nygaard", role: "Recruitment consultant" },
      { user: "m.lie", role: "Resourcing coordinator" },
      { user: "t.berge", role: "Account manager" },
      { user: "h.dahl", role: "Office administrator until 30 November 2026 (left the company; account and mailbox removed)" },
    ],
    urls: [
      {
        url: PAGE,
        finalUrl: PAGE,
        finalTitle: "Sign in | Workvine",
        httpRequests: [
          { method: "GET", url: PAGE, status: 200, note: "text/html, 5.6 KB, Server: nginx/1.24.0 (Ubuntu); served from 203.0.113.131" },
          { method: "GET", url: `https://${HOST}/m/assets/wv-login.css`, status: 200, note: "text/css, 4.4 KB" },
          { method: "GET", url: `https://${HOST}/m/assets/wv-logo.svg`, status: 200, note: "image/svg+xml, 1.6 KB" },
        ],
        formAction: FORM,
        screenshotNote:
          "A beige page with a green 'Workvine' wordmark and a white sign-in card. The email box holds i.haugen@fjordrekrutt.no, taken from the u= parameter by a script. " +
          "Hosts requested: view.wvmessages.com (3 requests, all from 203.0.113.131).",
      },
      {
        url: FORM,
        finalUrl: FORM,
        finalTitle: "405 Method Not Allowed",
        httpRequests: [
          { method: "GET", url: FORM, status: 405, note: "Allow: POST; text/plain, 18 bytes" },
        ],
        screenshotNote: "An endpoint on inmail-relay.top that accepts only POST.",
      },
      {
        url: RESET,
        finalUrl: RESET,
        finalTitle: "Reset password | Workvine",
        httpRequests: [{ method: "GET", url: RESET, status: 200, note: "text/html, 38 KB" }],
        screenshotNote: "The password reset page on www.workvine.io.",
      },
      {
        url: "https://www.workvine.io/legal/user-agreement",
        finalUrl: "https://www.workvine.io/legal/user-agreement",
        finalTitle: "User Agreement | Workvine",
        httpRequests: [
          { method: "GET", url: "https://www.workvine.io/legal/user-agreement", status: 200, note: "text/html, 88 KB; served from 192.0.2.180" },
        ],
        screenshotNote: "The Workvine User Agreement, effective 3 March 2026, with the green Workvine header. No form.",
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
        screenshotNote: "The Workvine Privacy Policy on www.workvine.io. No forms.",
      },
      {
        url: "https://www.workvine.io/legal/cookies",
        finalUrl: "https://www.workvine.io/legal/cookies",
        finalTitle: "Cookie Policy | Workvine",
        httpRequests: [
          { method: "GET", url: "https://www.workvine.io/legal/cookies", status: 200, note: "text/html, 41 KB; set-cookie: wv_consent=pending" },
        ],
        screenshotNote: "The Workvine Cookie Policy with a consent dialog over it ('Accept' / 'Reject non-essential').",
      },
    ],
    domains: [
      {
        domain: "wvmessages.com",
        registered: "2026-12-07",
        registrar: "Gname.com Pte. Ltd.",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.gname-dns.com", "ns2.gname-dns.com"],
        a: ["203.0.113.131"],
        asn: "AS64539 (Corvex Hosting LLC, US)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Professional networking"],
        firstSeen: "2026-12-08",
        cert: {
          issuer: "Let's Encrypt YR1",
          subject: "CN=view.wvmessages.com",
          san: ["view.wvmessages.com", "wvmessages.com"],
          notBefore: "2026-12-07T21:06:12Z",
          notAfter: "2027-03-07T21:06:11Z",
          ctFirstSeen: "2026-12-07",
        },
      },
      {
        domain: "inmail-relay.top",
        registered: "2026-12-07",
        registrar: "Gname.com Pte. Ltd.",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.gname-dns.com", "ns2.gname-dns.com"],
        a: ["203.0.113.131"],
        asn: "AS64539 (Corvex Hosting LLC, US)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Uncategorized"],
        firstSeen: "2026-12-07",
        cert: {
          issuer: "Let's Encrypt YR1",
          subject: "CN=inmail-relay.top",
          san: ["inmail-relay.top"],
          notBefore: "2026-12-07T20:58:33Z",
          notAfter: "2027-03-07T20:58:32Z",
          ctFirstSeen: "2026-12-07",
        },
      },
      {
        domain: "workvine-inbox.com",
        registered: "2026-12-06",
        registrar: "Gname.com Pte. Ltd.",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.gname-dns.com", "ns2.gname-dns.com"],
        mx: ["10 mail.workvine-inbox.com"],
        spf: "v=spf1 ip4:203.0.113.132 -all",
        a: ["203.0.113.132"],
        asn: "AS64539 (Corvex Hosting LLC, US)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Uncategorized"],
        firstSeen: "2026-12-08",
      },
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
        domain: "wvmsg.net",
        registered: "2014-05-19",
        registrar: "MarkMonitor Inc.",
        registrant: "Workvine Inc.",
        nameServers: ["ns1.workvine.io", "ns2.workvine.io", "ns3.workvine.io"],
        a: ["192.0.2.181"],
        asn: "AS64632 (Workvine Inc., US)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Professional networking"],
        cert: {
          issuer: "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
          subject: "CN=wvmsg.net, O=Workvine Inc., C=US",
          san: ["wvmsg.net", "*.wvmsg.net"],
          notBefore: "2026-10-02",
          notAfter: "2027-04-19",
          ctFirstSeen: "2026-10-02",
        },
      },
    ],
    ips: [
      {
        ip: "203.0.113.131",
        asn: "AS64539 (Corvex Hosting LLC)",
        country: "United States",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated", note: "Hosting range; first seen 2026-12-07" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
    ],
    proxyTz: "CET (UTC+1)",
    proxyLogs: [
      { spot: "e17", time: "2026-12-02 10:14:06", user: "i.haugen", host: "WKS-FR-031", clientIp: "10.55.3.31", method: "GET", url: "https://wvmsg.net/c/Lk4Rw8Tz2nQe?lipi=n2Hq", status: 302, bytes: 512, location: "https://www.workvine.io/messaging/thread/2-MTk4YzQ1/", action: "allowed", userAgent: EDGE_UA, category: "Professional Networking" },
      { spot: "e18", time: "2026-12-02 10:14:07", user: "i.haugen", host: "WKS-FR-031", clientIp: "10.55.3.31", method: "GET", url: "https://www.workvine.io/messaging/thread/2-MTk4YzQ1/", status: 200, bytes: 58214, action: "allowed", userAgent: EDGE_UA, category: "Professional Networking" },
      { spot: "e1", time: "2026-12-08 09:45:12", user: "i.haugen", host: "WKS-FR-031", clientIp: "10.55.3.31", method: "GET", url: PAGE, status: 200, bytes: 5763, action: "allowed", userAgent: EDGE_UA, category: "Miscellaneous or Unknown" },
      { spot: "e2", time: "2026-12-08 09:45:13", user: "i.haugen", host: "WKS-FR-031", clientIp: "10.55.3.31", method: "GET", url: `https://${HOST}/m/assets/wv-login.css`, status: 200, bytes: 4502, referer: PAGE, action: "allowed", userAgent: EDGE_UA, category: "Miscellaneous or Unknown" },
      { spot: "e3", time: "2026-12-08 09:47:31", user: "i.haugen", host: "WKS-FR-031", clientIp: "10.55.3.31", method: "POST", url: FORM, status: 302, bytes: 308, requestBytes: 84, location: "https://www.workvine.io/feed/", referer: `https://${HOST}/`, action: "allowed", userAgent: EDGE_UA, category: "Miscellaneous or Unknown" },
      { spot: "e4", time: "2026-12-08 09:47:32", user: "i.haugen", host: "WKS-FR-031", clientIp: "10.55.3.31", method: "GET", url: "https://www.workvine.io/feed/", status: 302, bytes: 426, location: "https://www.workvine.io/login?session_redirect=%2Ffeed%2F", action: "allowed", userAgent: EDGE_UA, category: "Professional Networking" },
      { spot: "e5", time: "2026-12-08 09:47:33", user: "i.haugen", host: "WKS-FR-031", clientIp: "10.55.3.31", method: "GET", url: "https://www.workvine.io/login?session_redirect=%2Ffeed%2F", status: 200, bytes: 41877, action: "allowed", userAgent: EDGE_UA, category: "Professional Networking" },
    ],
    messageTrace: { recipients: 8, delivered: 7 },
    mailboxSearch: {
      tz: "CET (UTC+1)",
      rows: [
        { spot: "e19", time: "2026-12-02 10:02:51", recipient: "i.haugen@fjordrekrutt.no", sender: "messages-noreply@workvine.io", subject: "You have 1 new message from Tove at Skarvbukt Rekruttering", status: "Delivered", messageId: "<1796201771402.9b3e7f1c@mail.workvine.io>" },
        { spot: "e6", time: "2026-12-08 09:39:10", recipient: "i.haugen@fjordrekrutt.no", sender: "messages-noreply@workvine-inbox.com", subject: "You have 1 new message from a recruiter", status: "Delivered", messageId: "<5d087e96ba87.6efcdf@workvine-inbox.com>" },
        { spot: "e7", time: "2026-12-08 09:39:13", recipient: "e.solberg@fjordrekrutt.no", sender: "messages-noreply@workvine-inbox.com", subject: "You have 1 new message from a recruiter", status: "Delivered", messageId: "<962e5213dcb1.a455d9@workvine-inbox.com>" },
        { spot: "e8", time: "2026-12-08 09:39:16", recipient: "k.nygaard@fjordrekrutt.no", sender: "messages-noreply@workvine-inbox.com", subject: "You have 1 new message from a recruiter", status: "Delivered", messageId: "<f8ea0718c1a4.b70099@workvine-inbox.com>" },
        { spot: "e9", time: "2026-12-08 09:39:19", recipient: "post@fjordrekrutt.no", sender: "messages-noreply@workvine-inbox.com", subject: "You have 1 new message from a recruiter", status: "Delivered", messageId: "<21575bfe0688.cf9db3@workvine-inbox.com>" },
        { spot: "e10", time: "2026-12-08 09:39:22", recipient: "m.lie@fjordrekrutt.no", sender: "messages-noreply@workvine-inbox.com", subject: "You have 1 new message from a recruiter", status: "Delivered", messageId: "<a8db76191b38.55ce21@workvine-inbox.com>" },
        { spot: "e11", time: "2026-12-08 09:39:25", recipient: "t.berge@fjordrekrutt.no", sender: "messages-noreply@workvine-inbox.com", subject: "You have 1 new message from a recruiter", status: "Delivered", messageId: "<acd32c9defd8.0d8187@workvine-inbox.com>" },
        { spot: "e12", time: "2026-12-08 09:39:26", recipient: "h.dahl@fjordrekrutt.no", sender: "messages-noreply@workvine-inbox.com", subject: "You have 1 new message from a recruiter", status: "Bounced (550 5.1.1 The email account that you tried to reach does not exist)", messageId: "<3c91e07bd5a2.7f20e4@workvine-inbox.com>" },
        { spot: "e13", time: "2026-12-08 09:39:28", recipient: "oppdrag@fjordrekrutt.no", sender: "messages-noreply@workvine-inbox.com", subject: "You have 1 new message from a recruiter", status: "Delivered", messageId: "<417b24e83219.ce6ba6@workvine-inbox.com>" },
      ],
    },
    businessRecords: [
      {
        spot: "e14",
        system: "Service desk ticket INC-20431 (call with i.haugen, 10:20)",
        title: "Reported Workvine message",
        fields: [
          { k: "User statement", v: "Opened the link from the email at about 09:45 and signed in on the page; afterwards Workvine asked her to sign in again" },
          { k: "Which password she typed", v: "Her Workvine password (she checked it against her password manager during the call). She uses the same password on the candidate portal. Her work (Google Workspace) password is a different one" },
          { k: "Candidate portal account", v: "i.haugen (single sign-on not enabled; password and SMS code)" },
        ],
      },
      {
        spot: "e15",
        system: "Google Admin console (Directory, user i.haugen@fjordrekrutt.no, Security)",
        title: "Password and sign-in",
        fields: [
          { k: "Password last changed", v: "2026-12-01 08:56 CET (forced change: 90-day password policy)" },
          { k: "2-Step Verification", v: "On (Google prompt on her phone)" },
          { k: "Sign-ins since 2026-12-08 09:45", v: "None from a new device or a new location" },
        ],
      },
      {
        spot: "e16",
        system: "Workvine Help Centre (help.workvine.io, page 'Links in Workvine emails')",
        title: "Links in Workvine emails",
        fields: [
          { k: "Message notifications", v: "'When someone messages you, we email you a View message link. It opens the conversation on Workvine; if you are signed out, Workvine asks you to sign in first.'" },
          { k: "Signing in", v: "'You can sign in on the Workvine website or in the Workvine app.'" },
        ],
      },
    ],
  },
};
