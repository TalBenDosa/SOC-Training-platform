import type { PhishCase } from "../types";

const HOST = "portal.brontemar.com";
const PAGE = `https://${HOST}/q/Q-26-04417?k=3fQv8LmZ2hTx7Rp1`;
const OLD_PAGE = `https://${HOST}/q/Q-26-03981?k=Hx2pN7vQ4cLw9Zr5`;
const SO_PAGE = `https://${HOST}/o/SO-26-11872?k=Wm5tB8xR3qKd6Yh2`;
const VERIFY = `https://${HOST}/.vq/challenge/v3/verify`;
// Wave R (R11 playtest): the check scripts are served on the protected host itself, by the provider's edge (the portal is a CNAME into it).
const ORCH = `https://${HOST}/.vq/challenge/v3/orchestrate.js`;
const WIDGET = `https://${HOST}/.vq/challenge/v3/widget.js`;
const WIDGET_BYTES = 9812;
const SESSION = "https://challenge.velquard.net/v3/session";
const RID = "8e2b61d0c4f97a35";
const INFO = `https://www.velquard.net/check-info?rid=${RID}`;
const PORTAL_JS = `https://${HOST}/static/portal.8c2f1.js`;
const LINES = `https://${HOST}/q/Q-26-04417/lines?page=2`;
const U = "t.vuletin@brnistra-yachting.com";
const BUYER = "l.mardesic@brnistra-yachting.com";
const NB = "BY-NB-022";
const NB_IP = "10.52.0.22";
const NB2 = "BY-NB-007";
const NB2_IP = "10.52.0.7";
const CHROME_159 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";
const CHROME_158 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";
const EDGE_159 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0";
const SUBJ = "Quote Q-26-04417 is ready: Brnistra Yachting d.o.o.";
const MSGID = "<q26-04417.1796717115.a7c3@portal.brontemar.com>";
const BM_KEY = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA3wZibLTx9a5O4TlT+DzWihF4hf5le10GM5S1LocN3MgrBBJlOYu7bvGy0Mi0PTo+wadEJa2epna2vMantGKIenvjmw6EgLG5RhuvMa2nOuhMqp2vcm8qJpA7/NCrwJNVWH3WY6GaNaGXSwfJB6Ip+DyW28fJUQdCJ/4QMUVF7LVkqvrsA/Li5huVTeUQMm/yjiq3GfBxTzfu/IMHYHxozm5pwxPDuaBVObzzX9Pkarwf4pH0RW81xg3n4WZwESaAbqrIwGvcUufC/kaRs0O0iONGhN6vl5B2yJk8UCkDtB8t2lxJSSIZc2U2Di/Nnhth9DF0jpOZuKbLZuCffGH8SQIDAQAB";
const CLEAN = [
  { engine: "Arclight" },
  { engine: "Vigilo" },
  { engine: "Northwatch" },
  { engine: "Kestrel" },
  { engine: "Bastion" },
];
const VQ_CERT = {
  issuer: "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
  subject: "CN=*.velquard.net, O=Velquard B.V., C=NL",
  san: ["*.velquard.net", "velquard.net"],
  notBefore: "2026-10-05",
  notAfter: "2027-04-22",
  ctFirstSeen: "2026-10-05",
};
const VQ = "AS64796 (Velquard B.V.)";

export const case_: PhishCase = {
  id: "portal-check-page",
  title: "Browser check page",
  channel: "web",
  level: "advanced",
  org: { name: "Brnistra Yachting", sector: "Yacht charter operator (sailing fleet in two marinas)", country: "Croatia", size: "about 95 staff", mailPlatform: "Google Workspace", domain: "brnistra-yachting.com" },
  brief:
    "t.vuletin (Fleet Technical Coordinator, Split base, laptop BY-NB-022) reported the page below with the Report button in her browser at 09:26 (ticket INC-71864). Her words: " +
    "'I opened the quote link in this morning's mail from Brontemar, our parts supplier, and this check page came up. I did what the check asked and then the quote opened. " +
    "Then I remembered the news about verify-you-are-human pages and thought I had better report it. Is it all right, and do I need to do anything?' " +
    "Decide, mark what supports your decision and choose the response.",
  artifact: {
    kind: "web",
    url: PAGE,
    urlSpot: "s1",
    secure: true,
    tabTitle: "Security check",
    favicon: "B",
    theme: { page: "#f5f6f8", text: "#1f2933", font: "system" },
    arrivedFrom:
      "Reported from the user's own browser at 09:26. The analysis browser opened the same link from her mail at 09:41; the page below is the first screen of that replay.",
    body: [
      { t: "h", inl: [{ t: "spot", spot: "s2", text: HOST }] },
      { t: "p", inl: [{ t: "spot", spot: "s3", text: "Before the page opens, we check that this visit comes from a person." }] },
      { t: "banner", spot: "s4", tone: "info", text: "Checking your browser before you continue" },
      { t: "form", spot: "s5", action: VERIFY, fields: [], submit: "I am human", submitColor: "#2f3b48" },
      { t: "small", inl: [{ t: "spot", spot: "s6", text: `Reference ID: ${RID}` }] },
      { t: "small", inl: [{ t: "spot", spot: "s7", text: "Performance and security by" }, " ", { t: "link", spot: "s8", text: "Velquard", href: INFO }] },
    ],
    // Wave R (R11 playtest): a loader only, the same as guest-photos-page once the host and the reference ID are masked.
    source: `<!-- saved by the analysis browser at 09:41 -->
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="robots" content="noindex, nofollow">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security check</title>
<style>.vq-page{background:#f5f6f8;font-family:system-ui,sans-serif}.vq-card{max-width:520px;margin:12vh auto;padding:0 16px}.vq-small{font-size:12px;color:#6b7280}</style>
<script>window.__vq = { rid: "${RID}", host: "${HOST}", mode: "interactive", v: "3.41.2" };</script>
<script src="/.vq/challenge/v3/orchestrate.js" async></script>
<script src="/.vq/challenge/v3/widget.js" defer></script>
</head>
<body class="vq-page">
<main class="vq-card" id="vq-card">
  <h1>${HOST}</h1>
  <p>Before the page opens, we check that this visit comes from a person.</p>
  <div id="vq-status" role="status">Checking your browser before you continue</div>
  <div id="vq-widget" data-rid="${RID}"><button type="button" id="vq-box" disabled>I am human</button></div>
  <noscript><p>Enable JavaScript and cookies to continue.</p></noscript>
  <p class="vq-small">Reference ID: ${RID}</p>
  <p class="vq-small">Performance and security by <a href="${INFO}" rel="noopener">Velquard</a></p>
</main>
</body>
</html>`,
  },
  tools: {
    people: [
      { user: "t.vuletin", role: "Fleet technical coordinator, Split base (reported the page)" },
      { user: "l.mardesic", role: "Fleet technical manager" },
      { user: "l.anic", role: "IT systems administrator" },
    ],
    urls: [
      {
        url: PAGE,
        finalUrl: PAGE,
        finalTitle: "Quote Q-26-04417 | Brontemar Trade Portal",
        redirects: [
          { url: PAGE, status: 403 },
          { url: VERIFY, status: 302 },
          { url: PAGE, status: 200 },
        ],
        httpRequests: [
          { method: "GET", url: PAGE, status: 403, note: `text/html, 6,798 bytes; Server: velquard; x-vq-mitigated: challenge; x-vq-rid: ${RID}; cache-control: no-store` },
          { method: "GET", url: ORCH, status: 200, note: "application/javascript, 87.0 KB; Server: velquard; cache-control: public, max-age=14400" },
          { method: "GET", url: WIDGET, status: 200, note: `application/javascript, ${WIDGET_BYTES.toLocaleString("en-US")} bytes; Server: velquard; cache-control: public, max-age=14400` },
          { method: "POST", url: SESSION, status: 200, note: "sent by orchestrate.js; request text/plain, 0.7 KB; response application/json, 1.3 KB" },
          { method: "POST", url: VERIFY, status: 302, note: `sent by widget.js when the sandbox pressed 'I am human'; request application/x-www-form-urlencoded, 2.2 KB (fields vq_rid, vq_ctx, vq_answer); Location: ${PAGE}; set-cookie: vq_clearance=(value); Secure; HttpOnly; SameSite=None; Path=/; Max-Age=1800` },
          { method: "GET", url: PAGE, status: 200, note: "text/html, 41,655 bytes; Server: velquard; x-vq-cache: BYPASS; x-portal-node: tp-app02" },
          { method: "GET", url: PORTAL_JS, status: 200, note: "application/javascript, 118 KB" },
        ],
        formAction: VERIFY,
        screenshotNote:
          `First screen (HTTP 403): the host name ${HOST}, 'Before the page opens, we check that this visit comes from a person.', 'Checking your browser before you continue', a dark 'I am human' button (greyed until widget.js had loaded and orchestrate.js had answered), 'Reference ID: ${RID}' and 'Performance and security by Velquard'. ` +
          "The sandbox pressed 'I am human'. The form went to /.vq/challenge/v3/verify on the same host, the answer was 302 back to the quote address, and the second load showed 'Quote Q-26-04417, Brnistra Yachting d.o.o.': 23 lines (antifouling paint, zinc anodes, pump impellers, seacocks), total EUR 18,406.20 excluding VAT (intra-EU supply, reverse charge), valid until 22 December 2026, buttons 'Download PDF' and 'Accept quote' (not pressed). " +
          "Browser API calls recorded in the session: fetch 2, crypto.subtle.digest 512, canvas toDataURL 1, form submit 1, navigator.clipboard 0, document.execCommand 0. Clipboard at the end of the session: empty. Downloads: none. Processes started on the sandbox host outside the browser: none. Hosts contacted: portal.brontemar.com, challenge.velquard.net.",
      },
      {
        url: VERIFY,
        finalUrl: VERIFY,
        finalTitle: "405 Method Not Allowed",
        httpRequests: [{ method: "GET", url: VERIFY, status: 405, note: "Allow: POST; text/plain, 18 bytes; Server: velquard" }],
        screenshotNote: "The text 'method not allowed' for a GET on an address that takes POST.",
      },
      {
        url: ORCH,
        finalUrl: ORCH,
        finalTitle: "orchestrate.js",
        httpRequests: [{ method: "GET", url: ORCH, status: 200, note: "application/javascript, 87.0 KB; Server: velquard; etag: \"v3.41.2-5d0c\"" }],
        screenshotNote:
          "The browser shows minified JavaScript. First line: '/*! Velquard challenge v3.41.2 */'. Names are one or two letters; most strings are read from a table of 212 entries through one decoder function. " +
          "Text search of the file: 'clipboard' 0, 'execCommand' 0, 'fetch' 2, 'crypto.subtle.digest' 2, 'toDataURL' 1, 'atob' 3.",
      },
      {
        url: WIDGET,
        finalUrl: WIDGET,
        finalTitle: "widget.js",
        httpRequests: [{ method: "GET", url: WIDGET, status: 200, note: `application/javascript, ${WIDGET_BYTES.toLocaleString("en-US")} bytes; Server: velquard; etag: "v3.41.2-1f07"` }],
        screenshotNote:
          "The browser shows minified JavaScript. First line: '/*! Velquard widget v3.41.2 */'. Names are one or two letters; most strings are read from a table of 58 entries through one decoder function. " +
          "Text search of the file: 'clipboard' 0, 'execCommand' 0, 'fetch' 0, 'requestSubmit' 1, 'innerHTML' 1, 'atob' 1, 'vq-box' 1.",
      },
      {
        url: INFO,
        finalUrl: INFO,
        finalTitle: "Why did I see a check page? | Velquard",
        httpRequests: [{ method: "GET", url: INFO, status: 200, note: "text/html, 24 KB; Server: velquard" }],
        screenshotNote:
          "A help page on www.velquard.net: 'The site you opened uses Velquard to filter automated traffic. A check page shows the address of that site, a reference ID and at most one button. " +
          "It sends its answer back to the site you opened and then loads it. Questions about a check page go to the site you were visiting; quote the reference ID.'",
      },
    ],
    domains: [
      {
        domain: "brontemar.com",
        registered: "2008-03-11",
        registrar: "Register.it S.p.A.",
        registrant: "Brontemar S.p.A.",
        nameServers: ["dns1.carsolink.net", "dns2.carsolink.net"],
        mx: ["10 mx.brontemar.com"],
        spf: "v=spf1 ip4:198.51.100.188 ip4:198.51.100.189 -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@brontemar.com",
        dkim: [{ selector: "bm2026", record: `v=DKIM1; k=rsa; p=${BM_KEY}` }],
        a: ["198.51.100.190"],
        asn: "AS64797 (Carsolink Hosting S.r.l., IT)",
        lastSeen: "2026-12-08", reputation: CLEAN,
        categories: ["Business", "Shopping"],
        firstSeen: "2008-05-02",
      },
      {
        domain: HOST,
        a: ["203.0.113.190", "203.0.113.191"],
        asn: VQ,
        reputation: CLEAN,
        categories: ["Business", "Shopping"],
        firstSeen: "2021-09-14", lastSeen: "2026-12-08",
        cert: {
          issuer: "Let's Encrypt YR1",
          subject: `CN=${HOST}`,
          san: [HOST],
          notBefore: "2026-11-03T06:12:40Z",
          notAfter: "2027-02-01T06:12:39Z",
          ctFirstSeen: "2026-11-03",
        },
      },
      {
        domain: "velquard.net",
        registered: "2013-06-04",
        registrar: "CSC Corporate Domains, Inc.",
        registrant: "Velquard B.V.",
        nameServers: ["ns1.velquard.net", "ns2.velquard.net"],
        a: ["203.0.113.192"],
        asn: VQ,
        lastSeen: "2026-12-08", reputation: CLEAN,
        categories: ["Content delivery networks", "Information technology"],
        firstSeen: "2013-07-19",
        cert: VQ_CERT,
      },
      {
        domain: "challenge.velquard.net",
        a: ["203.0.113.192"],
        asn: VQ,
        lastSeen: "2026-12-08", reputation: CLEAN,
        categories: ["Content delivery networks"],
        firstSeen: "2016-02-23",
        cert: VQ_CERT,
      },
    ],
    ips: [
      { ip: "203.0.113.190", asn: VQ, country: "Netherlands", rdns: "edge-ams-190.velquard.net", category: "Content delivery network", sharedDomains: 1840, reputation: CLEAN },
      { ip: "203.0.113.191", asn: VQ, country: "Netherlands", rdns: "edge-ams-191.velquard.net", category: "Content delivery network", sharedDomains: 1840, reputation: CLEAN },
      { ip: "203.0.113.192", asn: VQ, country: "Netherlands", rdns: "edge-ams-192.velquard.net", category: "Content delivery network", sharedDomains: 1840, reputation: CLEAN },
      { ip: "198.51.100.189", asn: "AS64797 (Carsolink Hosting S.r.l.)", country: "Italy", rdns: "mx-out.brontemar.com", category: "Hosting", sharedDomains: 0, reputation: CLEAN },
    ],
    proxyTz: "CET (UTC+1)",
    proxyLogs: [
      { spot: "e1", time: "2026-11-24 14:31:07", user: U, host: NB, clientIp: NB_IP, method: "GET", url: OLD_PAGE, status: 403, bytes: 6791, referer: "https://mail.google.com/", action: "allowed", userAgent: CHROME_158, category: "Business" },
      { spot: "e2", time: "2026-11-24 14:31:08", user: U, host: NB, clientIp: NB_IP, method: "GET", url: ORCH, status: 200, bytes: 86977, referer: OLD_PAGE, action: "allowed", userAgent: CHROME_158, category: "Business" },
      { spot: "e32", time: "2026-11-24 14:31:08", user: U, host: NB, clientIp: NB_IP, method: "GET", url: WIDGET, status: 200, bytes: WIDGET_BYTES + 268, referer: OLD_PAGE, action: "allowed", userAgent: CHROME_158, category: "Business" },
      { spot: "e3", time: "2026-11-24 14:31:08", user: U, host: NB, clientIp: NB_IP, method: "POST", url: SESSION, status: 200, bytes: 1301, requestBytes: 731, referer: "https://portal.brontemar.com/", action: "allowed", userAgent: CHROME_158, category: "Content Delivery Networks" },
      { spot: "e4", time: "2026-11-24 14:31:15", user: U, host: NB, clientIp: NB_IP, method: "POST", url: VERIFY, status: 302, bytes: 164, requestBytes: 2204, location: OLD_PAGE, referer: OLD_PAGE, action: "allowed", userAgent: CHROME_158, category: "Business" },
      { spot: "e5", time: "2026-11-24 14:31:15", user: U, host: NB, clientIp: NB_IP, method: "GET", url: OLD_PAGE, status: 200, bytes: 39118, referer: OLD_PAGE, action: "allowed", userAgent: CHROME_158, category: "Business" },
      { spot: "e6", time: "2026-12-03 10:06:42", user: BUYER, host: NB2, clientIp: NB2_IP, method: "GET", url: SO_PAGE, status: 403, bytes: 6802, referer: "https://mail.google.com/", action: "allowed", userAgent: EDGE_159, category: "Business" },
      { spot: "e7", time: "2026-12-03 10:06:43", user: BUYER, host: NB2, clientIp: NB2_IP, method: "GET", url: ORCH, status: 200, bytes: 87006, referer: SO_PAGE, action: "allowed", userAgent: EDGE_159, category: "Business" },
      { spot: "e33", time: "2026-12-03 10:06:43", user: BUYER, host: NB2, clientIp: NB2_IP, method: "GET", url: WIDGET, status: 200, bytes: WIDGET_BYTES + 271, referer: SO_PAGE, action: "allowed", userAgent: EDGE_159, category: "Business" },
      { spot: "e8", time: "2026-12-03 10:06:43", user: BUYER, host: NB2, clientIp: NB2_IP, method: "POST", url: SESSION, status: 200, bytes: 1288, requestBytes: 728, referer: "https://portal.brontemar.com/", action: "allowed", userAgent: EDGE_159, category: "Content Delivery Networks" },
      { spot: "e9", time: "2026-12-03 10:06:51", user: BUYER, host: NB2, clientIp: NB2_IP, method: "POST", url: VERIFY, status: 302, bytes: 164, requestBytes: 2209, location: SO_PAGE, referer: SO_PAGE, action: "allowed", userAgent: EDGE_159, category: "Business" },
      { spot: "e10", time: "2026-12-03 10:06:51", user: BUYER, host: NB2, clientIp: NB2_IP, method: "GET", url: SO_PAGE, status: 200, bytes: 36540, referer: SO_PAGE, action: "allowed", userAgent: EDGE_159, category: "Business" },
      { spot: "e11", time: "2026-12-08 09:12:03", user: U, host: NB, clientIp: NB_IP, method: "GET", url: PAGE, status: 403, bytes: 6806, referer: "https://mail.google.com/", action: "allowed", userAgent: CHROME_159, category: "Business" },
      { spot: "e12", time: "2026-12-08 09:12:04", user: U, host: NB, clientIp: NB_IP, method: "GET", url: ORCH, status: 200, bytes: 87019, referer: PAGE, action: "allowed", userAgent: CHROME_159, category: "Business" },
      { spot: "e34", time: "2026-12-08 09:12:04", user: U, host: NB, clientIp: NB_IP, method: "GET", url: WIDGET, status: 200, bytes: WIDGET_BYTES + 266, referer: PAGE, action: "allowed", userAgent: CHROME_159, category: "Business" },
      { spot: "e13", time: "2026-12-08 09:12:04", user: U, host: NB, clientIp: NB_IP, method: "POST", url: SESSION, status: 200, bytes: 1296, requestBytes: 729, referer: "https://portal.brontemar.com/", action: "allowed", userAgent: CHROME_159, category: "Content Delivery Networks" },
      { spot: "e14", time: "2026-12-08 09:12:19", user: U, host: NB, clientIp: NB_IP, method: "POST", url: VERIFY, status: 302, bytes: 164, requestBytes: 2212, location: PAGE, referer: PAGE, action: "allowed", userAgent: CHROME_159, category: "Business" },
      { spot: "e15", time: "2026-12-08 09:12:19", user: U, host: NB, clientIp: NB_IP, method: "GET", url: PAGE, status: 200, bytes: 41872, referer: PAGE, action: "allowed", userAgent: CHROME_159, category: "Business" },
      { spot: "e16", time: "2026-12-08 09:12:20", user: U, host: NB, clientIp: NB_IP, method: "GET", url: PORTAL_JS, status: 200, bytes: 118406, referer: PAGE, action: "allowed", userAgent: CHROME_159, category: "Business" },
      { spot: "e17", time: "2026-12-08 09:14:52", user: U, host: NB, clientIp: NB_IP, method: "GET", url: LINES, status: 200, bytes: 22940, referer: PAGE, action: "allowed", userAgent: CHROME_159, category: "Business" },
    ],
    endpointEvents: {
      source: "EDR device timeline, BY-NB-022, 2026-12-08 08:50 to 09:45: processes started by explorer.exe in t.vuletin's session, and connections to 203.0.113.190, 203.0.113.191 and 203.0.113.192 (repeat connections of one process to one address are folded into their first row)",
      tz: "CET (UTC+1)",
      rows: [
        { spot: "e18", time: "2026-12-08 08:52:14", host: NB, user: "t.vuletin", kind: "process", action: "ProcessCreated", process: "chrome.exe", parent: "explorer.exe", commandLine: "\"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe\"" },
        { spot: "e19", time: "2026-12-08 08:53:02", host: NB, user: "t.vuletin", kind: "process", action: "ProcessCreated", process: "ms-teams.exe", parent: "explorer.exe", commandLine: "\"C:\\Program Files\\WindowsApps\\MSTeams_26290.1907.4177.2418_x64__8wekyb3d8bbwe\\ms-teams.exe\" --system-initiated" },
        { spot: "e20", time: "2026-12-08 09:12:03", host: NB, user: "t.vuletin", kind: "network", action: "ConnectionSuccess", process: "chrome.exe", remote: "203.0.113.190:443" },
        { spot: "e21", time: "2026-12-08 09:12:04", host: NB, user: "t.vuletin", kind: "network", action: "ConnectionSuccess", process: "chrome.exe", remote: "203.0.113.192:443" },
        { spot: "e22", time: "2026-12-08 09:20:37", host: NB, user: "t.vuletin", kind: "process", action: "ProcessCreated", process: "EXCEL.EXE", parent: "explorer.exe", commandLine: "\"C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE\" \"C:\\Users\\t.vuletin\\Documents\\Refit 2026\\Winter refit parts list.xlsx\"" },
      ],
    },
    mailboxSearch: {
      tz: "CET (UTC+1)",
      rows: [
        { spot: "e23", time: "2026-11-24 14:20:51", recipient: U, sender: "portal@brontemar.com", subject: "Quote Q-26-03981 is ready: Brnistra Yachting d.o.o.", status: "Delivered (Inbox)", messageId: "<q26-03981.1795526449.5e1d@portal.brontemar.com>" },
        { spot: "e24", time: "2026-12-03 10:02:13", recipient: BUYER, sender: "portal@brontemar.com", subject: "Order confirmation SO-26-11872: Brnistra Yachting d.o.o.", status: "Delivered (Inbox)", messageId: "<so26-11872.1796288531.c41f@portal.brontemar.com>" },
        { spot: "e25", time: "2026-12-08 09:05:17", recipient: U, sender: "portal@brontemar.com", subject: SUBJ, status: "Delivered (Inbox)", messageId: MSGID, open: "m1" },
      ],
      messages: [
        {
          id: "m1",
          from: "Brontemar Trade Portal <portal@brontemar.com>",
          to: "Tena Vuletin <t.vuletin@brnistra-yachting.com>",
          date: "Tue, 8 Dec 2026 09:05:15 +0100",
          subject: SUBJ,
          rawHeaders: `Delivered-To: t.vuletin@brnistra-yachting.com
Received: by 2002:a05:7300:5e21:b0:1f4:9a07:c3d2 with SMTP id m33csp2210417dyb;
        Tue, 8 Dec 2026 00:05:17 -0800 (PST)
X-Received: by 2002:a05:600c:3b8f:b0:47b:2d14:e0a9 with SMTP id 5b1f17b1804b1-47b5e3c1a07mr11820465e9.31.1796717117284;
        Tue, 08 Dec 2026 00:05:17 -0800 (PST)
ARC-Seal: i=1; a=rsa-sha256; t=1796717117; cv=none;
        d=google.com; s=arc-20240605;
        b=jOb33OhDpGnIZKHyfvDln0N08JlGM671cZbMjdpFBkUQhuBwDpM5Ay3yGB
\t ZCew/IM46y1vylRqE+xmTFf0OYJ+AkjMsayHBROb3hbVnZ196JmIIIKrHVFDgAIfgZH9AV
\t 41NEFM20z3hpFzvBKy2xi9tQKWRnvBcpHq+wd511dd5DQNFyfD12L05BFZu/4BMLeBRuCt
\t I4JjSzBd9kaD2VM4/4qI/irBElXuF9VR5hf4Bey6l7xtTkdrbAW2oPmgj3ExrXkEoLqCMN
\t Tz6ZRE1yXSBgYPFzbmbCCPRgKjfMZIeqSYmMmfsYMEM3Vu2+Y6wWM+/lXxSYhhVn5s3rs4
\t 4+tQ==
ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=google.com; s=arc-20240605;
        h=content-type:mime-version:message-id:subject:to:from:date
         :dkim-signature;
        bh=g4QW/I4xzyVHoufN4pYysL70HyfxmaAjkpxiMMTdd6Y=;
        fh=rozdXiwlQiLsrxCi2X4j7VY4D9HcEGqa/aSMb+gMRgk=;
        b=w/dLju1hkHe+e4llbOPAz2SbGg4AQbiml20Pvjos40kKG1b1X4IJe+fQJF
\t CCHpAfw7hoJ45cDHP5mE2w/e6ulBv24xvftxSwBc6hYVxrWIbE4Tpl1jET2K2xlmqMVmBm
\t 13D+ykUKMafhS4SyPrOnCiFbgmZdD1Yog7Gz23PT0yxXeTiVHOS82hkNTUUTR2kHs2mxkE
\t WikC+SbmZiOOo6gpz8q2+qIlrxtBWW2n4g3RTVH/XHm/rYK6f56sG2FFXGmpuKYsGMxWSa
\t aDI1IOuR7UBJybhV91gEJBWeFHeflPS22oAo/HBCeUNphBPOQI6NmHnTP+2KmYqvOChXGS
\t 8aDA==
ARC-Authentication-Results: i=1; mx.google.com;
       dkim=pass header.i=@brontemar.com header.s=bm2026 header.b=HEGNV66t;
       spf=pass (google.com: domain of bounces+q26-04417@brontemar.com designates 198.51.100.189 as permitted sender) smtp.mailfrom="bounces+q26-04417@brontemar.com";
       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=brontemar.com
Return-Path: <bounces+q26-04417@brontemar.com>
Received: from mx-out.brontemar.com (mx-out.brontemar.com. [198.51.100.189])
        by mx.google.com with ESMTPS id 5b1f17b1804b1-47b5d9a3e18si3301245e9.211.2026.12.08.00.05.16
        for <t.vuletin@brnistra-yachting.com>
        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);
        Tue, 08 Dec 2026 00:05:16 -0800 (PST)
Received-SPF: pass (google.com: domain of bounces+q26-04417@brontemar.com designates 198.51.100.189 as permitted sender) client-ip=198.51.100.189;
Authentication-Results: mx.google.com;
       dkim=pass header.i=@brontemar.com header.s=bm2026 header.b=HEGNV66t;
       spf=pass (google.com: domain of bounces+q26-04417@brontemar.com designates 198.51.100.189 as permitted sender) smtp.mailfrom="bounces+q26-04417@brontemar.com";
       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=brontemar.com
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=brontemar.com;
\ts=bm2026; t=1796717115;
\tbh=g4QW/I4xzyVHoufN4pYysL70HyfxmaAjkpxiMMTdd6Y=;
\th=Date:From:To:Subject:Message-ID:MIME-Version:Content-Type;
\tb=HEGNV66tMHFhyZVkbThW+oWJUVdv+LvOI9f68KWfTPDy0oSv+/bPD3o/0d
\t g3/Aq4/WbdzM/LOgPpXImivQ8vi9GISIhERO8q4SVjPwlXMpQS/HqTafRJTOqXIyOblsL5
\t 5p7bD5mha/0my6WI8bTFmS5Z/2vbfET3Lm9THKcj3VscPUeZNQsOfwfY95t8cQFI3VuGlI
\t wlq9vGl4i7aebqT9U7UMOrzDJkcQ2lBJfjPGly1fsnQ6RyA0YJ2OJHSty4T+KpS5l08+wT
\t upZqz8hqVRqGoqjwLxnqT/YJugfsJurZ6wmskToLWRtDM7BTCIec/sD/lUBcnpyfzug61Z
\t J1mw==
Received: from tp-app02.int.brontemar.com (tp-app02.int.brontemar.com [10.40.2.12])
\tby mx-out.brontemar.com (Postfix) with ESMTP id 4jkBNC5BTVzQHHC
\tfor <t.vuletin@brnistra-yachting.com>; Tue,  8 Dec 2026 09:05:15 +0100 (CET)
MIME-Version: 1.0
Date: Tue, 08 Dec 2026 09:05:15 +0100
From: Brontemar Trade Portal <portal@brontemar.com>
To: Tena Vuletin <t.vuletin@brnistra-yachting.com>
Subject: ${SUBJ}
Message-ID: ${MSGID}
Content-Type: multipart/alternative; boundary="tp-9b1e44c07a2f"`,
          body:
            "Dear Tena Vuletin,\n\n" +
            "Thank you for your request (your reference RFQ-2026-0312). Quote Q-26-04417 for Brnistra Yachting d.o.o. is ready in the Brontemar Trade Portal:\n\n" +
            `${PAGE}\n\n` +
            "23 lines, total EUR 18,406.20 excluding VAT (intra-EU supply, reverse charge). The quote is valid until 22 December 2026.\n\n" +
            "The link opens the quote for this address without a password. To order, select Accept quote in the portal. Questions: reply to this message or call your account manager at the trade desk.\n\n" +
            "Brontemar S.p.A. | Marine equipment wholesale | Trieste, Italy",
        },
      ],
    },
    businessRecords: [
      {
        spot: "e26",
        system: "ERP (purchasing)",
        title: "RFQ-2026-0312 Winter refit parts, fleet 2026/27",
        fields: [
          { k: "Created", v: "2026-12-02 11:40 by t.vuletin (Fleet Technical Coordinator)" },
          { k: "Supplier", v: "V-10044 Brontemar S.p.A., Trieste" },
          { k: "Sent", v: "2026-12-02 11:52 through the supplier's trade portal (account brnistra-yachting)" },
          { k: "Lines", v: "23: antifouling paint, zinc anodes, raw-water pump impellers, seacocks" },
          { k: "Quote due", v: "2026-12-09" },
          { k: "Status", v: "Waiting for quote" },
        ],
      },
      {
        spot: "e27",
        system: "ERP (vendor master)",
        title: "V-10044 Brontemar S.p.A.",
        fields: [
          { k: "Address", v: "Trieste, Italy" },
          { k: "Approved supplier since", v: "2019-03-18" },
          { k: "Ordering", v: "Trade portal portal.brontemar.com (since January 2022); quotes and order confirmations by mail from portal@brontemar.com" },
          { k: "Portal users", v: "t.vuletin, l.mardesic" },
          { k: "Recent documents", v: "Q-26-03981 (quote, 2026-11-24, accepted); SO-26-11872 (order confirmation, 2026-12-03)" },
        ],
      },
      {
        spot: "e28",
        system: "Company DNS resolver (protective DNS), query log",
        title: "Queries from BY-NB-022 (10.52.0.22), 2026-12-08 09:12:02 to 09:12:04",
        fields: [
          { k: "09:12:02 portal.brontemar.com A", v: "portal.brontemar.com CNAME brontemar.edge.velquard.net; brontemar.edge.velquard.net A 203.0.113.190, 203.0.113.191 (TTL 300)" },
          { k: "09:12:04 challenge.velquard.net A", v: "203.0.113.192 (TTL 3600)" },
          { k: "Policy result", v: "allowed (categories: Business; Content Delivery Networks)" },
        ],
      },
      {
        spot: "e29",
        system: "Microsoft Defender XDR (advanced hunting, DeviceRegistryEvents)",
        title: "DeviceRegistryEvents | where DeviceName startswith \"by-nb-022\" and RegistryKey has \"RunMRU\" | where Timestamp > ago(30d)",
        fields: [
          { k: "Rows returned", v: "1" },
          { k: "Timestamp", v: "2026-11-17T12:48:31.5520914Z (13:48:31 CET)" },
          { k: "DeviceName", v: "by-nb-022" },
          { k: "ActionType", v: "RegistryValueSet" },
          { k: "RegistryKey", v: "HKEY_CURRENT_USER\\S-1-5-21-3920571846-1184073629-2609457713-1107\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU" },
          { k: "RegistryValueName", v: "a" },
          { k: "RegistryValueData", v: "control printers\\1" },
          { k: "InitiatingProcessFileName", v: "explorer.exe" },
          { k: "InitiatingProcessAccountName", v: "t.vuletin" },
        ],
      },
      // Wave Q (Tal 2026-12-14): an alert title is never the answer at a level; the parent process and the Intune record are.
      {
        spot: "e30",
        system: "Microsoft Defender XDR (alert queue)",
        title: `Suspicious process executed PowerShell command, ${NB}`,
        fields: [
          { k: "Alert ID", v: "da639322091442058823_-702318845" },
          { k: "Severity", v: "Medium" },
          { k: "Category", v: "Execution" },
          { k: "Detection source", v: "EDR" },
          { k: "Status", v: "New (unassigned)" },
          { k: "First activity", v: "2026-12-08 09:00:41 (CET)" },
          { k: "Generated", v: "2026-12-08 09:01:58 (CET)" },
          { k: "Device", v: `${NB} (Windows 11, risk level Medium)` },
          { k: "User", v: "nt authority\\system" },
          { k: "Process", v: "powershell.exe -NoProfile -executionPolicy bypass -file \"C:\\Windows\\IMECache\\HealthScripts\\7c2e9a41-58d0-4b6f-a1e3-0d94f2b8c615_3\\remediate.ps1\", parent AgentExecutor.exe" },
          { k: "Script activity", v: "Invoke-WebRequest https://deploy.brnistra-yachting.com/pkg/printdrv-2611.zip; Expand-Archive; pnputil.exe /add-driver *.inf /install" },
          { k: "MITRE ATT&CK", v: "T1059.001 PowerShell; T1105 Ingress Tool Transfer" },
          { k: "Automated investigation", v: "Pending approval (device group: semi-automated)" },
        ],
      },
      // Wave R (R11 playtest, tier2): every process in her session after the click, not only what explorer.exe started.
      {
        spot: "e35",
        system: "Microsoft Defender XDR (advanced hunting)",
        title: "Three queries on BY-NB-022 (DeviceName \"by-nb-022\"), 2026-12-08 09:11 to 09:45 (CET)",
        fields: [
          { k: "DeviceProcessEvents | where AccountName =~ \"t.vuletin\" | summarize Count = count() by FileName, InitiatingProcessFileName", v: "3 rows: chrome.exe started by chrome.exe, Count 9; msedgewebview2.exe started by ms-teams.exe, Count 2; EXCEL.EXE started by explorer.exe, Count 1" },
          { k: "DeviceProcessEvents | where FileName in~ (\"powershell.exe\", \"pwsh.exe\", \"cmd.exe\", \"mshta.exe\", \"wscript.exe\", \"cscript.exe\", \"rundll32.exe\", \"msiexec.exe\") (any account)", v: "0 rows" },
          { k: "DeviceFileEvents | where InitiatingProcessAccountName =~ \"t.vuletin\" and FolderPath has \"\\\\Downloads\\\\\"", v: "0 rows" },
        ],
      },
      {
        spot: "e31",
        system: "Microsoft Intune admin center (Devices, Remediations)",
        title: "Printer driver refresh: device status, BY-NB-022",
        fields: [
          { k: "Script package", v: "Printer driver refresh, version 3, created 2026-11-30 by l.anic" },
          { k: "Package ID", v: "7c2e9a41-58d0-4b6f-a1e3-0d94f2b8c615" },
          { k: "Assigned to", v: "Group 'Laptops, Split base' (14 devices)" },
          { k: "Schedule", v: "Daily, 09:00 device time" },
          { k: "Run this script using the logged-on credentials", v: "No (runs as System)" },
          { k: "Last run on BY-NB-022", v: "2026-12-08 09:00:38 (CET)" },
          { k: "Detection status", v: "With issues" },
          { k: "Remediation status", v: "Issue fixed" },
        ],
      },
    ],
  },
};
