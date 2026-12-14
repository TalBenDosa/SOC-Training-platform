import type { PhishCase } from "../types";

/**
 * Round 8, designer B. A software download page opened from a web search. The meetro brand's
 * own domains (meetro.io, assets.meetro.io) and its WHOIS / DNS block are the ones set by
 * speakers-checkin-invite and sso-session-page, copied unchanged. The search provider (Lookwyse) is
 * fictional and appears only as data (proxy rows, URL tool, domain lookup).
 */
const SITE = "https://meetro-desktop.com";
const PAGE = `${SITE}/download/windows?utm_source=lookwyse&utm_medium=cpc&utm_campaign=meetro-win&lwclid=Cj0KCQiA9xK2fBhDARIsAH7qLw4`;
const PAGE_K = `${SITE}/download/windows?utm_source=lookwyse&utm_medium=cpc&utm_campaign=meetro-win&lwclid=Cj0KCQiA3mR7fBhCARIsAJ2tQx8`;
const CSS = `${SITE}/assets/site.3b8d.css`;
const MARK = `${SITE}/assets/meetro-mark.svg`;
const ICON = `${SITE}/favicon.ico`;
const GET = `${SITE}/get/win64`;
const FILE = "https://swiftpkg-cdn.com/f/7Kq2Lw9xRt/meetro-desktop-6.4.2-x64.msi";
const FILE_NAME = "meetro-desktop-6.4.2-x64.msi";
const FILE_SHA256 = "7e30bd1ece8604f1c2839c26891762d95c60c84d15a4722d8f47ca20dec45ace";
const FILE_SHA1 = "428bc01526b1eb47cf6bde0336746f705471daa8";
const FILE_BYTES = 6482944;

const SEARCH_V = "https://www.lookwyse.com/search?q=meetro+download+windows";
const SEARCH_K = "https://www.lookwyse.com/search?q=meetro+desktop+download";
const SEARCH_A = "https://www.lookwyse.com/search?q=meetro+msi+download";
const AD_V = "https://ads.lookwyse.com/aclk?ai=CjwKCAiA3sXK8n2fBhA&cid=4471902&sig=AO7a19Kz2vQm";
const AD_K = "https://ads.lookwyse.com/aclk?ai=CjwKCAiAq9Tn7m1eBhB&cid=4471902&sig=AO7a19Xr8cPd";
const AD_A = "https://ads.lookwyse.com/aclk?ai=CjwKCAiAz4Hh5k0dBhC&cid=1180334&sig=AO7a19Fm2nWs";

const MEETRO_DL = "https://meetro.io/download";
const MEETRO_DL_AD = "https://meetro.io/download?utm_source=lookwyse&utm_medium=cpc&utm_campaign=brand-download";
const NOTES = "https://meetro.io/release-notes/6.4.2";
const HELP = "https://help.meetro.io/";
const PRIVACY = "https://meetro.io/legal/privacy";
const TERMS = "https://meetro.io/legal/terms";
const VENDOR_MSI = "https://dl.meetro.io/desktop/win/6.4.2/meetro-6.4.2-x64.msi";
const VENDOR_SHA256 = "f2bfcb0ca57157a9ccfbf16d9ff0d909f1069a5c4192fc33135e315a2a540790";
const VENDOR_SHA1 = "4bf8f804243b61b3b3e55559bd04a714386b4069";
const VENDOR_BYTES = 112846336;
const APP_CHECK = "https://api.meetro.io/v2/client/version?platform=win&current=6.3.9";
const DESK = "https://servicedesk.hrimberg.is/portal/new";

const U = "v.hallbjornsdottir";
const WS = "HRB-NB-0213";
const WS_IP = "10.12.4.213";
const UK = "k.brynjarsson";
const WK = "HRB-NB-0178";
const WK_IP = "10.12.4.178";
const UA_ = "a.sveinsdottir";
const WA = "HRB-NB-0102";
const WA_IP = "10.12.4.102";
const EDGE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0";
const EDGE_158 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0";
const MEETRO_APP = "meetro/6.3.9 (Windows NT 10.0; Win64; x64)";
const DL = `C:\\Users\\${U}\\Downloads`;

const CLEAN = [
  { engine: "Arclight", verdict: "clean" as const },
  { engine: "Vigilo", verdict: "clean" as const },
  { engine: "Northwatch", verdict: "clean" as const },
  { engine: "Kestrel", verdict: "clean" as const },
  { engine: "Bastion", verdict: "clean" as const },
];

export const case_: PhishCase = {
  id: "meeting-app-download",
  title: "Meeting app download page",
  channel: "web",
  level: "intermediate",
  org: {
    name: "Hrímberg Drilling",
    sector: "Geothermal drilling contractor (wells for district heating and power plants)",
    country: "Iceland",
    size: "about 170 staff",
    mailPlatform: "Exchange Online (EU region) with Microsoft Entra ID; laptops managed with Intune and Microsoft Defender for Endpoint",
    domain: "hrimberg.is",
  },
  brief:
    "v.hallbjornsdottir (Project Engineer, laptop HRB-NB-0213) could not join a 09:00 call from the meetro desktop app this morning. " +
    "She searched the web for the meetro download, opened a download page and saved the installer, then asked the service desk at 09:06 whether that page is the right place to get meetro. " +
    "The page was replayed in the analysis browser. Decide what this is, mark what supports your decision and choose the response.",
  artifact: {
    kind: "web",
    url: PAGE,
    urlSpot: "s1",
    secure: true,
    tabTitle: "Download meetro for Windows | meetro",
    favicon: "m",
    faviconBrand: "meetro",
    theme: { page: "#F2F9FB", text: "#0F2A33", font: "sans" },
    arrivedFrom: "The top result, marked Sponsored, of a web search for the meetro download on her laptop at 08:58. Sandbox replay 09:19.",
    body: [
      { t: "brandmark", spot: "s2", brand: "meetro", size: 28, align: "left" },
      {
        t: "hero", spot: "s3", bg: "#0891B2", color: "#FFFFFF", align: "left",
        inl: ["Download meetro for Windows"],
        sub: [{ t: "spot", spot: "s4", text: "Version 6.4.2" }, " | Windows 10 and 11, 64-bit"],
      },
      { t: "p", inl: [{ t: "spot", spot: "s5", text: "Join meetings in one click, share your screen and chat with your team from your desktop." }] },
      { t: "button", spot: "s6", text: "Download for Windows (64-bit)", href: GET, color: "#0891B2", textColor: "#FFFFFF", shape: "pill" },
      { t: "small", inl: [{ t: "spot", spot: "s7", text: "Free with every meetro account. The app keeps itself up to date after you install it." }] },
      { t: "p", inl: [{ t: "spot", spot: "s8", text: "meetro 6.3 and earlier can no longer join meetings. Install 6.4.2 to keep joining." }] },
      { t: "h", inl: ["System requirements"] },
      { t: "list", items: [
        [{ t: "spot", spot: "s9", text: "Windows 10 (22H2) or Windows 11, 64-bit" }],
        [{ t: "spot", spot: "s10", text: "4 GB of memory, a webcam and a headset for calls" }],
      ] },
      { t: "p", inl: [
        "On a Mac or Linux? ",
        { t: "link", spot: "s11", text: "Other platforms", href: MEETRO_DL },
        " | ",
        { t: "link", spot: "s12", text: "Release notes", href: NOTES },
      ] },
      { t: "hr" },
      { t: "footerlinks", links: [
        { spot: "s13", text: "Help Centre", href: HELP },
        { spot: "s14", text: "Privacy", href: PRIVACY },
        { spot: "s15", text: "Terms", href: TERMS },
      ] },
      { t: "small", inl: [{ t: "spot", spot: "s16", text: "© 2026 Meetro Inc. All rights reserved." }] },
    ],
    source: `<!-- ${PAGE} (as saved by the sandbox browser) -->
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Download meetro for Windows | meetro</title>
<link rel="icon" href="/favicon.ico">
<link rel="stylesheet" href="/assets/site.3b8d.css">
</head>
<body>
<header class="top"><img src="/assets/meetro-mark.svg" alt="meetro" height="28"></header>
<section class="hero">
  <h1>Download meetro for Windows</h1>
  <p>Version 6.4.2 | Windows 10 and 11, 64-bit</p>
</section>
<main>
  <p>Join meetings in one click, share your screen and chat with your team from your desktop.</p>
  <a class="btn pill" href="/get/win64">Download for Windows (64-bit)</a>
  <small>Free with every meetro account. The app keeps itself up to date after you install it.</small>
  <p>meetro 6.3 and earlier can no longer join meetings. Install 6.4.2 to keep joining.</p>
  <h2>System requirements</h2>
  <ul>
    <li>Windows 10 (22H2) or Windows 11, 64-bit</li>
    <li>4 GB of memory, a webcam and a headset for calls</li>
  </ul>
  <p>On a Mac or Linux? <a href="${MEETRO_DL}">Other platforms</a> | <a href="${NOTES}">Release notes</a></p>
</main>
<footer>
  <a href="${HELP}">Help Centre</a> <a href="${PRIVACY}">Privacy</a> <a href="${TERMS}">Terms</a>
  <small>&copy; 2026 Meetro Inc. All rights reserved.</small>
</footer>
</body>
</html>`,
  },
  tools: {
    people: [
      { user: "v.hallbjornsdottir", role: "Project engineer (asked the service desk)" },
      { user: "a.sveinsdottir", role: "IT support, packages apps for Intune" },
      { user: "k.brynjarsson", role: "Drilling engineer" },
    ],
    urls: [
      {
        url: PAGE,
        finalUrl: PAGE,
        finalTitle: "Download meetro for Windows | meetro",
        httpRequests: [
          { method: "GET", url: PAGE, status: 200, note: "text/html, 9.1 KB, Server: nginx/1.26.2" },
          { method: "GET", url: CSS, status: 200, note: "text/css, 18.4 KB" },
          { method: "GET", url: MARK, status: 200, note: "image/svg+xml, 2.2 KB" },
          { method: "GET", url: ICON, status: 200, note: "image/x-icon, 4.3 KB" },
        ],
        screenshotNote:
          "A pale blue-white page with the lowercase word 'meetro' at the top left and a cyan band 'Download meetro for Windows', sub line 'Version 6.4.2 | Windows 10 and 11, 64-bit'. " +
          "A rounded cyan button 'Download for Windows (64-bit)', a system requirements list and links 'Other platforms' and 'Release notes'; footer Help Centre, Privacy, Terms. No form. Hosts requested: meetro-desktop.com (4 requests). Files downloaded: 0 (the button was not pressed in this run).",
      },
      {
        url: GET,
        redirects: [
          { url: GET, status: 302 },
          { url: FILE, status: 200 },
        ],
        finalUrl: FILE,
        httpRequests: [
          { method: "GET", url: GET, status: 302, note: `Location: ${FILE}; Server: nginx/1.26.2` },
          { method: "GET", url: FILE, status: 200, note: `application/x-msi; Content-Disposition: attachment; filename="${FILE_NAME}"; ${FILE_BYTES.toLocaleString("en-US")} bytes; Server: nginx` },
        ],
        screenshotNote:
          `The response is a file download. The browser saved one file: ${FILE_NAME}, ${FILE_BYTES.toLocaleString("en-US")} bytes, SHA-256 ${FILE_SHA256}. Hosts requested: meetro-desktop.com (1), swiftpkg-cdn.com (1). The sandbox browser does not run downloaded installers.`,
      },
      {
        url: FILE,
        finalUrl: FILE,
        httpRequests: [
          { method: "GET", url: FILE, status: 200, note: `application/x-msi; Content-Disposition: attachment; filename="${FILE_NAME}"; ${FILE_BYTES.toLocaleString("en-US")} bytes; Server: nginx` },
        ],
        screenshotNote: `The response is a file download. The browser saved ${FILE_NAME} (${FILE_BYTES.toLocaleString("en-US")} bytes, SHA-256 ${FILE_SHA256}).`,
      },
      {
        url: AD_V,
        redirects: [
          { url: AD_V, status: 302 },
          { url: PAGE, status: 200 },
        ],
        finalUrl: PAGE,
        finalTitle: "Download meetro for Windows | meetro",
        httpRequests: [
          { method: "GET", url: AD_V, status: 302, note: `Location: ${PAGE}; Server: lwfe` },
          { method: "GET", url: PAGE, status: 200, note: "text/html, 9.1 KB, Server: nginx/1.26.2" },
        ],
        screenshotNote: "The ad click address from her proxy row, replayed at 09:20: one redirect from ads.lookwyse.com, then the same download page on meetro-desktop.com as in the first run.",
      },
      {
        url: MEETRO_DL,
        finalUrl: MEETRO_DL,
        finalTitle: "Download meetro | meetro",
        httpRequests: [
          { method: "GET", url: MEETRO_DL, status: 200, note: "text/html, 46 KB, Server: CloudFront" },
          { method: "GET", url: "https://assets.meetro.io/web/site.3b8d.css", status: 200, note: "text/css, 18.4 KB" },
        ],
        screenshotNote:
          `The meetro download page on meetro.io: tabs Windows, macOS and Linux; 'Version 6.4.2'; the Windows button links to ${VENDOR_MSI} (112.8 MB). No form.`,
      },
      {
        url: NOTES,
        finalUrl: NOTES,
        finalTitle: "meetro 6.4.2 release notes | meetro",
        httpRequests: [{ method: "GET", url: NOTES, status: 200, note: "text/html, 31 KB, Server: CloudFront" }],
        screenshotNote:
          "meetro 6.4.2, released 1 December 2026, for Windows, macOS and Linux. 'From Monday 7 December 2026, meetro 6.3 and earlier can no longer join meetings. Update from the app, from meetro.io/download or through your IT department.' " +
          "'Windows: download meetro-6.4.2-x64.msi from the download page; administrators can deploy the same MSI with their device management tool.' A list of fixes for audio devices and screen sharing. No form.",
      },
      {
        url: HELP,
        finalUrl: HELP,
        finalTitle: "meetro Help Centre",
        httpRequests: [{ method: "GET", url: HELP, status: 200, note: "text/html, 52 KB, Server: CloudFront" }],
        screenshotNote: "meetro help page with a search box and the sections 'Getting started', 'Install and update', 'Meetings and webinars' and 'Account and sign-in'.",
      },
      {
        url: PRIVACY,
        finalUrl: PRIVACY,
        finalTitle: "Privacy notice | meetro",
        httpRequests: [{ method: "GET", url: PRIVACY, status: 200, note: "text/html, 88 KB, Server: CloudFront" }],
        screenshotNote: "meetro's privacy notice on meetro.io, last updated 14 September 2026. No form.",
      },
      {
        url: TERMS,
        finalUrl: TERMS,
        finalTitle: "Terms of service | meetro",
        httpRequests: [{ method: "GET", url: TERMS, status: 200, note: "text/html, 104 KB, Server: CloudFront" }],
        screenshotNote: "meetro's terms of service on meetro.io, with a table of contents on the left. No form.",
      },
    ],
    domains: [
      {
        domain: "meetro-desktop.com",
        registered: "2026-12-03",
        registrar: "Porkbun LLC",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["curitiba.ns.porkbun.com", "fortaleza.ns.porkbun.com", "maceio.ns.porkbun.com", "salvador.ns.porkbun.com"],
        a: ["198.51.100.83"],
        asn: "AS64794 (Halmstone Hosting LLC, US)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Software downloads"],
        firstSeen: "2026-12-04",
        cert: {
          issuer: "Let's Encrypt YR1",
          subject: "CN=meetro-desktop.com",
          san: ["meetro-desktop.com", "www.meetro-desktop.com"],
          notBefore: "2026-12-03T20:12:44Z",
          notAfter: "2027-03-03T20:12:43Z",
          ctFirstSeen: "2026-12-03",
        },
      },
      {
        domain: "swiftpkg-cdn.com",
        registered: "2026-12-02",
        registrar: "Dynadot Inc",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.dyna-ns.net", "ns2.dyna-ns.net"],
        a: ["198.51.100.84"],
        asn: "AS64795 (Ostrevia Networks s.r.o., CZ)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Uncategorized"],
        firstSeen: "2026-12-03",
        cert: {
          issuer: "Let's Encrypt YR2",
          subject: "CN=swiftpkg-cdn.com",
          san: ["swiftpkg-cdn.com"],
          notBefore: "2026-12-02T23:40:05Z",
          notAfter: "2027-03-02T23:40:04Z",
          ctFirstSeen: "2026-12-02",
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
        domain: "lookwyse.com",
        registered: "2009-05-14",
        a: ["198.51.100.245"],
        asn: "AS64806 (Lookwyse Inc., US)",
        registrar: "MarkMonitor Inc.",
        registrant: "Lookwyse Inc.",
        nameServers: ["ns1.lookwyse.com", "ns2.lookwyse.com"],
        reputation: CLEAN,
        categories: ["Search engines and portals"],
      },
    ],
    ips: [
      {
        ip: "198.51.100.83",
        asn: "AS64794 (Halmstone Hosting LLC)",
        country: "United States",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated", note: "Hosting range" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
      {
        ip: "198.51.100.84",
        asn: "AS64795 (Ostrevia Networks s.r.o.)",
        country: "Czechia",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "suspicious", note: "Hosting range; serves MSI files on host names first seen in December 2026" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
    ],
    proxyTz: "GMT (UTC+0)",
    proxyLogs: [
      { spot: "e1", time: "2026-12-02 10:14:05", user: UA_, host: WA, clientIp: WA_IP, method: "GET", url: SEARCH_A, status: 200, bytes: 88412, action: "allowed", userAgent: EDGE_158, category: "Search Engines" },
      { spot: "e2", time: "2026-12-02 10:14:12", user: UA_, host: WA, clientIp: WA_IP, method: "GET", url: AD_A, status: 302, bytes: 612, location: MEETRO_DL_AD, referer: "https://www.lookwyse.com/", action: "allowed", userAgent: EDGE_158, category: "Search Engines" },
      { spot: "e3", time: "2026-12-02 10:14:13", user: UA_, host: WA, clientIp: WA_IP, method: "GET", url: MEETRO_DL_AD, status: 200, bytes: 47206, referer: "https://www.lookwyse.com/", action: "allowed", userAgent: EDGE_158, category: "Online Meetings" },
      { spot: "e4", time: "2026-12-02 10:14:31", user: UA_, host: WA, clientIp: WA_IP, method: "GET", url: VENDOR_MSI, status: 200, bytes: VENDOR_BYTES, referer: "https://meetro.io/", action: "allowed", userAgent: EDGE_158, category: "Online Meetings" },
      { spot: "e5", time: "2026-12-07 15:41:02", user: UK, host: WK, clientIp: WK_IP, method: "GET", url: SEARCH_K, status: 200, bytes: 91377, action: "allowed", userAgent: EDGE, category: "Search Engines" },
      { spot: "e6", time: "2026-12-07 15:41:09", user: UK, host: WK, clientIp: WK_IP, method: "GET", url: AD_K, status: 302, bytes: 618, location: PAGE_K, referer: "https://www.lookwyse.com/", action: "allowed", userAgent: EDGE, category: "Search Engines" },
      { spot: "e7", time: "2026-12-07 15:41:10", user: UK, host: WK, clientIp: WK_IP, method: "GET", url: PAGE_K, status: 200, bytes: 9241, referer: "https://www.lookwyse.com/", action: "allowed", userAgent: EDGE, category: "Uncategorized" },
      { spot: "e8", time: "2026-12-07 15:41:10", user: UK, host: WK, clientIp: WK_IP, method: "GET", url: CSS, status: 200, bytes: 18866, referer: PAGE_K, action: "allowed", userAgent: EDGE, category: "Uncategorized" },
      { spot: "e9", time: "2026-12-07 15:41:11", user: UK, host: WK, clientIp: WK_IP, method: "GET", url: MARK, status: 200, bytes: 2258, referer: PAGE_K, action: "allowed", userAgent: EDGE, category: "Uncategorized" },
      { spot: "e10", time: "2026-12-08 08:56:48", user: U, host: WS, clientIp: WS_IP, method: "GET", url: APP_CHECK, status: 200, bytes: 388, action: "allowed", userAgent: MEETRO_APP, category: "Online Meetings" },
      { spot: "e11", time: "2026-12-08 08:58:06", user: U, host: WS, clientIp: WS_IP, method: "GET", url: SEARCH_V, status: 200, bytes: 90214, action: "allowed", userAgent: EDGE, category: "Search Engines" },
      { spot: "e12", time: "2026-12-08 08:58:14", user: U, host: WS, clientIp: WS_IP, method: "GET", url: AD_V, status: 302, bytes: 615, location: PAGE, referer: "https://www.lookwyse.com/", action: "allowed", userAgent: EDGE, category: "Search Engines" },
      { spot: "e13", time: "2026-12-08 08:58:15", user: U, host: WS, clientIp: WS_IP, method: "GET", url: PAGE, status: 200, bytes: 9287, referer: "https://www.lookwyse.com/", action: "allowed", userAgent: EDGE, category: "Uncategorized" },
      { spot: "e14", time: "2026-12-08 08:58:15", user: U, host: WS, clientIp: WS_IP, method: "GET", url: CSS, status: 200, bytes: 18841, referer: PAGE, action: "allowed", userAgent: EDGE, category: "Uncategorized" },
      { spot: "e15", time: "2026-12-08 08:58:16", user: U, host: WS, clientIp: WS_IP, method: "GET", url: MARK, status: 200, bytes: 2263, referer: PAGE, action: "allowed", userAgent: EDGE, category: "Uncategorized" },
      { spot: "e16", time: "2026-12-08 08:58:16", user: U, host: WS, clientIp: WS_IP, method: "GET", url: ICON, status: 200, bytes: 4398, referer: PAGE, action: "allowed", userAgent: EDGE, category: "Uncategorized" },
      { spot: "e17", time: "2026-12-08 08:59:02", user: U, host: WS, clientIp: WS_IP, method: "GET", url: GET, status: 302, bytes: 421, location: FILE, referer: PAGE, action: "allowed", userAgent: EDGE, category: "Uncategorized" },
      { spot: "e18", time: "2026-12-08 08:59:03", user: U, host: WS, clientIp: WS_IP, method: "GET", url: FILE, status: 200, bytes: FILE_BYTES + 389, referer: `${SITE}/`, action: "allowed", userAgent: EDGE, category: "Uncategorized" },
      { spot: "e19", time: "2026-12-08 09:06:12", user: U, host: WS, clientIp: WS_IP, method: "GET", url: DESK, status: 200, bytes: 23518, action: "allowed", userAgent: EDGE, category: "Business" },
    ],
    endpointEvents: {
      source: "Microsoft Defender for Endpoint (device timeline, HRB-NB-0213, 08:55 to 09:20; repeat connections of one process to one address are folded into their first row)",
      tz: "GMT (UTC+0)",
      rows: [
        { spot: "e20", time: "2026-12-08 08:56:41", host: WS, user: U, kind: "process", action: "ProcessCreated", process: "meetro.exe", parent: "explorer.exe", commandLine: "\"C:\\Program Files\\meetro\\meetro.exe\"", path: "C:\\Program Files\\meetro\\meetro.exe" },
        { spot: "e21", time: "2026-12-08 08:56:48", host: WS, user: U, kind: "network", action: "ConnectionSuccess", process: "meetro.exe", remote: "192.0.2.80:443" },
        { spot: "e22", time: "2026-12-08 08:58:01", host: WS, user: U, kind: "process", action: "ProcessCreated", process: "msedge.exe", parent: "explorer.exe", commandLine: "\"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe\"" },
        { spot: "e23", time: "2026-12-08 08:59:03", host: WS, user: U, kind: "file", action: "FileCreated", process: "msedge.exe", path: `${DL}\\Unconfirmed 418273.crdownload` },
        { spot: "e24", time: "2026-12-08 08:59:09", host: WS, user: U, kind: "file", action: "FileRenamed", process: "msedge.exe", path: `${DL}\\${FILE_NAME}`, sha256: FILE_SHA256 },
        { spot: "e25", time: "2026-12-08 08:59:27", host: WS, user: U, kind: "file", action: "SmartScreenAppWarning", process: "smartscreen.exe", parent: "svchost.exe", path: `${DL}\\${FILE_NAME}`, sha256: FILE_SHA256 },
      ],
    },
    businessRecords: [
      // Wave O (R9 specialist): the explicit hunts that prove the installer never ran, beyond the timeline window.
      {
        spot: "e30",
        system: "Microsoft Defender XDR (advanced hunting, DeviceProcessEvents)",
        title: `DeviceProcessEvents | where DeviceName == "hrb-nb-0213" and Timestamp > datetime(2026-12-08T08:59:00Z) | where FileName =~ "msiexec.exe" or ProcessCommandLine has "${FILE_NAME}" or InitiatingProcessCommandLine has "${FILE_NAME}"`,
        fields: [
          { k: "Run", v: "2026-12-08 09:31 GMT, by the SOC" },
          { k: "Time range", v: "2026-12-08 08:59:00 to 09:31:00 GMT" },
          { k: "Results", v: "0 rows" },
        ],
      },
      {
        spot: "e31",
        system: "Microsoft Defender XDR (advanced hunting, DeviceEvents)",
        title: `DeviceEvents | where DeviceName == "hrb-nb-0213" and Timestamp > datetime(2026-12-08T08:59:00Z) | where ActionType in ("SmartScreenAppWarning", "SmartScreenUserOverride")`,
        fields: [
          { k: "Run", v: "2026-12-08 09:31 GMT, by the SOC" },
          { k: "Time range", v: "2026-12-08 08:59:00 to 09:31:00 GMT" },
          { k: "Results", v: "1 row" },
          { k: "Row 1", v: `2026-12-08T08:59:27Z, ActionType SmartScreenAppWarning, FileName ${FILE_NAME}, FolderPath ${DL}, InitiatingProcessFileName smartscreen.exe` },
          { k: "SmartScreenUserOverride", v: "No rows" },
        ],
      },
      {
        spot: "e26",
        system: "Microsoft Defender XDR (advanced hunting, DeviceFileEvents)",
        title: `DeviceFileEvents | where DeviceName == "hrb-nb-0213" and FileName endswith ".msi" (8 Dec)`,
        fields: [
          { k: "Timestamp", v: "2026-12-08T08:59:09.6120418Z (08:59:09 GMT)" },
          { k: "DeviceName", v: "hrb-nb-0213" },
          { k: "ActionType", v: "FileRenamed" },
          { k: "FileName", v: FILE_NAME },
          { k: "FolderPath", v: `${DL}\\${FILE_NAME}` },
          { k: "PreviousFileName", v: "Unconfirmed 418273.crdownload" },
          { k: "SHA1", v: FILE_SHA1 },
          { k: "FileSize", v: String(FILE_BYTES) },
          { k: "FileOriginUrl", v: FILE },
          { k: "FileOriginReferrerUrl", v: `${SITE}/` },
          { k: "FileOriginIP", v: "198.51.100.84" },
          { k: "InitiatingProcessFileName", v: "msedge.exe" },
          { k: "InitiatingProcessAccountUpn", v: `${U}@hrimberg.is` },
        ],
      },
      {
        spot: "e27",
        system: "Microsoft Defender XDR (advanced hunting, DeviceFileCertificateInfo)",
        title: `DeviceFileCertificateInfo | where SHA1 == "${FILE_SHA1}"`,
        fields: [
          { k: "Timestamp", v: "2026-12-08T08:59:27.2039915Z (08:59:27 GMT)" },
          { k: "DeviceName", v: "hrb-nb-0213" },
          { k: "SHA1", v: FILE_SHA1 },
          { k: "IsSigned", v: "true" },
          { k: "SignatureType", v: "Embedded" },
          { k: "Signer", v: "Penlowe Systems Ltd" },
          { k: "SignerHash", v: "0156c0e71352a807ef151f92a9ef491d70f80e3a" },
          { k: "Issuer", v: "Sectigo Public Code Signing CA EV R36" },
          { k: "IssuerHash", v: "4ea0bedc31cc50de6fdccfc02d32db7ca50ddec0" },
          { k: "CertificateSerialNumber", v: "3620d5d858772da55d2d34e27a3e7991" },
          { k: "CertificateCreationTime", v: "2026-11-19T00:00:00Z" },
          { k: "CertificateExpirationTime", v: "2027-11-19T23:59:59Z" },
          { k: "CertificateCountersignatureTime", v: "2026-12-02T22:51:36Z" },
          { k: "IsTrusted", v: "true" },
          { k: "IsRootSignerMicrosoft", v: "false" },
        ],
      },
      {
        spot: "e28",
        system: "Microsoft Defender XDR (advanced hunting, DeviceFileCertificateInfo)",
        title: `DeviceFileCertificateInfo | where SHA1 == "${VENDOR_SHA1}" | take 1`,
        fields: [
          { k: "Timestamp", v: "2026-12-07T15:52:40.8817302Z (15:52:40 GMT)" },
          { k: "DeviceName", v: "hrb-nb-0178" },
          { k: "SHA1", v: VENDOR_SHA1 },
          { k: "IsSigned", v: "true" },
          { k: "SignatureType", v: "Embedded" },
          { k: "Signer", v: "Meetro Inc." },
          { k: "SignerHash", v: "c92fd9f6da1a9f1652e03bf26104fdc7e2b115ba" },
          { k: "Issuer", v: "DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1" },
          { k: "IssuerHash", v: "a3ed9db052b7f1f8f7d5d6700bc48825348134c3" },
          { k: "CertificateSerialNumber", v: "c3462f512205f0b7fe2039c45223d378" },
          { k: "CertificateCreationTime", v: "2025-06-10T00:00:00Z" },
          { k: "CertificateExpirationTime", v: "2027-06-09T23:59:59Z" },
          { k: "CertificateCountersignatureTime", v: "2026-11-30T17:04:12Z" },
          { k: "IsTrusted", v: "true" },
          { k: "IsRootSignerMicrosoft", v: "false" },
        ],
      },
      {
        spot: "e29",
        system: "Microsoft Intune (Apps, Windows)",
        title: "meetro for Windows 6.4.2 (line-of-business app)",
        fields: [
          { k: "Publisher", v: "Meetro Inc." },
          { k: "App package", v: `meetro-6.4.2-x64.msi, ${VENDOR_BYTES.toLocaleString("en-US")} bytes, SHA-1 ${VENDOR_SHA1}, SHA-256 ${VENDOR_SHA256}` },
          { k: "Package source", v: `Downloaded by a.sveinsdottir (IT) on 2026-12-02 from ${VENDOR_MSI}; uploaded 2026-12-02 11:05` },
          { k: "Assignment", v: "All staff devices: available in Company Portal from 2026-12-03 09:00; required, install deadline 2026-12-09 18:00" },
          { k: "In-app updates", v: "Turned off by policy (meetro is updated through Intune)" },
          { k: "Install status, HRB-NB-0178 (k.brynjarsson)", v: "Installed 2026-12-07 15:52 (from Company Portal)" },
          { k: "Install status, HRB-NB-0213 (v.hallbjornsdottir)", v: "Not installed; meetro 6.3.9 present; device last check-in 2026-12-08 08:01; required deadline not reached" },
          { k: "Install status, all devices", v: "112 installed, 54 not installed (deadline not reached), 0 failed" },
        ],
      },
    ],
  },
};
