import type { PhishCase } from "../types";

const DEVICE = "https://sso.isbrevik.no/realms/staff/device?user_code=BXQT-MZRW";
// R5: the mail carries a public short link; only the redirect shows where it opens.
const CHECKIN = "https://sniplink.cc/Rk4mT9";
const MEETRO = "https://meetro.io/j/58204917";
const SITE = "https://www.larnmoor-congress.co.uk/";
const SUBJECT = "Session 3 speakers: short check-in today at 09:50 CET";

const KEY =
  "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArzwsZ19koSDMuPzG2QS9fgL6aO/or+fuYE7SRkxrpi4gRdQwSXluzy/iINU9nAHuryhjo1K1fdIRXcEsVv6PQ8o0laGNwT6iOMOBf/INGNRbNbGCxVvG98UTnZvABymbCNwpXK7LejfuC7gqXL/+5jmEERsW8AikI+LUFscuyLm64nDhe0v5CrO/DI+p2+8nR8TI1vKA28X3d+gM31Sf4KLK8cbB1VRoaRMdZq9sSW1whI1UJQtPULvwsVeyXkJ2l3k+k/QgoyEaSdifXGOcF2vI7gv1Soyl1I8n3vT/8fTgi625jJM3MJZOtfTMwzVrLkplyfe9b6QwEQjrY5WtYQIDAQAB";

const FF = "Mozilla/5.0 (X11; Linux x86_64; rv:161.0) Gecko/20100101 Firefox/161.0";
const CHROME_WIN = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";
const SAFARI_MAC = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.1 Safari/605.1.15";
const PY = "python-requests/2.32.3";
const URLLIB = "Python-urllib/3.12";
const PANEL = "roompanel-agent/3.8.2 (Linux armv7l)";
const WEBMAIL = "GuzzleHttp/7";

const CAMPUS = "Isbrevik campus network";
const VPS = { clientIp: "203.0.113.241", asn: "AS64683 (Kolsvik Datacenter AB)", location: "Stockholm, SE", userAgent: PY };
const LAPTOP = { clientIp: "10.71.14.37", location: CAMPUS, userAgent: FF };
const MAIL_SCOPE = "openid email imap smtp offline_access";

// mail.log on mailstore1 (Dovecot 2.3 IMAP) and mx1 (Postfix submission), BSD syslog stamps in CET.
const DV = (t: string, msg: string) => `Dec  8 ${t} mailstore1 dovecot: ${msg}`;
const PF = (t: string, prog: string, pid: number, msg: string) => `Dec  8 ${t} mx1 postfix/${prog}[${pid}]: ${msg}`;
const LIP = "lip=10.71.1.12";
const VPS_IP = "203.0.113.241";
const WEBMAIL_IP = "10.71.2.15";
const imapLogin = (user: string, rip: string, mpid: number, session: string) =>
  `imap-login: Login: user=<${user}>, method=XOAUTH2, rip=${rip}, ${LIP}, mpid=${mpid}, TLS, session=<${session}>`;
const imapOut = (user: string, mpid: number, session: string, v: { in: number; out: number; hdr: number; hdrBytes: number; body: number; bodyBytes: number }) =>
  `imap(${user})<${mpid}><${session}>: Disconnected: Logged out in=${v.in} out=${v.out} deleted=0 expunged=0 trashed=0 hdr_count=${v.hdr} hdr_bytes=${v.hdrBytes} body_count=${v.body} body_bytes=${v.bodyBytes}`;

const CLEAN = [
  { engine: "Arclight", verdict: "clean" as const },
  { engine: "Vigilo", verdict: "clean" as const },
  { engine: "Northwatch", verdict: "clean" as const },
  { engine: "Kestrel", verdict: "clean" as const },
  { engine: "Bastion", verdict: "clean" as const },
];

export const case_: PhishCase = {
  id: "speakers-checkin-invite",
  title: "Workshop speakers' check-in invitation",
  channel: "email",
  level: "expert",
  org: { name: "Isbrevik Polar Institute", sector: "Research institute (polar and sea-ice research)", country: "Norway", size: "about 260 staff", mailPlatform: "Self-hosted Postfix with rspamd and Dovecot; Keycloak single sign-on (realm staff)", domain: "isbrevik.no" },
  brief:
    "h.brennvik (researcher, Sea Ice group) sent this message to soc@isbrevik.no at 10:21 with a note: \"This came from the workshop organiser this morning. " +
    "I used the room check-in for C1.05 a little before ten. " +
    "Is the invitation all right, and should I tell the organiser?\" " +
    "Decide what it is, mark what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Ailsa Corrigall",
    fromAddress: "a.corrigall@larnmoor-congress.co.uk",
    fromSpot: "s1",
    to: "h.brennvik@isbrevik.no",
    date: "Tue 08/12/2026 09:42",
    dateSpot: "s3",
    subject: SUBJECT,
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "EXTERNAL: This email comes from outside Isbrevik Polar Institute. Be careful with links, attachments and sign-in requests." },
    ],
    body: [
      { t: "p", inl: [{ t: "spot", spot: "s5", text: "Dear Hedda," }] },
      { t: "p", inl: [
        "Ahead of the Arctic Sea Ice Data Workshop in February, we are holding a ",
        { t: "spot", spot: "s6", text: "short check-in for the session 3 speakers this morning" },
        " to agree the running order and test screen sharing from your rooms. ",
        { t: "spot", spot: "s7", text: "It starts at 09:50 CET and takes about 20 minutes." },
      ] },
      { t: "p", inl: ["Joining from your laptop: meetro meeting ", { t: "link", spot: "s8", text: MEETRO, href: MEETRO }, " (Meeting ID 582 049 17)"] },
      { t: "p", inl: [
        "Joining from a meeting room at Isbrevik: ",
        { t: "spot", spot: "s9", text: "open the room check-in link below on your laptop and follow the steps there. The room screen then joins the session." },
      ] },
      { t: "p", inl: ["Room check-in: ", { t: "link", spot: "s10", text: CHECKIN, href: CHECKIN }] },
      { t: "p", inl: [{ t: "spot", spot: "s11", text: "The check-in link is set up for this morning's session only." }] },
      { t: "p", inl: [{ t: "spot", spot: "s13", text: "Looking forward to seeing you there," }] },
      { t: "p", inl: [
        { t: "spot", spot: "s14", text: "Ailsa Corrigall" }, " | Programme Coordinator, Arctic Sea Ice Data Workshop 2027",
      ] },
      { t: "small", inl: [
        { t: "spot", spot: "s15", text: "Larnmoor Congress Services Ltd, Edinburgh | +44 131 496 0582" }, " | ",
        { t: "link", spot: "s16", text: "www.larnmoor-congress.co.uk", href: SITE },
      ] },
    ],
    headerSpots: [
      { spot: "h5", header: "Authentication-Results", match: "mx1.isbrevik.no" },
      { spot: "h1", header: "Return-Path", match: "a.corrigall@larnmoor-congress.co.uk" },
      { spot: "h2", header: "Received", match: "mail.larnmoor-congress.co.uk [203.0.113.236]" },
      { spot: "h3", header: "DKIM-Signature", match: "d=larnmoor-congress.co.uk" },
      { spot: "h4", header: "User-Agent", match: "Roundcube Webmail/1.6.12" },
    ],
    reportedBy: "h.brennvik@isbrevik.no, forwarded as an attachment to soc@isbrevik.no, Tue 08/12/2026 10:21",
    rawHeaders: `Return-Path: <a.corrigall@larnmoor-congress.co.uk>
Delivered-To: h.brennvik@isbrevik.no
Received: from mx1.isbrevik.no ([10.71.1.11])
	by mailstore1.isbrevik.no with LMTP
	id WR5acCQL0hlZtbiU8pNvpg
	(envelope-from <a.corrigall@larnmoor-congress.co.uk>)
	for <h.brennvik@isbrevik.no>; Tue, 08 Dec 2026 09:42:05 +0100
X-Rspamd-Queue-Id: 4jkCBh0nRXzCWmx
X-Rspamd-Server: mx1
X-Spamd-Bar: --
Received: from mail.larnmoor-congress.co.uk (mail.larnmoor-congress.co.uk [203.0.113.236])
	(using TLSv1.3 with cipher TLS_AES_256_GCM_SHA384 (256/256 bits)
	 key-exchange X25519 server-signature RSA-PSS (2048 bits) server-digest SHA256)
	(No client certificate requested)
	by mx1.isbrevik.no (Postfix) with ESMTPS id 4jkCBh0nRXzCWmx
	for <h.brennvik@isbrevik.no>; Tue,  8 Dec 2026 09:42:04 +0100 (CET)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=larnmoor-congress.co.uk;
	s=mail2026; t=1796719321;
	bh=a9y/54VIImAYIFRgQb32BqAq2f+7Gza1ZuWEWWhMJfs=;
	h=Date:From:To:Subject:From;
	b=CX0axJq693dwRNlofyjmvqHwe6fJh+Ty3aYxdoqz0Ws5ysPkOSPw4O2UusDhrVfVXvpEfQ9xk4GOfj
	 b3hnw9dAcjBKA3zw0I9HL0F0LVpKAQRtPUMBIm7QQm0C02Em+teAK4EHKbkICzOy5CRo1JeP9bn6AR
	 mYQM6M0S5pCpDXLQW1nrOQv0zpSm0/LhwLTkbkZfODF7JjwAv93zuJ0PZUouY/s3Sjh0U0MA85gCVj
	 ic3TVaX7qDPg7D3KC6/D7kfTlx07E/QjuNMNSMuFV1ZC/4agPqNppTtsC+bceyufH0IxeEg6TfjfF+
	 Y0qLU1LPQNKMC95DGL8P26si+7ZQVQ==
Received: from webmail.larnmoor-congress.co.uk (localhost [127.0.0.1])
	by mail.larnmoor-congress.co.uk (Postfix) with ESMTPSA id 4jkCBf1Bzbzn0FK
	for <h.brennvik@isbrevik.no>; Tue,  8 Dec 2026 08:42:02 +0000 (GMT)
MIME-Version: 1.0
Date: Tue, 08 Dec 2026 08:42:01 +0000
From: Ailsa Corrigall <a.corrigall@larnmoor-congress.co.uk>
To: Hedda Brennvik <h.brennvik@isbrevik.no>
Subject: ${SUBJECT}
Message-ID: <70d4ba5f6572de3ce9838bfe184a7eeb@larnmoor-congress.co.uk>
X-Sender: a.corrigall@larnmoor-congress.co.uk
User-Agent: Roundcube Webmail/1.6.12
Content-Type: text/plain; charset=US-ASCII;
	format=flowed
Content-Transfer-Encoding: 7bit`,
    gateway: {
      mxHop: "by mx1.isbrevik.no (Postfix)",
      authservId: "mx1.isbrevik.no",
      stamp: `Authentication-Results: mx1.isbrevik.no;
	dkim=pass header.d=larnmoor-congress.co.uk header.s=mail2026 header.b=CX0axJq6;
	spf=pass (mx1.isbrevik.no: domain of a.corrigall@larnmoor-congress.co.uk designates 203.0.113.236 as permitted sender) smtp.mailfrom=a.corrigall@larnmoor-congress.co.uk;
	dmarc=pass (policy=quarantine) header.from=larnmoor-congress.co.uk`,
    },
  },
  tools: {
    people: [
      { user: "h.brennvik", role: "Researcher, Sea Ice group (sent the message to the SOC)" },
      { user: "j.solbakk", role: "Sea-ice researcher" },
      { user: "e.mortensby", role: "Oceanographer" },
      { user: "k.aasen", role: "Glaciologist" },
    ],
    urls: [
      {
        url: CHECKIN,
        redirects: [
          { url: CHECKIN, status: 301 },
          { url: DEVICE, status: 200 },
        ],
        finalUrl: DEVICE,
        finalTitle: "Sign in to Isbrevik Polar Institute",
        httpRequests: [
          { method: "GET", url: CHECKIN, status: 301, note: "text/html, 0 bytes; Location: https://sso.isbrevik.no/realms/staff/device?user_code=BXQT-MZRW" },
          { method: "GET", url: DEVICE, status: 200, note: "text/html, 5.9 KB; Set-Cookie: AUTH_SESSION_ID for sso.isbrevik.no" },
        ],
        screenshotNote:
          "Sandbox run at 10:31. After the redirect, the Isbrevik sign-in layout with the heading 'Device Login'. A red line reads 'Invalid code, please try again.' above an empty box labelled " +
          "'Enter the code provided by your device and click Submit' and a Submit button. No password box on this page. Requests after the redirect: sso.isbrevik.no only.",
      },
      {
        url: DEVICE,
        finalUrl: DEVICE,
        finalTitle: "Sign in to Isbrevik Polar Institute",
        httpRequests: [
          { method: "GET", url: DEVICE, status: 200, note: "text/html, 5.9 KB; Set-Cookie: AUTH_SESSION_ID for sso.isbrevik.no" },
          { method: "GET", url: "https://sso.isbrevik.no/resources/r7k2q/login/isbrevik/css/login.css", status: 200, note: "text/css, 18 KB" },
          { method: "GET", url: "https://sso.isbrevik.no/resources/r7k2q/login/isbrevik/img/isbrevik-logo.svg", status: 200, note: "image/svg+xml, 4 KB" },
        ],
        screenshotNote:
          "Sandbox run at 10:31. The Isbrevik sign-in layout with the heading 'Device Login'. A red line reads 'Invalid code, please try again.' above an empty box labelled " +
          "'Enter the code provided by your device and click Submit' and a Submit button. No password box on this page. Every request went to sso.isbrevik.no.",
      },
      {
        url: MEETRO,
        finalUrl: MEETRO,
        finalTitle: "Session 3 speakers check-in | meetro",
        httpRequests: [
          { method: "GET", url: MEETRO, status: 200, note: "text/html, 41 KB" },
          { method: "GET", url: "https://assets.meetro.io/web/join.7c1e.js", status: 200, note: "application/javascript, 312 KB" },
        ],
        screenshotNote:
          "Sandbox run at 10:31. A white meetro page with the meeting title 'Session 3 speakers check-in' and the line 'Waiting for the host to start this meeting'. " +
          "A box asks for a display name. Every request went to meetro.io and assets.meetro.io.",
      },
      {
        url: SITE,
        finalUrl: SITE,
        finalTitle: "Larnmoor Congress Services | Conferences and scientific meetings",
        httpRequests: [
          { method: "GET", url: SITE, status: 200, note: "text/html, 38 KB; Server: nginx" },
          { method: "GET", url: "https://www.larnmoor-congress.co.uk/assets/site.css", status: 200, note: "text/css, 9 KB" },
        ],
        screenshotNote:
          "A plain company site with a list of upcoming events. The first entry reads 'Arctic Sea Ice Data Workshop 2027, 3 to 5 February 2027' with a 'Programme' link. " +
          "The contact block gives an Edinburgh address and +44 131 496 0582.",
      },
    ],
    domains: [
      {
        domain: "sniplink.cc",
        registered: "2019-06-21",
        registrar: "Dynadot Inc",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.dynadot.com", "ns2.dynadot.com"],
        a: ["198.51.100.152"],
        asn: "AS64539 (Corvex Hosting LLC, US)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "clean", note: "Public URL shortener; destinations vary" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["URL shortener"],
        firstSeen: "2019-07-02",
        cert: {
          issuer: "Let's Encrypt YR1",
          subject: "CN=sniplink.cc",
          san: ["sniplink.cc", "www.sniplink.cc"],
          notBefore: "2026-10-28T03:11:52Z",
          notAfter: "2027-01-26T03:11:51Z",
        },
      },
      {
        domain: "isbrevik.no",
        registered: "2002-04-16",
        registrar: "Domeneshop AS",
        registrant: "Isbrevik Polar Institute",
        nameServers: ["ns1.isbrevik.no", "ns2.isbrevik.no"],
        mx: ["10 mx1.isbrevik.no"],
        spf: "v=spf1 ip4:203.0.113.235 -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@isbrevik.no",
        a: ["203.0.113.234"],
        asn: "AS64686 (Isbrevik Polar Institute, NO)",
        reputation: CLEAN,
        categories: ["Education", "Science and research"],
        firstSeen: "2002-05-03",
      },
      {
        domain: "sso.isbrevik.no",
        a: ["203.0.113.239"],
        asn: "AS64686 (Isbrevik Polar Institute, NO)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Science and research"],
        firstSeen: "2019-08-26",
        cert: {
          issuer: "GEANT TLS RSA 1",
          subject: "CN=sso.isbrevik.no",
          san: ["sso.isbrevik.no"],
          notBefore: "2026-09-14T07:12:09Z",
          notAfter: "2027-03-31T07:12:08Z",
          ctFirstSeen: "2026-09-14",
        },
      },
      {
        domain: "larnmoor-congress.co.uk",
        registered: "2013-10-02",
        registrar: "Tucows Domains Inc.",
        registrant: "Larnmoor Congress Services Ltd",
        nameServers: ["ns1.larnmoor-congress.co.uk", "ns2.larnmoor-congress.co.uk"],
        mx: ["10 mail.larnmoor-congress.co.uk"],
        spf: "v=spf1 ip4:203.0.113.236 -all",
        dmarc: "v=DMARC1; p=quarantine; rua=mailto:dmarc@larnmoor-congress.co.uk",
        a: ["203.0.113.237"],
        asn: "AS64684 (Brackenfold Hosting Ltd, GB)",
        reputation: CLEAN,
        categories: ["Business", "Events and conferences"],
        firstSeen: "2013-11-20",
        cert: {
          issuer: "Let's Encrypt YR1",
          subject: "CN=www.larnmoor-congress.co.uk",
          san: ["larnmoor-congress.co.uk", "www.larnmoor-congress.co.uk"],
          notBefore: "2026-11-02T04:31:55Z",
          notAfter: "2027-01-31T04:31:54Z",
          ctFirstSeen: "2026-11-02",
        },
        dkim: [{ selector: "mail2026", record: `v=DKIM1; k=rsa; p=${KEY}` }],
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
    ],
    ips: [
      {
        ip: "203.0.113.236",
        asn: "AS64684 (Brackenfold Hosting Ltd, GB)",
        country: "United Kingdom",
        rdns: "mail.larnmoor-congress.co.uk",
        reputation: CLEAN,
      },
      {
        ip: "203.0.113.241",
        asn: "AS64683 (Kolsvik Datacenter AB, SE)",
        country: "Sweden",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "suspicious", note: "VPS hosting range; address leased 2026-11-27" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
      {
        ip: "203.0.113.238",
        asn: "AS64685 (Vidtnett AS, NO)",
        country: "Norway",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "unrated", note: "Residential broadband range" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
    ],
    messageTrace: { recipients: 3, delivered: 3 },
    mailboxSearch: {
      tz: "CET (UTC+1)",
      rows: [
        { spot: "e1", time: "2026-12-08 09:42:04", recipient: "h.brennvik@isbrevik.no", sender: "a.corrigall@larnmoor-congress.co.uk", subject: SUBJECT, status: "Delivered (inbox)", messageId: "<70d4ba5f6572de3ce9838bfe184a7eeb@larnmoor-congress.co.uk>" },
        { spot: "e2", time: "2026-12-08 09:43:21", recipient: "j.solbakk@isbrevik.no", sender: "a.corrigall@larnmoor-congress.co.uk", subject: SUBJECT, status: "Delivered (inbox)", messageId: "<2307adb4ca799d766b12c65f0959391b@larnmoor-congress.co.uk>" },
        { spot: "e3", time: "2026-12-08 09:44:40", recipient: "e.mortensby@isbrevik.no", sender: "a.corrigall@larnmoor-congress.co.uk", subject: SUBJECT, status: "Delivered (inbox)", messageId: "<fdef1f68551a03dddc5cd4cff5e8dafc@larnmoor-congress.co.uk>" },
        { spot: "e4", time: "2026-11-19 15:06:14", recipient: "h.brennvik@isbrevik.no", sender: "a.corrigall@larnmoor-congress.co.uk", subject: "Arctic Sea Ice Data Workshop 2027: registration confirmed", status: "Delivered (inbox)", messageId: "<9074e3f60269e3d9d3af827ec1baf5b7@larnmoor-congress.co.uk>", open: "m1" },
        { spot: "e5", time: "2026-11-19 15:06:16", recipient: "j.solbakk@isbrevik.no", sender: "a.corrigall@larnmoor-congress.co.uk", subject: "Arctic Sea Ice Data Workshop 2027: registration confirmed", status: "Delivered (inbox)", messageId: "<a5380cb788ae497a8562c1aafb7c353a@larnmoor-congress.co.uk>" },
        { spot: "e53", time: "2026-11-19 15:06:19", recipient: "k.aasen@isbrevik.no", sender: "a.corrigall@larnmoor-congress.co.uk", subject: "Arctic Sea Ice Data Workshop 2027: registration confirmed", status: "Delivered (inbox)", messageId: "<0a01518bea9562e5e867a37cb56bb8f3@larnmoor-congress.co.uk>" },
      ],
      messages: [
        {
          id: "m1",
          from: "Ailsa Corrigall <a.corrigall@larnmoor-congress.co.uk>",
          to: "Hedda Brennvik <h.brennvik@isbrevik.no>",
          date: "Thu, 19 Nov 2026 14:06:12 +0000",
          subject: "Arctic Sea Ice Data Workshop 2027: registration confirmed",
          rawHeaders: `Return-Path: <a.corrigall@larnmoor-congress.co.uk>
Delivered-To: h.brennvik@isbrevik.no
Received: from mx1.isbrevik.no ([10.71.1.11])
	by mailstore1.isbrevik.no with LMTP
	id k8PHZo7FBljhNhlsoSxYde
	(envelope-from <a.corrigall@larnmoor-congress.co.uk>)
	for <h.brennvik@isbrevik.no>; Thu, 19 Nov 2026 15:06:15 +0100
X-Rspamd-Queue-Id: 4jVgHV1fp1z8Rqx
X-Rspamd-Server: mx1
X-Spamd-Bar: --
Authentication-Results: mx1.isbrevik.no;
	dkim=pass header.d=larnmoor-congress.co.uk header.s=mail2026 header.b=JLV42Tx3;
	spf=pass (mx1.isbrevik.no: domain of a.corrigall@larnmoor-congress.co.uk designates 203.0.113.236 as permitted sender) smtp.mailfrom=a.corrigall@larnmoor-congress.co.uk;
	dmarc=pass (policy=quarantine) header.from=larnmoor-congress.co.uk
Received: from mail.larnmoor-congress.co.uk (mail.larnmoor-congress.co.uk [203.0.113.236])
	(using TLSv1.3 with cipher TLS_AES_256_GCM_SHA384 (256/256 bits)
	 key-exchange X25519 server-signature RSA-PSS (2048 bits) server-digest SHA256)
	(No client certificate requested)
	by mx1.isbrevik.no (Postfix) with ESMTPS id 4jVgHV1fp1z8Rqx
	for <h.brennvik@isbrevik.no>; Thu, 19 Nov 2026 15:06:14 +0100 (CET)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=larnmoor-congress.co.uk;
	s=mail2026; t=1795097172;
	bh=LpQog/9T3ncWinE7Jp3M+ueh/R8LBLgR/uWS8IRvbRE=;
	h=Date:From:To:Subject:From;
	b=JLV42Tx3TqeSrp32jW24IImFfjacdJiC6KDCLSWaBCqdB3rRfj715cCtddn+U9We0wk8rAXV+G8PKD
	 7o4uBeKQFHggoMwkhvraJm59/9lb7MJWmxWqXpixpw/lmH1IIt1WlpyHD4CtKJCJv3/HbVepH6usWI
	 Ii/Dei3bE4QHBgw5obRRpZGbuZE+WW59F8eMQu/cfpIajewThRYHn3Js4PK9es4Nq+Y/s0/2fbxNoL
	 BkYQ6H1gj0yVfZHqdicbnoPixIZqGPfH/uFzqX4NiRblgO/7Sis580G5G03RIuLOngUZQS6JKNayvaj
	 FrOMDB+rdeHjLKQEAASOoYFHqYwOw==
Received: from webmail.larnmoor-congress.co.uk (localhost [127.0.0.1])
	by mail.larnmoor-congress.co.uk (Postfix) with ESMTPSA id 4jVgHT6Skxz4Lmc
	for <h.brennvik@isbrevik.no>; Thu, 19 Nov 2026 14:06:13 +0000 (GMT)
MIME-Version: 1.0
Date: Thu, 19 Nov 2026 14:06:12 +0000
From: Ailsa Corrigall <a.corrigall@larnmoor-congress.co.uk>
To: Hedda Brennvik <h.brennvik@isbrevik.no>
Subject: Arctic Sea Ice Data Workshop 2027: registration confirmed
Message-ID: <9074e3f60269e3d9d3af827ec1baf5b7@larnmoor-congress.co.uk>
X-Sender: a.corrigall@larnmoor-congress.co.uk
User-Agent: Roundcube Webmail/1.6.12
Content-Type: text/plain; charset=US-ASCII;
	format=flowed
Content-Transfer-Encoding: 7bit`,
          body:
            "Dear Hedda,\n\n" +
            "Thank you for registering for the Arctic Sea Ice Data Workshop 2027 (3 to 5 February 2027). Your talk is in session 3, 'Observing first-year ice', on Thursday 4 February 2027.\n\n" +
            "Speakers' slides are due by 22 January. We will hold a short online check-in for each session's speakers in December and will send the date nearer the time.\n\n" +
            "Your invoice for the registration fee follows from our accounts team.\n\n" +
            "Best regards,\nAilsa Corrigall\nProgramme Coordinator, Arctic Sea Ice Data Workshop 2027\nLarnmoor Congress Services Ltd, Edinburgh\n+44 131 496 0582",
        },
      ],
    },
    signInLog: {
      source: "Keycloak sign-in events, realm staff (SIEM view; webmail refreshes its token every 5 minutes while a tab is open, and the view folds those REFRESH_TOKEN events into the latest one per session; user agent added from the sso.isbrevik.no front proxy log; '-' = no user on the event)",
      tz: "CET (UTC+1)",
      rows: [
        { spot: "e6", time: "2026-12-07 08:03:14", user: "h.brennvik", app: "webmail", eventType: "LOGIN (auth_method=openid-connect)", outcome: "success", ...LAPTOP, sessionId: "ef1b1045-7b0a-421d-90de-cb58bb2d8e32" },
        { spot: "e7", time: "2026-12-07 10:12:05", user: "-", app: "mail-cli", eventType: "OAUTH2_DEVICE_AUTH", outcome: "success", clientIp: "10.71.8.10", location: CAMPUS, userAgent: URLLIB },
        { spot: "e8", time: "2026-12-07 10:12:41", user: "j.solbakk", app: "mail-cli", eventType: "LOGIN (auth_method=openid-connect)", outcome: "success", clientIp: "10.71.16.88", location: CAMPUS, userAgent: CHROME_WIN, sessionId: "cea5629e-084a-42f0-80aa-5dbaecb410e8" },
        { spot: "e9", time: "2026-12-07 10:12:41", user: "j.solbakk", app: "mail-cli", resource: MAIL_SCOPE, eventType: "OAUTH2_DEVICE_VERIFY_USER_CODE", outcome: "success", clientIp: "10.71.16.88", location: CAMPUS, userAgent: CHROME_WIN, sessionId: "cea5629e-084a-42f0-80aa-5dbaecb410e8" },
        { spot: "e10", time: "2026-12-07 10:12:44", user: "j.solbakk", app: "mail-cli", resource: MAIL_SCOPE, eventType: "OAUTH2_DEVICE_CODE_TO_TOKEN (refresh_token_type=Offline)", outcome: "success", clientIp: "10.71.8.10", location: CAMPUS, userAgent: URLLIB, sessionId: "cea5629e-084a-42f0-80aa-5dbaecb410e8" },
        { spot: "e11", time: "2026-12-07 13:58:02", user: "-", app: "rooms-display", eventType: "OAUTH2_DEVICE_AUTH", outcome: "success", clientIp: "10.71.40.22", location: CAMPUS, userAgent: PANEL },
        { spot: "e12", time: "2026-12-07 13:58:37", user: "h.brennvik", app: "rooms-display", eventType: "LOGIN (auth_method=openid-connect)", outcome: "success", ...LAPTOP, sessionId: "ef1b1045-7b0a-421d-90de-cb58bb2d8e32" },
        { spot: "e13", time: "2026-12-07 13:58:37", user: "h.brennvik", app: "rooms-display", resource: "openid profile rooms", eventType: "OAUTH2_DEVICE_VERIFY_USER_CODE", outcome: "success", ...LAPTOP, sessionId: "ef1b1045-7b0a-421d-90de-cb58bb2d8e32" },
        { spot: "e14", time: "2026-12-07 13:58:41", user: "h.brennvik", app: "rooms-display", resource: "openid profile rooms", eventType: "OAUTH2_DEVICE_CODE_TO_TOKEN (refresh_token_type=Refresh)", outcome: "success", clientIp: "10.71.40.22", location: CAMPUS, userAgent: PANEL, sessionId: "ef1b1045-7b0a-421d-90de-cb58bb2d8e32" },
        { spot: "e54", time: "2026-12-07 17:36:52", user: "h.brennvik", app: "webmail", eventType: "REFRESH_TOKEN (refresh_token_type=Refresh)", outcome: "success", clientIp: "10.71.2.15", location: CAMPUS, userAgent: WEBMAIL, sessionId: "ef1b1045-7b0a-421d-90de-cb58bb2d8e32" },
        { spot: "e15", time: "2026-12-08 07:58:12", user: "h.brennvik", app: "webmail", eventType: "LOGIN (auth_method=openid-connect)", outcome: "success", ...LAPTOP, sessionId: "0754e9bc-9440-4503-a959-95cdaab13301" },
        { spot: "e16", time: "2026-12-08 08:21:40", user: "j.solbakk", app: "webmail", eventType: "LOGIN (auth_method=openid-connect)", outcome: "success", clientIp: "10.71.16.88", location: CAMPUS, userAgent: CHROME_WIN, sessionId: "c3ebb64c-3764-4ad4-a1d2-87478d8afa2a" },
        { spot: "e17", time: "2026-12-08 08:39:55", user: "e.mortensby", app: "webmail", eventType: "LOGIN (auth_method=openid-connect)", outcome: "success", clientIp: "203.0.113.238", asn: "AS64685 (Vidtnett AS)", location: "Tromso, NO", userAgent: SAFARI_MAC, sessionId: "78a4a1fc-f205-4534-9d54-7afb16dbc8a2" },
        { spot: "e18", time: "2026-12-08 09:41:52", user: "-", app: "mail-cli", eventType: "OAUTH2_DEVICE_AUTH", outcome: "success", ...VPS },
        { spot: "e19", time: "2026-12-08 09:43:09", user: "-", app: "mail-cli", eventType: "OAUTH2_DEVICE_AUTH", outcome: "success", ...VPS },
        { spot: "e20", time: "2026-12-08 09:44:27", user: "-", app: "mail-cli", eventType: "OAUTH2_DEVICE_AUTH", outcome: "success", ...VPS },
        // Wave O (R9 tier3): the device page reuses her live browser session (SSO cookie), as on Monday (e12, e13); a refresh
        // by webmail resets SSO Session Idle, so the session was alive. The offline session keeps the same id.
        { spot: "e21", time: "2026-12-08 09:47:31", user: "h.brennvik", app: "mail-cli", eventType: "LOGIN (auth_method=openid-connect)", outcome: "success", ...LAPTOP, sessionId: "0754e9bc-9440-4503-a959-95cdaab13301" },
        { spot: "e22", time: "2026-12-08 09:47:43", user: "h.brennvik", app: "mail-cli", resource: MAIL_SCOPE, eventType: "GRANT_CONSENT", outcome: "success", ...LAPTOP, sessionId: "0754e9bc-9440-4503-a959-95cdaab13301" },
        { spot: "e23", time: "2026-12-08 09:47:43", user: "h.brennvik", app: "mail-cli", resource: MAIL_SCOPE, eventType: "OAUTH2_DEVICE_VERIFY_USER_CODE", outcome: "success", ...LAPTOP, sessionId: "0754e9bc-9440-4503-a959-95cdaab13301" },
        { spot: "e24", time: "2026-12-08 09:47:46", user: "h.brennvik", app: "mail-cli", resource: MAIL_SCOPE, eventType: "OAUTH2_DEVICE_CODE_TO_TOKEN (refresh_token_type=Offline)", outcome: "success", ...VPS, sessionId: "0754e9bc-9440-4503-a959-95cdaab13301" },
        { spot: "e25", time: "2026-12-08 09:52:51", user: "h.brennvik", app: "mail-cli", resource: MAIL_SCOPE, eventType: "REFRESH_TOKEN (refresh_token_type=Offline)", outcome: "success", ...VPS, sessionId: "0754e9bc-9440-4503-a959-95cdaab13301" },
        { spot: "e26", time: "2026-12-08 09:53:10", user: "-", app: "mail-cli", eventType: "OAUTH2_DEVICE_CODE_TO_TOKEN_ERROR", outcome: "error: expired_oauth2_device_code", ...VPS },
        { spot: "e27", time: "2026-12-08 09:54:28", user: "-", app: "mail-cli", eventType: "OAUTH2_DEVICE_CODE_TO_TOKEN_ERROR", outcome: "error: expired_oauth2_device_code", ...VPS },
        { spot: "e28", time: "2026-12-08 10:02:56", user: "h.brennvik", app: "mail-cli", resource: MAIL_SCOPE, eventType: "REFRESH_TOKEN (refresh_token_type=Offline)", outcome: "success", ...VPS, sessionId: "0754e9bc-9440-4503-a959-95cdaab13301" },
        { spot: "e29", time: "2026-12-08 10:09:33", user: "e.mortensby", app: "webmail", eventType: "REFRESH_TOKEN (refresh_token_type=Refresh)", outcome: "success", clientIp: "10.71.2.15", location: CAMPUS, userAgent: WEBMAIL, sessionId: "78a4a1fc-f205-4534-9d54-7afb16dbc8a2" },
        { spot: "e30", time: "2026-12-08 10:13:02", user: "h.brennvik", app: "mail-cli", resource: MAIL_SCOPE, eventType: "REFRESH_TOKEN (refresh_token_type=Offline)", outcome: "success", ...VPS, sessionId: "0754e9bc-9440-4503-a959-95cdaab13301" },
        { spot: "e52", time: "2026-12-08 10:20:47", user: "h.brennvik", app: "webmail", eventType: "REFRESH_TOKEN (refresh_token_type=Refresh)", outcome: "success", clientIp: "10.71.2.15", location: CAMPUS, userAgent: WEBMAIL, sessionId: "0754e9bc-9440-4503-a959-95cdaab13301" },
        { spot: "e31", time: "2026-12-08 10:23:07", user: "h.brennvik", app: "mail-cli", resource: MAIL_SCOPE, eventType: "REFRESH_TOKEN (refresh_token_type=Offline)", outcome: "success", ...VPS, sessionId: "0754e9bc-9440-4503-a959-95cdaab13301" },
      ],
    },
    businessRecords: [
      {
        spot: "e32",
        system: "Keycloak admin console (realm staff)",
        title: "Client mail-cli",
        fields: [
          { k: "Client type", v: "OpenID Connect" },
          { k: "Client authentication", v: "Off (public client)" },
          { k: "OAuth 2.0 Device Authorization Grant", v: "On" },
          { k: "Consent required", v: "On" },
          { k: "Client scopes", v: "openid, email, imap, smtp (default); offline_access (optional)" },
          { k: "Description", v: "Terminal mail clients (mutt, aerc) on Linux workstations and the compute cluster login nodes (login1.hpc.isbrevik.no, 10.71.8.10). Tokens are accepted by Dovecot IMAP and Postfix submission (XOAUTH2)." },
          { k: "Owning team", v: "Research IT" },
          { k: "Created", v: "2024-03-11" },
        ],
      },
      {
        spot: "e33",
        system: "Keycloak admin console (realm staff)",
        title: "Client rooms-display",
        fields: [
          { k: "Client type", v: "OpenID Connect" },
          { k: "Client authentication", v: "Off (public client)" },
          { k: "OAuth 2.0 Device Authorization Grant", v: "On" },
          { k: "Consent required", v: "Off" },
          { k: "Client scopes", v: "openid, profile, rooms (default)" },
          { k: "Description", v: "Meeting-room screens (24 rooms, rooms network 10.71.40.0/24). The screen shows a code; the person who booked the room enters it on the staff device page of sso.isbrevik.no." },
          { k: "Owning team", v: "AV and Facilities" },
          { k: "Created", v: "2025-01-20" },
        ],
      },
      {
        spot: "e34",
        system: "Keycloak admin console (realm staff)",
        title: "Realm settings: Sessions, Tokens and User events",
        fields: [
          { k: "OAuth 2.0 Device Code Lifespan", v: "10 minutes" },
          { k: "OAuth 2.0 Device Polling Interval", v: "5 seconds" },
          { k: "Access Token Lifespan", v: "5 minutes" },
          { k: "SSO Session Idle", v: "30 minutes" },
          { k: "SSO Session Max", v: "10 hours" },
          { k: "Offline Session Idle", v: "30 days" },
          { k: "Saved user event types", v: "LOGIN, LOGIN_ERROR, LOGOUT, CODE_TO_TOKEN, REFRESH_TOKEN, GRANT_CONSENT, OAUTH2_DEVICE_AUTH, OAUTH2_DEVICE_VERIFY_USER_CODE, OAUTH2_DEVICE_CODE_TO_TOKEN, OAUTH2_DEVICE_CODE_TO_TOKEN_ERROR" },
        ],
      },
      {
        spot: "e35",
        system: "Room booking",
        title: "Bookings made by h.brennvik, 7 and 8 December 2026",
        fields: [
          { k: "Mon 7 Dec 2026, 13:30 to 15:00", v: "Seminar room B2.14 (room screen on the rooms network)" },
          { k: "Tue 8 Dec 2026", v: "No booking" },
        ],
      },
    ],
    auditLogs: [
      {
        source: "Dovecot and Postfix (/var/log/mail.log on mailstore1 and mx1), 2026-12-08 07:30 to 10:30, lines with user=, sasl_username= or from= for h.brennvik, j.solbakk, e.mortensby, or rip=203.0.113.241",
        tz: "CET (UTC+1)",
        format: "syslog",
        rows: [
          { spot: "e36", time: "2026-12-08 07:58:14", user: "h.brennvik", host: "mailstore1", ip: WEBMAIL_IP, event: "dovecot imap-login: Login", raw: DV("07:58:14", imapLogin("h.brennvik", WEBMAIL_IP, 40218, "aGx3r1sLtMcKRwIP")) },
          { spot: "e37", time: "2026-12-08 09:47:49", user: "h.brennvik", host: "mailstore1", ip: VPS_IP, event: "dovecot imap-login: Login", raw: DV("09:47:49", imapLogin("h.brennvik", VPS_IP, 48211, "Ns9Fq1sLPMvLx/H9")) },
          { spot: "e38", time: "2026-12-08 09:52:41", user: "h.brennvik", host: "mailstore1", event: "dovecot imap: Disconnected: Logged out", raw: DV("09:52:41", imapOut("h.brennvik", 48211, "Ns9Fq1sLPMvLx/H9", { in: 2918, out: 187402113, hdr: 1146, hdrBytes: 812337, body: 1146, bodyBytes: 186233918 })) },
          { spot: "e39", time: "2026-12-08 09:52:53", user: "h.brennvik", host: "mailstore1", ip: VPS_IP, event: "dovecot imap-login: Login", raw: DV("09:52:53", imapLogin("h.brennvik", VPS_IP, 48377, "7f0Wr1sL6sjLx/H9")) },
          { spot: "e40", time: "2026-12-08 09:53:01", user: "h.brennvik", host: "mailstore1", event: "dovecot imap: Disconnected: Logged out", raw: DV("09:53:01", imapOut("h.brennvik", 48377, "7f0Wr1sL6sjLx/H9", { in: 388, out: 6120, hdr: 0, hdrBytes: 0, body: 0, bodyBytes: 0 })) },
          { spot: "e41", time: "2026-12-08 10:02:58", user: "h.brennvik", host: "mailstore1", ip: VPS_IP, event: "dovecot imap-login: Login", raw: DV("10:02:58", imapLogin("h.brennvik", VPS_IP, 49012, "q3tAs1wLbMbLx/H9")) },
          { spot: "e42", time: "2026-12-08 10:03:06", user: "h.brennvik", host: "mailstore1", event: "dovecot imap: Disconnected: Logged out", raw: DV("10:03:06", imapOut("h.brennvik", 49012, "q3tAs1wLbMbLx/H9", { in: 402, out: 24817, hdr: 1, hdrBytes: 1893, body: 1, bodyBytes: 18422 })) },
          { spot: "e43", time: "2026-12-08 10:09:34", user: "e.mortensby", host: "mailstore1", ip: WEBMAIL_IP, event: "dovecot imap-login: Login", raw: DV("10:09:34", imapLogin("e.mortensby", WEBMAIL_IP, 49388, "c1n9t1wLBM0KRwIP")) },
          { spot: "e44", time: "2026-12-08 10:13:04", user: "h.brennvik", host: "mailstore1", ip: VPS_IP, event: "dovecot imap-login: Login", raw: DV("10:13:04", imapLogin("h.brennvik", VPS_IP, 49871, "Hb2eu1wL4sDLx/H9")) },
          { spot: "e45", time: "2026-12-08 10:13:11", user: "h.brennvik", host: "mailstore1", event: "dovecot imap: Disconnected: Logged out", raw: DV("10:13:11", imapOut("h.brennvik", 49871, "Hb2eu1wL4sDLx/H9", { in: 391, out: 6118, hdr: 0, hdrBytes: 0, body: 0, bodyBytes: 0 })) },
          { spot: "e46", time: "2026-12-08 10:20:48", user: "h.brennvik", host: "mailstore1", ip: WEBMAIL_IP, event: "dovecot imap-login: Login", raw: DV("10:20:48", imapLogin("h.brennvik", WEBMAIL_IP, 50417, "Pq8Kw1wLeMcKRwIP")) },
          { spot: "e47", time: "2026-12-08 10:21:13", user: "h.brennvik", host: "mx1", ip: WEBMAIL_IP, event: "postfix/submission/smtpd: client, sasl_username", raw: PF("10:21:13", "submission/smtpd", 30117, `4jkDGq3VmNzCWp7: client=webmail.isbrevik.no[${WEBMAIL_IP}], sasl_method=XOAUTH2, sasl_username=h.brennvik`) },
          { spot: "e48", time: "2026-12-08 10:21:13", user: "h.brennvik", host: "mx1", event: "postfix/qmgr: from", raw: PF("10:21:13", "qmgr", 1187, "4jkDGq3VmNzCWp7: from=<h.brennvik@isbrevik.no>, size=9874, nrcpt=1 (queue active)") },
          { spot: "e49", time: "2026-12-08 10:21:13", host: "mx1", event: "postfix/lmtp: to, status=sent", raw: PF("10:21:13", "lmtp", 30124, "4jkDGq3VmNzCWp7: to=<soc@isbrevik.no>, relay=mailstore1.isbrevik.no[10.71.1.12]:24, delay=0.21, delays=0.08/0.01/0.03/0.09, dsn=2.0.0, status=sent (250 2.0.0 <soc@isbrevik.no> kP2nHkQL0hlcrQAAfYbZTw Saved)") },
          { spot: "e50", time: "2026-12-08 10:23:08", user: "h.brennvik", host: "mailstore1", ip: VPS_IP, event: "dovecot imap-login: Login", raw: DV("10:23:08", imapLogin("h.brennvik", VPS_IP, 50566, "Wd5mx1wLjsXLx/H9")) },
          { spot: "e51", time: "2026-12-08 10:23:16", user: "h.brennvik", host: "mailstore1", event: "dovecot imap: Disconnected: Logged out", raw: DV("10:23:16", imapOut("h.brennvik", 50566, "Wd5mx1wLjsXLx/H9", { in: 405, out: 16164, hdr: 1, hdrBytes: 1288, body: 1, bodyBytes: 9471 })) },
        ],
      },
    ],
  },
};
