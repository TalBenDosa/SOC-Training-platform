import type { PhishCase } from "../types";

/**
 * Round 7, designer A. A page opened from a message in a Tripsela booking thread. Wave R (R11 playtest): the page sits on a
 * host named like a hosted payment page (pay.roomhold-checkout.com), so only WHOIS and the travel account settle it. The Tripsela look,
 * the tripsela.com DNS / WHOIS block and the help-centre URL are the ones set by how-it-works.
 */
const REF = "TS-6182-3407";
const PAGE = `https://pay.roomhold-checkout.com/r/${REF}/confirm?k=Hq7Zp2LwX9`;
const CSS = "https://pay.roomhold-checkout.com/assets/ts-pay.css";
const MARK = "https://pay.roomhold-checkout.com/assets/ts-mark.svg";
const ICON = "https://pay.roomhold-checkout.com/assets/ts-favicon.png";
const FORM = "https://holdcheck-api.top/v2/card/hold";
const HELP = "https://help.tripsela.com/";
const PRIVACY = "https://www.tripsela.com/legal/privacy";
const TERMS = "https://www.tripsela.com/legal/terms";
const MSGS = `https://www.tripsela.com/messages/${REF}`;
const MSGS_SIGNIN = `https://www.tripsela.com/signin?next=%2Fmessages%2F${REF}`;
const TRIP = `https://www.tripsela.com/trips/${REF}`;

const U = "m.kurowiecka";
const WS = "WIR-NB-0142";
const WS_IP = "10.20.4.142";
const EDGE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0";

const SUBJ_MSG = `New message from Hotel Lindtorp about your booking ${REF}`;
const SUBJ_MSG_B = "New message from Hotel Lindtorp about your booking TS-6182-5519";
const ID_MSG = "<tsm.6182340758.99af62df937d@mail.tripsela.com>";
const TS_KEY =
  "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAqOqNbrfCu9eYOczpzdIuciaKeJsqNoA+Z4hMF8jFixuXrqPWW2/oVr1pfVW+ci7YskbOz/BW5uDEB2h32a7wQezaLcYrWTDaFCric0uZUtJqR/DLxrXoZnmCQyt5C7EXY/Rpl27q2gf8szdvN8XPLJ76QpPC29rkOfWHSUEmh92BPfduatFOWuZLMyJLIVSrm95GvjT9VPYcRIOZf1ekwTneabUs5a2mat2Hvmod9owt5pV4czEEO+mCk8rt3GpDf/n0dBUm87nVcrFsWp8KjVuvzXgt/5M8zX6MNNCS92Nzl8ODcwW0BrrzpOr59U2Y/CM3wNANRfs/e95mLRPvcwIDAQAB";
const BOUNCE = "bounce+msg.6182340758@mail.tripsela.com";

const CLEAN = [
  { engine: "Arclight", verdict: "clean" as const },
  { engine: "Vigilo", verdict: "clean" as const },
  { engine: "Northwatch", verdict: "clean" as const },
  { engine: "Kestrel", verdict: "clean" as const },
  { engine: "Bastion", verdict: "clean" as const },
];

export const case_: PhishCase = {
  id: "booking-card-page",
  title: "Hotel booking page",
  channel: "web",
  level: "intermediate",
  org: { name: "Wirbonia", sector: "Acoustic panel and soundproofing manufacturer", country: "Poland", size: "about 230 staff", mailPlatform: "Google Workspace", domain: "wirbonia.pl" },
  brief:
    "m.kurowiecka (Export Sales Manager, laptop WIR-NB-0142) sent the service desk a page at 09:09 that she opened from a message about her hotel booking for next week's trip to Stockholm, and asked whether it is in order. " +
    "The page was replayed in the analysis browser. Decide what this is, mark what supports your decision and choose the response.",
  artifact: {
    kind: "web",
    url: PAGE,
    urlSpot: "s1",
    secure: true,
    tabTitle: "Confirm your booking | Tripsela",
    favicon: "t",
    faviconBrand: "tripsela",
    theme: { page: "#EAF4F6", text: "#12313A", font: "sans" },
    arrivedFrom:
      `Link in a message about booking ${REF} in her Tripsela account; Tripsela's email notice of that message reached her at 07:52. Sandbox replay 09:21.`,
    body: [
      { t: "brandmark", spot: "s2", brand: "tripsela", size: 26, align: "left" },
      { t: "hero", spot: "s3", bg: "#0E7490", color: "#FFFFFF", align: "left", inl: ["Confirm your card to keep your reservation"], sub: [`Booking ${REF} | Hotel Lindtorp, Stockholm`] },
      { t: "p", inl: [{ t: "spot", spot: "s4", text: "Dear Marta Kurowiecka," }] },
      { t: "table", rows: [
        [["Guest"], [{ t: "spot", spot: "s5", text: "Marta Kurowiecka, 1 adult" }]],
        [["Stay"], [{ t: "spot", spot: "s6", text: "Mon 14 Dec 2026 to Thu 17 Dec 2026 (3 nights)" }]],
        [["Room"], [{ t: "spot", spot: "s7", text: "1 x Superior Single Room, breakfast included" }]],
        [["Total"], [{ t: "spot", spot: "s8", text: "SEK 5,370, pay at the property" }]],
      ] },
      { t: "p", inl: [
        { t: "spot", spot: "s9", text: "The property could not verify the card that guarantees your stay." },
        " Please confirm the card details below so the property can keep your room.",
      ] },
      { t: "p", inl: [
        { t: "spot", spot: "s10", text: "Confirm within 24 hours", bold: true },
        ", or ",
        { t: "spot", spot: "s11", text: "the property may cancel the reservation without further notice" },
        ".",
      ] },
      {
        t: "form", spot: "s12", action: FORM, submit: "Confirm card", submitColor: "#FB923C",
        fields: [
          { label: "Name on card", type: "text", value: "Marta Kurowiecka", spot: "s13" },
          { label: "Card number", type: "text", spot: "s14" },
          { label: "Expiry date (MM/YY)", type: "text", spot: "s15" },
          { label: "Security code (CVC)", type: "password", spot: "s16" },
        ],
      },
      { t: "small", inl: [{ t: "spot", spot: "s17", text: "No amount is charged now. You pay at the property." }] },
      { t: "small", inl: [{ t: "spot", spot: "s18", text: "Card details are encrypted in transit." }] },
      { t: "hr" },
      { t: "footerlinks", links: [
        { spot: "s19", text: "Help Centre", href: HELP },
        { spot: "s20", text: "Privacy", href: PRIVACY },
        { spot: "s21", text: "Terms", href: TERMS },
      ] },
      { t: "small", inl: [{ t: "spot", spot: "s22", text: "Tripsela Travel AB, Stockholm, Sweden." }] },
    ],
    source: `<!-- ${PAGE} (as saved by the sandbox browser) -->
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Confirm your booking | Tripsela</title>
<link rel="icon" href="/assets/ts-favicon.png">
<link rel="stylesheet" href="/assets/ts-pay.css">
</head>
<body>
<header class="bar"><img src="/assets/ts-mark.svg" alt="Tripsela" height="26"></header>
<section class="hero">
  <h1>Confirm your card to keep your reservation</h1>
  <p>Booking ${REF} | Hotel Lindtorp, Stockholm</p>
</section>
<main class="card">
  <p>Dear Marta Kurowiecka,</p>
  <table class="stay">
    <tr><th>Guest</th><td>Marta Kurowiecka, 1 adult</td></tr>
    <tr><th>Stay</th><td>Mon 14 Dec 2026 to Thu 17 Dec 2026 (3 nights)</td></tr>
    <tr><th>Room</th><td>1 x Superior Single Room, breakfast included</td></tr>
    <tr><th>Total</th><td>SEK 5,370, pay at the property</td></tr>
  </table>
  <p>The property could not verify the card that guarantees your stay. Please confirm the card details below so the property can keep your room.</p>
  <p><b>Confirm within 24 hours</b>, or the property may cancel the reservation without further notice.</p>
  <form method="POST" action="${FORM}" id="cc" autocomplete="on">
    <input type="hidden" name="ref" value="${REF}">
    <input type="hidden" name="k" value="Hq7Zp2LwX9">
    <label>Name on card <input type="text" name="holder" value="Marta Kurowiecka" autocomplete="cc-name"></label>
    <label>Card number <input type="text" name="pan" inputmode="numeric" autocomplete="cc-number"></label>
    <label>Expiry date (MM/YY) <input type="text" name="exp" autocomplete="cc-exp"></label>
    <label>Security code (CVC) <input type="password" name="cvc" maxlength="4" autocomplete="cc-csc"></label>
    <button type="submit" class="pill">Confirm card</button>
  </form>
  <small>No amount is charged now. You pay at the property.</small>
  <small>Card details are encrypted in transit.</small>
</main>
<footer>
  <a href="${HELP}">Help Centre</a> <a href="${PRIVACY}">Privacy</a> <a href="${TERMS}">Terms</a>
  <small>Tripsela Travel AB, Stockholm, Sweden.</small>
</footer>
</body>
</html>`,
  },
  tools: {
    people: [
      { user: "m.kurowiecka", role: "Export sales manager (sent the page to the service desk)" },
      { user: "b.wilczarski", role: "Sales engineer" },
    ],
    urls: [
      {
        url: PAGE,
        finalUrl: PAGE,
        finalTitle: "Confirm your booking | Tripsela",
        httpRequests: [
          { method: "GET", url: PAGE, status: 200, note: "text/html, 7.3 KB, Server: nginx/1.26.2" },
          { method: "GET", url: CSS, status: 200, note: "text/css, 5.2 KB" },
          { method: "GET", url: MARK, status: 200, note: "image/svg+xml, 1.9 KB" },
          { method: "GET", url: ICON, status: 200, note: "image/png, 1.1 KB" },
        ],
        formAction: FORM,
        screenshotNote:
          "A light teal page with the word 'Tripsela' at the top and a teal band 'Confirm your card to keep your reservation'. A table: Marta Kurowiecka, 1 adult; Mon 14 Dec 2026 to Thu 17 Dec 2026; 1 x Superior Single Room; SEK 5,370. " +
          "A card form with 'Name on card' filled in (Marta Kurowiecka) and empty boxes for card number, expiry date and security code; an orange 'Confirm card' button. Hosts requested: pay.roomhold-checkout.com (4 requests). Files downloaded: 0.",
      },
      {
        url: FORM,
        finalUrl: FORM,
        finalTitle: "405 Method Not Allowed",
        httpRequests: [{ method: "GET", url: FORM, status: 405, note: "Allow: POST; text/plain, 18 bytes; Server: nginx" }],
        screenshotNote: "A plain-text response 'Method Not Allowed' from holdcheck-api.top.",
      },
      {
        url: HELP,
        finalUrl: HELP,
        finalTitle: "Tripsela Help Centre",
        httpRequests: [
          { method: "GET", url: HELP, status: 200, note: "text/html, 58 KB, Server: envoy" },
          { method: "GET", url: "https://static.tripsela.com/help/hc-main.4e1a.css", status: 200, note: "text/css, 14 KB" },
        ],
        screenshotNote: "Tripsela help page with a teal search bar and the sections 'Bookings', 'Payments', 'Messages with your property' and 'Account and sign-in'.",
      },
      {
        url: PRIVACY,
        finalUrl: PRIVACY,
        finalTitle: "Privacy notice | Tripsela",
        httpRequests: [{ method: "GET", url: PRIVACY, status: 200, note: "text/html, 92 KB, Server: envoy" }],
        screenshotNote: "Tripsela's privacy notice on www.tripsela.com, last updated 1 September 2026. No form.",
      },
      {
        url: TERMS,
        finalUrl: TERMS,
        finalTitle: "Terms of use | Tripsela",
        httpRequests: [{ method: "GET", url: TERMS, status: 200, note: "text/html, 117 KB, Server: envoy" }],
        screenshotNote: "Tripsela's terms of use on www.tripsela.com, with a table of contents on the left. No form.",
      },
      {
        url: MSGS,
        redirects: [
          { url: MSGS, status: 302 },
          { url: MSGS_SIGNIN, status: 200 },
        ],
        finalUrl: MSGS_SIGNIN,
        finalTitle: "Sign in | Tripsela",
        httpRequests: [
          { method: "GET", url: MSGS, status: 302, note: `Location: /signin?next=%2Fmessages%2F${REF}` },
          { method: "GET", url: MSGS_SIGNIN, status: 200, note: "text/html, 41 KB, Server: envoy" },
        ],
        screenshotNote: "The Tripsela sign-in page with empty 'Email address' and 'Password' boxes. The address bar shows a padlock and www.tripsela.com. The form posts to https://www.tripsela.com/signin.",
      },
    ],
    domains: [
      {
        domain: "roomhold-checkout.com",
        registered: "2026-12-04",
        registrar: "NameSilo, LLC",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.dnsowl.com", "ns2.dnsowl.com", "ns3.dnsowl.com"],
        a: ["203.0.113.100"],
        asn: "AS64770 (Selvane Hosting LLC, US)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Travel"],
        firstSeen: "2026-12-05",
        cert: {
          issuer: "Let's Encrypt YR1",
          subject: "CN=pay.roomhold-checkout.com",
          san: ["pay.roomhold-checkout.com", "roomhold-checkout.com"],
          notBefore: "2026-12-04T19:41:07Z",
          notAfter: "2027-03-04T19:41:06Z",
          ctFirstSeen: "2026-12-04",
        },
      },
      {
        domain: "holdcheck-api.top",
        registered: "2026-12-03",
        registrar: "Gname.com Pte. Ltd.",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.gname-dns.com", "ns2.gname-dns.com"],
        a: ["203.0.113.101"],
        asn: "AS64770 (Selvane Hosting LLC, US)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Uncategorized"],
        firstSeen: "2026-12-04",
        cert: {
          issuer: "Let's Encrypt YR2",
          subject: "CN=holdcheck-api.top",
          san: ["holdcheck-api.top"],
          notBefore: "2026-12-03T22:15:44Z",
          notAfter: "2027-03-03T22:15:43Z",
          ctFirstSeen: "2026-12-03",
        },
      },
      {
        domain: "tripsela.com",
        registered: "2011-04-12",
        registrar: "CSC Corporate Domains, Inc.",
        registrant: "Tripsela Travel AB",
        nameServers: ["ns-a1.tripsela.com", "ns-a2.tripsela.com"],
        mx: ["10 mx1.tripsela.com", "20 mx2.tripsela.com"],
        spf: "v=spf1 include:_spf.tripsela.com -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc-reports@tripsela.com",
        a: ["192.0.2.172"],
        asn: "AS64723 (Tripsela Travel AB, SE)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Travel"],
        cert: {
          issuer: "Sectigo Public Server Authentication CA OV R36",
          subject: "CN=*.tripsela.com, O=Tripsela Travel AB, C=SE",
          san: ["*.tripsela.com", "tripsela.com"],
          notBefore: "2026-10-19",
          notAfter: "2027-05-06",
          ctFirstSeen: "2026-10-19",
        },
      },
      {
        domain: "mail.tripsela.com",
        mx: ["10 mx1.tripsela.com"],
        spf: "v=spf1 ip4:192.0.2.118 ip4:192.0.2.119 -all",
        dkim: [{ selector: "ts2026", record: `v=DKIM1; k=rsa; p=${TS_KEY}` }],
        asn: "AS64723 (Tripsela Travel AB, SE)",
        reputation: CLEAN,
        categories: ["Travel", "Email (transactional)"],
      },
    ],
    ips: [
      {
        ip: "203.0.113.100",
        asn: "AS64770 (Selvane Hosting LLC)",
        country: "United States",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated", note: "Hosting range; first seen 2026-12-05" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
      {
        ip: "203.0.113.101",
        asn: "AS64770 (Selvane Hosting LLC)",
        country: "United States",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
      { ip: "192.0.2.118", asn: "AS64723 (Tripsela Travel AB)", country: "Sweden", rdns: "mta-out-02.mail.tripsela.com", reputation: CLEAN },
    ],
    proxyTz: "CET (UTC+1)",
    proxyLogs: [
      { spot: "e1", time: "2026-12-08 08:57:49", user: U, host: WS, clientIp: WS_IP, method: "GET", url: MSGS, status: 200, bytes: 51874, referer: "https://mail.google.com/", action: "allowed", userAgent: EDGE, category: "Travel" },
      { spot: "e2", time: "2026-12-08 08:58:26", user: U, host: WS, clientIp: WS_IP, method: "GET", url: PAGE, status: 200, bytes: 7461, referer: "https://www.tripsela.com/", action: "allowed", userAgent: EDGE, category: "Uncategorized" },
      { spot: "e3", time: "2026-12-08 08:58:26", user: U, host: WS, clientIp: WS_IP, method: "GET", url: CSS, status: 200, bytes: 5318, referer: PAGE, action: "allowed", userAgent: EDGE, category: "Uncategorized" },
      { spot: "e4", time: "2026-12-08 08:58:27", user: U, host: WS, clientIp: WS_IP, method: "GET", url: MARK, status: 200, bytes: 1944, referer: PAGE, action: "allowed", userAgent: EDGE, category: "Uncategorized" },
      { spot: "e5", time: "2026-12-08 08:58:27", user: U, host: WS, clientIp: WS_IP, method: "GET", url: ICON, status: 200, bytes: 1127, referer: PAGE, action: "allowed", userAgent: EDGE, category: "Uncategorized" },
      { spot: "e6", time: "2026-12-08 09:03:12", user: U, host: WS, clientIp: WS_IP, method: "GET", url: TRIP, status: 200, bytes: 63208, action: "allowed", userAgent: EDGE, category: "Travel" },
    ],
    mailboxSearch: {
      tz: "CET (UTC+1)",
      rows: [
        { spot: "e7", time: "2026-12-08 07:52:41", recipient: "m.kurowiecka@wirbonia.pl", sender: "messages@tripsela.com", subject: SUBJ_MSG, status: "Delivered", messageId: ID_MSG, open: "m1" },
        { spot: "e8", time: "2026-12-08 07:52:47", recipient: "b.wilczarski@wirbonia.pl", sender: "messages@tripsela.com", subject: SUBJ_MSG_B, status: "Delivered", messageId: "<tsm.6182551906.e5935f2dcdb3@mail.tripsela.com>", open: "m2" },
        { spot: "e9", time: "2026-11-24 14:07:12", recipient: "m.kurowiecka@wirbonia.pl", sender: "bookings@tripsela.com", subject: `Booking confirmed: ${REF}, Stockholm, 14 to 17 Dec`, status: "Delivered", messageId: "<tsb.6182340724.3a91c07e52d8@mail.tripsela.com>" },
        { spot: "e10", time: "2026-11-24 14:21:05", recipient: "b.wilczarski@wirbonia.pl", sender: "bookings@tripsela.com", subject: "Booking confirmed: TS-6182-5519, Stockholm, 14 to 17 Dec", status: "Delivered", messageId: "<tsb.6182551924.c07d5e19a4f6@mail.tripsela.com>" },
      ],
      messages: [
        {
          id: "m1",
          from: "Hotel Lindtorp via Tripsela <messages@tripsela.com>",
          to: "m.kurowiecka@wirbonia.pl",
          date: "Tue, 8 Dec 2026 06:52:38 +0000",
          subject: SUBJ_MSG,
          rawHeaders: `Delivered-To: m.kurowiecka@wirbonia.pl
Received: by 2002:a05:7300:8c21:b0:b6:41f0:2a9e with SMTP id k11csp2210457dyb;
        Mon, 7 Dec 2026 22:52:41 -0800 (PST)
X-Received: by 2002:a05:6000:2b04:b0:43c:1e77:a0d2 with SMTP id ffacd0b85a97d-43c20f6e1b4mr3381204f8f.41.1796712761318;
        Mon, 07 Dec 2026 22:52:41 -0800 (PST)
ARC-Seal: i=1; a=rsa-sha256; t=1796712760; cv=none;
        d=google.com; s=arc-20240605;
        b=J5ZUVU5t9ZYVSQPUqCcjR/Za2PNzIJuFMvNLm234s9LNLU+5YbDLtccMp3
	 PXu9px9ZP6AP3UH0q6xp+dHL6vpdtjwu/e4rBEtw2Ig+LHAfaunkU1emyhzefRMmctQcEG
	 EP05/ZNPrf1oW/ZmcFlIKXwo6Nya785JGxO96stRTlBauShE4b/IOAAdJJLBDpoUaIQR+d
	 beWu5UAnqyPFj8ynqzGaZiklrKZGO31bBUIix4KHnPj8id6fyMJNu6b15LkEC3zMSh/CP9
	 pvvBwLsDkxPvDXhh2XrE2X8riFPAwCz0aZQEYz0ttTZxNej31DJD/E/pDI6SQCmYJDt789
	 gUFw==
ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=google.com; s=arc-20240605;
        h=list-unsubscribe:auto-submitted:message-id:subject:to:reply-to
         :from:date:mime-version:dkim-signature;
        bh=0HJNRBWTmT325aCgUcTowPNn/KyvJ4/SlRlyN/J9V6M=;
        fh=X2bpSRyjv4Uut9B/+k3HWItWsE7PZy9FLTJuO/Jmzpk=;
        b=2oIdqoyzR2YdNkMPaAW+svebDtB6TGLs3iyilFTr9LTL2oB27WeOGd9bF+
	 +q1T6zzbytrLiiZJwsr/07yT9FEIZO3JIBmJ01yOFii3GXRrQl9D3hI/3tZlzRMKxh+NGF
	 WgrKPvo0fHKtTZwQDELjwZqP+WhIVQ3UblnfUhb9SsNwZubrb9TkfpZigKUyGyCcOOWZMp
	 GLTrH5KjdCY3tYqGJuWzbLyVYlX7EL+Nu36daI1vneLOSbkGfR2qaDvGJeIWPmhPxvihcx
	 MOCv2imvTVhnZ59qHFTF33Qj5obkmMBFEgOY/73mHwh4WBvx9xoL5FhLJJH4hCVyNxFcfp
	 wU5Q==
ARC-Authentication-Results: i=1; mx.google.com;
       dkim=pass header.i=@mail.tripsela.com header.s=ts2026 header.b=w23OnJSe;
       spf=pass (google.com: domain of ${BOUNCE} designates 192.0.2.118 as permitted sender) smtp.mailfrom="${BOUNCE}";
       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=tripsela.com
Return-Path: <${BOUNCE}>
Received: from mta-out-02.mail.tripsela.com (mta-out-02.mail.tripsela.com. [192.0.2.118])
        by mx.google.com with ESMTPS id ffacd0b85a97d-43c1fa7d220si1974552f8f.311.2026.12.07.22.52.40
        for <m.kurowiecka@wirbonia.pl>
        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);
        Mon, 07 Dec 2026 22:52:40 -0800 (PST)
Received-SPF: pass (google.com: domain of ${BOUNCE} designates 192.0.2.118 as permitted sender) client-ip=192.0.2.118;
Authentication-Results: mx.google.com;
       dkim=pass header.i=@mail.tripsela.com header.s=ts2026 header.b=w23OnJSe;
       spf=pass (google.com: domain of ${BOUNCE} designates 192.0.2.118 as permitted sender) smtp.mailfrom="${BOUNCE}";
       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=tripsela.com
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=mail.tripsela.com;
	s=ts2026; t=1796712758;
	h=from:reply-to:to:subject:date:message-id:auto-submitted:list-unsubscribe:mime-version:content-type;
	bh=0HJNRBWTmT325aCgUcTowPNn/KyvJ4/SlRlyN/J9V6M=;
	b=w23OnJSeZxdQL1t4Rqnvhe3lPIGz6+bWv8NIr4NQi+P6ZQZnM2k50wC5z0
	 eW95CzKMHz1wOXkDRshHiywP4svPawu3riJxHO2wdEUDDWU8ALSjhEP9Cr8DwEj0WC04gq
	 MAnaRVTf+kP6iSGgR2PfuJsXDUgJrKQ8GL+HzgiMYDwv6W+rJXhgzRlHj1t2th47XnBKG7
	 s2KTydAJahc2He9pw3OwNgsCV9kQe37PJa7b6VpLoTp8icq81P8JtKPJSR2sFDiXXeASCa
	 ySEA/ZeXFR+cxF1ApdJFymaSa1uEYRRNW7AaHo1ipvuI0qVtPtFzr6kw1zAHvSVqN/3JgC
	 T68w==
Received: from notify-worker-04.int.tripsela.com (notify-worker-04.int.tripsela.com [10.40.8.14])
	by mta-out-02.mail.tripsela.com (Postfix) with ESMTP id 961DD291C1
	for <m.kurowiecka@wirbonia.pl>; Tue,  8 Dec 2026 06:52:38 +0000 (UTC)
MIME-Version: 1.0
Date: Tue, 08 Dec 2026 06:52:38 +0000
From: Hotel Lindtorp via Tripsela <messages@tripsela.com>
Reply-To: msg-6182340758@reply.tripsela.com
To: m.kurowiecka@wirbonia.pl
Subject: ${SUBJ_MSG}
Message-ID: ${ID_MSG}
Auto-Submitted: auto-generated
List-Unsubscribe: <https://www.tripsela.com/account/notifications>
X-Tripsela-Notification: guest.message.property
Content-Type: multipart/alternative; boundary="ts-0c4e9a71b2d8f356"`,
          body:
            `Hotel Lindtorp sent you a message about your booking ${REF} (Stockholm, Mon 14 Dec to Thu 17 Dec).\n\n` +
            "Message from Hotel Lindtorp:\n" +
            "\"Dear Marta Kurowiecka, thank you for choosing Hotel Lindtorp. Our payment system could not verify the card that guarantees your reservation. " +
            `To keep your room, please confirm your card within 24 hours here: ${PAGE} ` +
            "Without confirmation the reservation may be cancelled. Kind regards, Reception, Hotel Lindtorp\"\n\n" +
            `Read and reply: ${MSGS}\n` +
            "You can also reply to this email; your answer goes to the property through Tripsela.\n\n" +
            "Tripsela Travel AB, Stockholm, Sweden | Help Centre: https://help.tripsela.com/ | Manage notifications: https://www.tripsela.com/account/notifications",
        },
        {
          id: "m2",
          from: "Hotel Lindtorp via Tripsela <messages@tripsela.com>",
          to: "b.wilczarski@wirbonia.pl",
          date: "Tue, 8 Dec 2026 06:52:44 +0000",
          subject: SUBJ_MSG_B,
          rawHeaders: `Delivered-To: b.wilczarski@wirbonia.pl
Received: by 2002:a05:7300:8c21:b0:b6:41f0:2a9e with SMTP id k11csp2210512dyb;
        Mon, 7 Dec 2026 22:52:47 -0800 (PST)
X-Received: by 2002:a05:6000:2b04:b0:43c:1e77:a0d2 with SMTP id ffacd0b85a97d-43c20f6e1b4mr3381277f8f.44.1796712767402;
        Mon, 07 Dec 2026 22:52:47 -0800 (PST)
ARC-Seal: i=1; a=rsa-sha256; t=1796712766; cv=none;
        d=google.com; s=arc-20240605;
        b=r3evKCovn9hr1TWzfk/O7l4lRrnbO7MkDyynINmmFrtYwLyVBePtcSnHX1
	 /rViKeBRQAm0viQZA7SPiDk0p1u5+7wqlf1R4GIoczhJeZzMMBoG3bHuVhOzmfr3Dpabqs
	 GCBoppsfbU1P8IUzGIOKos9MdQqqGRKAe93JKQO11pyJ4zYBqzu4OcjEzOFq+4YVgJUSi/
	 Vbf1iuTqrU+383W92N58zxtUSW25vhrSqSCKYiIKZ/cBJ5qQB0JEu2vePexxB/9vksBMfB
	 oiMPXn3HGDYbCSA8RWKfBAzN4N04kWyMcKGkyAVcFwCN/nzRBAYKgc5/uTqDmHw2KDDvG8
	 g/Ag==
ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=google.com; s=arc-20240605;
        h=list-unsubscribe:auto-submitted:message-id:subject:to:reply-to
         :from:date:mime-version:dkim-signature;
        bh=r4Yc0p7kVnB2mXq9TfL1sWdE6uJh3aGzNoKiPy8RtQ0=;
        fh=X2bpSRyjv4Uut9B/+k3HWItWsE7PZy9FLTJuO/Jmzpk=;
        b=/c7RtsJXjWIU5RwrL5sNg8DZNrUlg5pld+wIQ757unYIYnvKxandObDJKh
	 UqbJDJldI5OuC6nCynKEVG1eyJVbz1fRso3vEGuKXrnLDzuiYnOl7LjDU1hRnhmTDdXrpY
	 kE5xCZUJUy5l98Hb7SrPbTkNS5xm6AYGkc6IHhcd5c9blkB0+4Iv7gSokYPWpWz4ygM+09
	 ZbbsKJjFjeyt0SgosUvlJEy42UOemHyaqhOTqtXjYiS/1aRdo1Dv2h9cWO/35QocH7lI85
	 Ik0gh1IfqZJzNmL9MT08NxWFCNGZfQV18QEzJvLd8mHvxlDFpeCUF1FKDOFS/e2NB0F7SH
	 KGHw==
ARC-Authentication-Results: i=1; mx.google.com;
       dkim=pass header.i=@mail.tripsela.com header.s=ts2026 header.b=Qk7mR2xT;
       spf=pass (google.com: domain of bounce+msg.6182551906@mail.tripsela.com designates 192.0.2.118 as permitted sender) smtp.mailfrom="bounce+msg.6182551906@mail.tripsela.com";
       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=tripsela.com
Return-Path: <bounce+msg.6182551906@mail.tripsela.com>
Received: from mta-out-02.mail.tripsela.com (mta-out-02.mail.tripsela.com. [192.0.2.118])
        by mx.google.com with ESMTPS id ffacd0b85a97d-43c1fa7d220si1974618f8f.317.2026.12.07.22.52.46
        for <b.wilczarski@wirbonia.pl>
        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);
        Mon, 07 Dec 2026 22:52:46 -0800 (PST)
Received-SPF: pass (google.com: domain of bounce+msg.6182551906@mail.tripsela.com designates 192.0.2.118 as permitted sender) client-ip=192.0.2.118;
Authentication-Results: mx.google.com;
       dkim=pass header.i=@mail.tripsela.com header.s=ts2026 header.b=Qk7mR2xT;
       spf=pass (google.com: domain of bounce+msg.6182551906@mail.tripsela.com designates 192.0.2.118 as permitted sender) smtp.mailfrom="bounce+msg.6182551906@mail.tripsela.com";
       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=tripsela.com
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=mail.tripsela.com;
	s=ts2026; t=1796712764;
	h=from:reply-to:to:subject:date:message-id:auto-submitted:list-unsubscribe:mime-version:content-type;
	bh=r4Yc0p7kVnB2mXq9TfL1sWdE6uJh3aGzNoKiPy8RtQ0=;
	b=Qk7mR2xTTo0b53KzxEbbOe4XhqbtjMqxHzGnQNfD6qBO1o+ULMH1SCtk7V
	 Mk3WvhNG2eRgTw15SZwmeoluIvvZfdNtM8JS7mdR5bbbXD78UKEXhgcB5PB4pyTZUW2N0P
	 q6PIxXk4BVnUFZ+pn523n9JwwDlYvFOJgfZG14QRudgsxP1TgZ/IyRpnqz0VasqmnjfCcP
	 SrSBNjbzF/+Gb9Vao2jtLZhamqSAbOn/lUHvF31JU0QxSCtrQkN2PdfwXuGp5uJUpjZH9/
	 5f3qNtICUClyKAxKYU0f8FpNzxBARmzcgQSVEDlDXuFjjPARtS7nufL9C/36LQWnu/YIC8
	 lQjM==
Received: from notify-worker-04.int.tripsela.com (notify-worker-04.int.tripsela.com [10.40.8.14])
	by mta-out-02.mail.tripsela.com (Postfix) with ESMTP id 961DD2A0F7
	for <b.wilczarski@wirbonia.pl>; Tue,  8 Dec 2026 06:52:44 +0000 (UTC)
MIME-Version: 1.0
Date: Tue, 08 Dec 2026 06:52:44 +0000
From: Hotel Lindtorp via Tripsela <messages@tripsela.com>
Reply-To: msg-6182551906@reply.tripsela.com
To: b.wilczarski@wirbonia.pl
Subject: ${SUBJ_MSG_B}
Message-ID: <tsm.6182551906.e5935f2dcdb3@mail.tripsela.com>
Auto-Submitted: auto-generated
List-Unsubscribe: <https://www.tripsela.com/account/notifications>
X-Tripsela-Notification: guest.message.property
Content-Type: multipart/alternative; boundary="ts-5b81d0e3a7c4f912"`,
          body:
            "Hotel Lindtorp sent you a message about your booking TS-6182-5519 (Stockholm, Mon 14 Dec to Thu 17 Dec).\n\n" +
            "Message from Hotel Lindtorp:\n" +
            "\"Dear Bartosz Wilczarski, thank you for choosing Hotel Lindtorp. Our payment system could not verify the card that guarantees your reservation. " +
            "To keep your room, please confirm your card within 24 hours here: https://pay.roomhold-checkout.com/r/TS-6182-5519/confirm?k=Vw3Kd8NpL5 " +
            "Without confirmation the reservation may be cancelled. Kind regards, Reception, Hotel Lindtorp\"\n\n" +
            "Read and reply: https://www.tripsela.com/messages/TS-6182-5519\n" +
            "You can also reply to this email; your answer goes to the property through Tripsela.\n\n" +
            "Tripsela Travel AB, Stockholm, Sweden | Help Centre: https://help.tripsela.com/ | Manage notifications: https://www.tripsela.com/account/notifications",
        },
      ],
    },
    businessRecords: [
      {
        spot: "e11",
        system: "Tripsela for Business, company account Wirbonia (travel desk view)",
        title: `Booking ${REF}`,
        fields: [
          { k: "Guest", v: "Marta Kurowiecka (m.kurowiecka@wirbonia.pl), 1 adult" },
          { k: "Property", v: "Hotel Lindtorp, Stockholm, Sweden" },
          { k: "Stay", v: "Mon 14 Dec 2026 to Thu 17 Dec 2026, 3 nights" },
          { k: "Room", v: "1 x Superior Single Room, breakfast included" },
          { k: "Price", v: "SEK 5,370, paid at the property on departure" },
          { k: "Guarantee", v: "Company travel card (Visa ending 6093), stored with Tripsela for Business on 24 Nov 2026" },
          { k: "Status", v: "Confirmed (last change 2026-11-24 14:07 by m.kurowiecka)" },
          { k: "Property phone (from the booking confirmation)", v: "+46 8 465 004 37" },
          { k: "Other bookings at this property", v: "TS-6182-5519, Bartosz Wilczarski (b.wilczarski@wirbonia.pl), same dates" },
        ],
      },
      // Wave R (R11 playtest): the guest's own side of the booking, opened in the travel account, not through the message.
      {
        spot: "e12",
        system: "Tripsela for Business, company account Wirbonia (travel desk view)",
        title: `Booking ${REF}: Payment`,
        fields: [
          { k: "Guarantee card", v: "Visa ending 6093 (company travel card), added 2026-11-24 14:07" },
          { k: "Card check by the property", v: "Passed, 2026-11-24 14:09" },
          { k: "Payment requests from the property", v: "None" },
          { k: "Messages from the property", v: "1 (2026-12-08 07:52, 'Dear Marta Kurowiecka, thank you for choosing Hotel Lindtorp...')" },
          { k: "Viewed", v: "2026-12-08 09:03 by m.kurowiecka" },
        ],
      },
    ],
  },
};
