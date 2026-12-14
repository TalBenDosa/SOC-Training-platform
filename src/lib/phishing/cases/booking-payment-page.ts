import type { PhishCase } from "../types";

/**
 * Wave S item 2: a look twin. Tripsela's own card update page on tripsela-pay.com, the
 * second domain Tripsela Travel AB keeps for payments, with footer links to tripsela.com (the G79 pattern on a real
 * brand). The page reads exactly like the twin once host and reference id are masked; only the tools settle it:
 * WHOIS of tripsela-pay.com, the certificate, the form posting back to the same host, the company's Tripsela account
 * (the property's failed card check and the open request with this reference) and an earlier card update that went through.
 */
const RID = "f5196fc771dd0cec";
const HOST = "secure.tripsela-pay.com";
const PAGE = `https://${HOST}/c/${RID}?t=oeSGkDBSnp0`;
const FORM = `https://${HOST}/c/${RID}/card`;
const CSS = `https://${HOST}/assets/ts-pay.css`;
const MARK = `https://${HOST}/assets/ts-mark.svg`;
const ICON = `https://${HOST}/assets/ts-favicon.png`;
const HELP = "https://help.tripsela.com/";
const PRIVACY = "https://www.tripsela.com/legal/privacy";
const TERMS = "https://www.tripsela.com/legal/terms";
const REF = "TS-7740-1952";
const MSGS = `https://www.tripsela.com/messages/${REF}`;
const MSGS_SIGNIN = `https://www.tripsela.com/signin?next=%2Fmessages%2F${REF}`;
const TRIP = `https://www.tripsela.com/trips/${REF}`;

// The earlier card update of a colleague (10 November), on the same payment site.
const RID_OLD = "4ff7e368702f9319";
const REF_OLD = "TS-7512-0836";
const PAGE_OLD = `https://${HOST}/c/${RID_OLD}?t=Wq4mXc7Lr2s`;
const FORM_OLD = `https://${HOST}/c/${RID_OLD}/card`;
const TRIP_OLD = `https://www.tripsela.com/trips/${REF_OLD}?card=updated`;

const U = "t.rantanen";
const LT = "KAL-LT-0217";
const LT_IP = "10.31.2.117";
const U2 = "r.salminen";
const LT2 = "KAL-LT-0164";
const LT2_IP = "10.31.2.64";
const EDGE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0";
const EDGE_157 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36 Edg/157.0.0.0";

const SUBJ = `New message from Tripsela about your booking ${REF}`;
const ID_MSG = "<tsm.7740195240.3c1a8e0f92b4@mail.tripsela.com>";
const BOUNCE = "bounce+msg.7740195240@mail.tripsela.com";
const NMID = "8517dd44-232a-4e49-92ca-08df54f63540";
const TENANT = "0d2816f1-6218-4660-b868-c56b8ae00064";

const CLEAN = [
  { engine: "Arclight" },
  { engine: "Vigilo" },
  { engine: "Northwatch" },
  { engine: "Kestrel" },
  { engine: "Bastion" },
];

export const case_: PhishCase = {
  id: "booking-payment-page",
  title: "Hotel card update page",
  channel: "web",
  level: "intermediate",
  org: { name: "Kalvio Optics", sector: "Precision optics manufacturer (machine-vision lenses)", country: "Finland", size: "about 110 staff", mailPlatform: "Microsoft 365", domain: "kalvio.fi" },
  brief:
    "t.rantanen (Field Application Engineer, laptop KAL-LT-0217) sent the service desk a page at 09:36 that he opened from a message about his hotel booking for next week's customer visit in Gothenburg: " +
    "\"Before I type the company card in: is this page in order?\" " +
    "The page was replayed in the analysis browser. Decide what this is, mark what supports your decision and choose the response.",
  artifact: {
    kind: "web",
    url: PAGE,
    urlSpot: "s1",
    secure: true,
    tabTitle: "Update your card | Tripsela",
    favicon: "t",
    faviconBrand: "tripsela",
    theme: { page: "#EAF4F6", text: "#12313A", font: "sans" },
    arrivedFrom:
      `Link in a message about booking ${REF} in his Tripsela account; Tripsela's email notice of that message reached him at 08:40. Sandbox replay 09:44.`,
    body: [
      { t: "brandmark", spot: "s2", brand: "tripsela", size: 26, align: "left" },
      { t: "hero", spot: "s3", bg: "#0E7490", color: "#FFFFFF", align: "left", inl: ["Update the card for your reservation"], sub: ["Secure card update"] },
      { t: "p", inl: [
        { t: "spot", spot: "s4", text: "The property told us that the card guaranteeing your reservation could not be verified." },
        " Please add a valid card so the property can keep your room.",
      ] },
      { t: "table", rows: [
        [["Card update reference"], [{ t: "spot", spot: "s5", text: RID }]],
        [["Payment"], [{ t: "spot", spot: "s6", text: "You pay at the property. Nothing is charged on this page." }]],
      ] },
      { t: "p", inl: [
        { t: "spot", spot: "s7", text: "Update your card within 24 hours", bold: true },
        ", or ",
        { t: "spot", spot: "s8", text: "the property may cancel your reservation" },
        ".",
      ] },
      {
        t: "form", spot: "s9", action: FORM, submit: "Update card", submitColor: "#FB923C",
        fields: [
          { label: "Name on card", type: "text", value: "Tuomas Rantanen", spot: "s10" },
          { label: "Card number", type: "text", spot: "s11" },
          { label: "Expiry date (MM/YY)", type: "text", spot: "s12" },
          { label: "Security code (CVC)", type: "password", spot: "s13" },
        ],
      },
      { t: "small", inl: [{ t: "spot", spot: "s14", text: "Card details are encrypted in transit." }] },
      { t: "hr" },
      { t: "footerlinks", links: [
        { spot: "s15", text: "Help Centre", href: HELP },
        { spot: "s16", text: "Privacy", href: PRIVACY },
        { spot: "s17", text: "Terms", href: TERMS },
      ] },
      { t: "small", inl: [{ t: "spot", spot: "s18", text: "Tripsela Travel AB, Stockholm, Sweden." }] },
    ],
    source: `<!-- ${PAGE} (as saved by the sandbox browser) -->
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Update your card | Tripsela</title>
<link rel="icon" href="/assets/ts-favicon.png">
<link rel="stylesheet" href="/assets/ts-pay.css">
</head>
<body>
<header class="bar"><img src="/assets/ts-mark.svg" alt="Tripsela" height="26"></header>
<section class="hero">
  <h1>Update the card for your reservation</h1>
  <p>Secure card update</p>
</section>
<main class="card">
  <p>The property told us that the card guaranteeing your reservation could not be verified. Please add a valid card so the property can keep your room.</p>
  <table class="stay">
    <tr><th>Card update reference</th><td>${RID}</td></tr>
    <tr><th>Payment</th><td>You pay at the property. Nothing is charged on this page.</td></tr>
  </table>
  <p><b>Update your card within 24 hours</b>, or the property may cancel your reservation.</p>
  <form method="POST" action="/c/${RID}/card" id="cc" autocomplete="on">
    <input type="hidden" name="csrf" value="9b2e61d0c4f87a35e1d0b6c2">
    <label>Name on card <input type="text" name="holder" value="Tuomas Rantanen" autocomplete="cc-name"></label>
    <label>Card number <input type="text" name="pan" inputmode="numeric" autocomplete="cc-number"></label>
    <label>Expiry date (MM/YY) <input type="text" name="exp" autocomplete="cc-exp"></label>
    <label>Security code (CVC) <input type="password" name="cvc" maxlength="4" autocomplete="cc-csc"></label>
    <button type="submit" class="pill">Update card</button>
  </form>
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
      { user: "t.rantanen", role: "Field application engineer (sent the page to the service desk)" },
      { user: "r.salminen", role: "Key account manager" },
    ],
    urls: [
      {
        url: PAGE,
        finalUrl: PAGE,
        finalTitle: "Update your card | Tripsela",
        httpRequests: [
          { method: "GET", url: PAGE, status: 200, note: "text/html, 6.9 KB, Server: envoy" },
          { method: "GET", url: CSS, status: 200, note: "text/css, 5.2 KB" },
          { method: "GET", url: MARK, status: 200, note: "image/svg+xml, 1.9 KB" },
          { method: "GET", url: ICON, status: 200, note: "image/png, 1.1 KB" },
        ],
        formAction: FORM,
        screenshotNote:
          "A light teal page with the word 'Tripsela' at the top and a teal band 'Update the card for your reservation'. A table: Card update reference " + RID + "; Payment: you pay at the property. " +
          "A card form with 'Name on card' filled in (Tuomas Rantanen) and empty boxes for card number, expiry date and security code; an orange 'Update card' button. Hosts requested: " + HOST + " (4 requests). Files downloaded: 0.",
      },
      {
        url: FORM,
        finalUrl: FORM,
        finalTitle: "405 Method Not Allowed",
        httpRequests: [{ method: "GET", url: FORM, status: 405, note: "Allow: POST; text/plain, 18 bytes; Server: envoy" }],
        screenshotNote: `A plain-text response 'Method Not Allowed' from ${HOST}.`,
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
        domain: "tripsela-pay.com",
        registered: "2019-03-18",
        registrar: "CSC Corporate Domains, Inc.",
        registrant: "Tripsela Travel AB",
        nameServers: ["ns-a1.tripsela.com", "ns-a2.tripsela.com"],
        a: ["192.0.2.176"],
        asn: "AS64723 (Tripsela Travel AB, SE)",
        firstSeen: "2019-03-21", lastSeen: "2026-12-08", reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
        categories: ["Travel"],
        cert: {
          issuer: "Sectigo Public Server Authentication CA OV R36",
          subject: `CN=${HOST}, O=Tripsela Travel AB, C=SE`,
          san: [HOST, "tripsela-pay.com"],
          notBefore: "2026-09-02",
          notAfter: "2027-03-21",
          ctFirstSeen: "2026-09-02",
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
        firstSeen: "2011-04-15", lastSeen: "2026-12-08", reputation: CLEAN,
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
        dkim: [{ selector: "ts2026", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAqOqNbrfCu9eYOczpzdIuciaKeJsqNoA+Z4hMF8jFixuXrqPWW2/oVr1pfVW+ci7YskbOz/BW5uDEB2h32a7wQezaLcYrWTDaFCric0uZUtJqR/DLxrXoZnmCQyt5C7EXY/Rpl27q2gf8szdvN8XPLJ76QpPC29rkOfWHSUEmh92BPfduatFOWuZLMyJLIVSrm95GvjT9VPYcRIOZf1ekwTneabUs5a2mat2Hvmod9owt5pV4czEEO+mCk8rt3GpDf/n0dBUm87nVcrFsWp8KjVuvzXgt/5M8zX6MNNCS92Nzl8ODcwW0BrrzpOr59U2Y/CM3wNANRfs/e95mLRPvcwIDAQAB" }],
        asn: "AS64723 (Tripsela Travel AB, SE)",
        firstSeen: "2011-04-15", lastSeen: "2026-12-08", reputation: CLEAN,
        categories: ["Travel", "Email (transactional)"],
      },
    ],
    ips: [
      {
        ip: "192.0.2.176",
        asn: "AS64723 (Tripsela Travel AB)",
        country: "Sweden",
        rdns: HOST,
        category: "Travel", sharedDomains: 1, reputation: CLEAN,
      },
      { ip: "192.0.2.118", asn: "AS64723 (Tripsela Travel AB)", country: "Sweden", rdns: "mta-out-02.mail.tripsela.com", category: "Email (transactional)", sharedDomains: 0, reputation: CLEAN },
    ],
    proxyTz: "EET (UTC+2)",
    proxyLogs: [
      { spot: "e1", time: "2026-12-08 08:51:47", user: U, host: LT, clientIp: LT_IP, method: "GET", url: MSGS, status: 200, bytes: 52107, referer: "https://outlook.office.com/", action: "allowed", userAgent: EDGE, category: "Travel" },
      { spot: "e2", time: "2026-12-08 08:52:19", user: U, host: LT, clientIp: LT_IP, method: "GET", url: PAGE, status: 200, bytes: 7088, referer: "https://www.tripsela.com/", action: "allowed", userAgent: EDGE, category: "Travel" },
      { spot: "e3", time: "2026-12-08 08:52:19", user: U, host: LT, clientIp: LT_IP, method: "GET", url: CSS, status: 200, bytes: 5318, referer: PAGE, action: "allowed", userAgent: EDGE, category: "Travel" },
      { spot: "e4", time: "2026-12-08 08:52:20", user: U, host: LT, clientIp: LT_IP, method: "GET", url: MARK, status: 200, bytes: 1944, referer: PAGE, action: "allowed", userAgent: EDGE, category: "Travel" },
      { spot: "e5", time: "2026-12-08 08:52:20", user: U, host: LT, clientIp: LT_IP, method: "GET", url: ICON, status: 200, bytes: 1127, referer: PAGE, action: "allowed", userAgent: EDGE, category: "Travel" },
      { spot: "e6", time: "2026-12-08 09:18:05", user: U, host: LT, clientIp: LT_IP, method: "GET", url: TRIP, status: 200, bytes: 63544, action: "allowed", userAgent: EDGE, category: "Travel" },
      { spot: "e7", time: "2026-11-10 13:05:44", user: U2, host: LT2, clientIp: LT2_IP, method: "GET", url: PAGE_OLD, status: 200, bytes: 7091, referer: "https://www.tripsela.com/", action: "allowed", userAgent: EDGE_157, category: "Travel" },
      { spot: "e8", time: "2026-11-10 13:06:31", user: U2, host: LT2, clientIp: LT2_IP, method: "POST", url: FORM_OLD, status: 302, bytes: 412, requestBytes: 684, location: TRIP_OLD, referer: PAGE_OLD, action: "allowed", userAgent: EDGE_157, category: "Travel" },
      { spot: "e9", time: "2026-11-10 13:06:32", user: U2, host: LT2, clientIp: LT2_IP, method: "GET", url: TRIP_OLD, status: 200, bytes: 61870, referer: `https://${HOST}/`, action: "allowed", userAgent: EDGE_157, category: "Travel" },
    ],
    mailboxSearch: {
      tz: "EET (UTC+2)",
      rows: [
        { spot: "e10", time: "2026-12-08 08:40:55", recipient: "t.rantanen@kalvio.fi", sender: "messages@tripsela.com", subject: SUBJ, status: "Delivered", messageId: ID_MSG, open: "m1" },
        { spot: "e11", time: "2026-11-23 15:12:40", recipient: "t.rantanen@kalvio.fi", sender: "bookings@tripsela.com", subject: `Booking confirmed: ${REF}, Gothenburg, 16 to 18 Dec`, status: "Delivered", messageId: "<tsb.7740195211.8e41d27a06c3@mail.tripsela.com>" },
        { spot: "e12", time: "2026-11-10 12:58:16", recipient: "r.salminen@kalvio.fi", sender: "messages@tripsela.com", subject: `New message from Tripsela about your booking ${REF_OLD}`, status: "Delivered", messageId: "<tsm.7512083622.b07c4e9d15a3@mail.tripsela.com>" },
      ],
      messages: [
        {
          id: "m1",
          from: "Tripsela <messages@tripsela.com>",
          to: "t.rantanen@kalvio.fi",
          date: "Tue, 8 Dec 2026 06:40:52 +0000",
          subject: SUBJ,
          rawHeaders: `Received: from HE1PR05MB3321.eurprd05.prod.outlook.com (::1) by
 AM0PR05MB6604.eurprd05.prod.outlook.com with HTTPS; Tue, 8 Dec 2026 06:40:55
 +0000
Received: from DB8P191CA0021.EURP191.PROD.OUTLOOK.COM (2603:10a6:10:130::31)
 by HE1PR05MB3321.eurprd05.prod.outlook.com (2603:10a6:7:84::12) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10424.17; Tue, 8 Dec
 2026 06:40:55 +0000
Received: from DB1PEPF000509E4.eurprd03.prod.outlook.com
 (2603:10a6:10:130:cafe::6d) by DB8P191CA0021.outlook.office365.com
 (2603:10a6:10:130::31) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10424.17 via Frontend Transport; Tue,
 8 Dec 2026 06:40:54 +0000
Authentication-Results: spf=pass (sender IP is 192.0.2.118)
 smtp.mailfrom=mail.tripsela.com; dkim=pass (signature was verified)
 header.d=mail.tripsela.com;dmarc=pass action=none
 header.from=tripsela.com;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of mail.tripsela.com
 designates 192.0.2.118 as permitted sender) receiver=protection.outlook.com;
 client-ip=192.0.2.118; helo=mta-out-02.mail.tripsela.com; pr=C
Received: from mta-out-02.mail.tripsela.com (192.0.2.118) by
 DB1PEPF000509E4.mail.protection.outlook.com (10.167.242.70) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.10424.17
 via Frontend Transport; Tue, 8 Dec 2026 06:40:54 +0000
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=mail.tripsela.com;
	s=ts2026; t=1796712052;
	h=from:reply-to:to:subject:date:message-id:auto-submitted:list-unsubscribe:mime-version:content-type;
	bh=rsxYmXfnWnb6mcCcwAE1iNGFoUpZrafeTr0oQqvKAYU=;
	b=xa3ElbC1OdP9zjbG7NPbTKAMNg2cOajVDpKnssUfsqwl8/m22jXisxVoa01Qm6Ue3AeD
	 2xVZk+48msIwzeUJV86PV66gI6I1421wsZxblG2zVPVg6bXHQ4bh2F4kVETz2XeZSXDVsb
	 uIteRon87mfhTvlQPNSImsBklxwHr+hZx76Bsr4uCPlfCJOw2uiYtccTZFirEW08CJesq/
	 hx5YdnoEahCrbW4ACeVRv9SDjf5RgFXoyZQgkuS2RT3A3wDqtpV4EKeI17GRXSuywn/sNL
	 D9umHjq6sfJBK4tUNh9V/wIiag0hGiN0F7AhdG+RCABNyZ5REB/b7dT7jcs384fg==
Received: from notify-worker-02.int.tripsela.com (notify-worker-02.int.tripsela.com [10.40.8.12])
	by mta-out-02.mail.tripsela.com (Postfix) with ESMTP id 5C2E81A4D7
	for <t.rantanen@kalvio.fi>; Tue,  8 Dec 2026 06:40:52 +0000 (UTC)
MIME-Version: 1.0
Date: Tue, 08 Dec 2026 06:40:52 +0000
From: Tripsela <messages@tripsela.com>
Reply-To: msg-7740195240@reply.tripsela.com
To: t.rantanen@kalvio.fi
Subject: ${SUBJ}
Message-ID: ${ID_MSG}
Auto-Submitted: auto-generated
List-Unsubscribe: <https://www.tripsela.com/account/notifications>
X-Tripsela-Notification: guest.message.payment
Content-Type: multipart/alternative; boundary="ts-a71f03c5e9d2b684"
Return-Path: <${BOUNCE}>
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 06:40:54.3820
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 ${NMID}
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: ${TENANT}:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 DB1PEPF000509E4:EE_|HE1PR05MB3321:EE_|AM0PR05MB6604:EE_
X-MS-Exchange-Organization-AuthSource:
 DB1PEPF000509E4.eurprd03.prod.outlook.com
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: ${NMID}
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|376014|82310400026;
X-Forefront-Antispam-Report:
 CIP:192.0.2.118;CTRY:SE;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mta-out-02.mail.tripsela.com;PTR:mta-out-02.mail.tripsela.com;CAT:NONE;SFS:(13230040)(376014)(82310400026);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 06:40:54.2093
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: ${NMID}
X-MS-Exchange-CrossTenant-Id: ${TENANT}
X-MS-Exchange-CrossTenant-AuthSource:
 DB1PEPF000509E4.eurprd03.prod.outlook.com
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: HE1PR05MB3321
X-MS-Exchange-Transport-EndToEndLatency: 00:00:01.0371185
X-Microsoft-Antispam-Mailbox-Delivery:
 ucf:0;jmr:0;auth:0;dest:I;ENG:(910001)(944506478)(944626604)(920097)(930097)(3100021)(140003);`,
          body:
            `Tripsela sent you a message about your booking ${REF} (Gothenburg, Wed 16 Dec to Fri 18 Dec).\n\n` +
            "Message from Tripsela:\n" +
            "\"Dear Tuomas Rantanen, Hotel Brannevik told us that the card guaranteeing your reservation could not be verified. " +
            `To keep your room, please update your card within 24 hours here: ${PAGE} ` +
            "If we do not receive a valid card, the property may cancel your reservation. You pay at the property; nothing is charged when you update the card. Tripsela Customer Service\"\n\n" +
            `Read and reply: ${MSGS}\n` +
            "You can also reply to this email; your answer goes to Tripsela Customer Service.\n\n" +
            "Tripsela Travel AB, Stockholm, Sweden | Help Centre: https://help.tripsela.com/ | Manage notifications: https://www.tripsela.com/account/notifications",
        },
      ],
    },
    businessRecords: [
      {
        spot: "e13",
        system: "Tripsela for Business, company account Kalvio Optics (travel desk view)",
        title: `Booking ${REF}`,
        fields: [
          { k: "Guest", v: "Tuomas Rantanen (t.rantanen@kalvio.fi), 1 adult" },
          { k: "Property", v: "Hotel Brannevik, Gothenburg, Sweden" },
          { k: "Stay", v: "Wed 16 Dec 2026 to Fri 18 Dec 2026, 2 nights" },
          { k: "Room", v: "1 x Standard Single Room, breakfast included" },
          { k: "Price", v: "SEK 3,980, paid at the property on departure" },
          { k: "Guarantee", v: "Company travel card (Mastercard ending 3381, valid to 11/26), stored with Tripsela for Business on 23 Nov 2026" },
          { k: "Status", v: "Confirmed, card update requested (last change 2026-12-08 08:40 by Tripsela)" },
          { k: "Property phone (from the booking confirmation)", v: "+46 31 390 06 52" },
        ],
      },
      {
        spot: "e14",
        system: "Tripsela for Business, company account Kalvio Optics (travel desk view)",
        title: `Booking ${REF}: Payment`,
        fields: [
          { k: "Guarantee card", v: "Mastercard ending 3381 (company travel card), added 2026-11-23 15:12, valid to 11/26" },
          { k: "Card check by the property", v: "Failed, 2026-12-08 08:31 (card expired)" },
          { k: "Payment requests from the property", v: "1: update the guarantee card, sent 2026-12-08 08:40, open until 2026-12-09 08:40" },
          { k: "Card update link", v: `${HOST}, reference ${RID}` },
          { k: "Messages", v: "1 from Tripsela (2026-12-08 08:40, 'Dear Tuomas Rantanen, Hotel Brannevik told us...')" },
          { k: "Viewed", v: "2026-12-08 09:18 by t.rantanen" },
        ],
      },
      {
        spot: "e15",
        system: "Tripsela for Business, company account Kalvio Optics (travel desk view)",
        title: `Booking ${REF_OLD}: Payment`,
        fields: [
          { k: "Guest", v: "Riikka Salminen (r.salminen@kalvio.fi), Hotel Nordvalla, Malmö, 18 to 20 Nov 2026" },
          { k: "Card check by the property", v: "Failed, 2026-11-10 12:47 (card declined); Passed, 2026-11-10 13:21" },
          { k: "Payment requests from the property", v: "1: update the guarantee card, sent 2026-11-10 12:58, completed 2026-11-10 13:06 by r.salminen" },
          { k: "Card update link", v: `${HOST}, reference ${RID_OLD}` },
          { k: "Status", v: "Stayed (checked out 2026-11-20)" },
        ],
      },
      {
        spot: "e16",
        system: "Kalvio Optics finance, company travel cards",
        title: "Cards issued to Tuomas Rantanen",
        fields: [
          { k: "Mastercard ending 3381", v: "Expired 30 Nov 2026 (end of validity)" },
          { k: "Mastercard ending 7045", v: "Replacement card, issued 2026-11-19, active since 2026-11-26" },
          { k: "Card holder told of the replacement", v: "2026-11-19, by the card issuer's letter and by finance" },
        ],
      },
    ],
  },
};
