import type { PhishCase } from "../types";

const QUOTE = "https://shop.pumvara.eu/quote/Q-26-04812/pay?c=KBF-20417";
const SITE = "https://www.pumvara.eu/";
const OLD_SITE = "https://www.dornveld-technics.nl/";
const SUBJECT = "RE: Quote request: seal kits for pump P-304";
const MSG_ID = "<AM9PR03MB69174C1E8B2D0A6F93E5D7B2C4A18@AM9PR03MB6917.eurprd03.prod.outlook.com>";
const ORIG_ID = "<PA4PR03MB7342B7E19A4C2D58F0E6A3D9C1B27@PA4PR03MB7342.eurprd03.prod.outlook.com>";
const M1_ID = "<AM9PR03MB6917E2B05C7D41A93F8E6B1D0C5A3@AM9PR03MB6917.eurprd03.prod.outlook.com>";
const M1_SUBJECT = "Dornveld Technics becomes Pumvara on 1 December";
const TENANT = "074e48bd-3aa2-4d22-beaf-9767be64193b";
const USER = "s.dewaele@kortbeke.be";
const NB = "KFF-NB-0142";
const NB_IP = "10.84.12.57";
const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0";
const UA_OCT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36 Edg/155.0.0.0";
const MS_SPF = "v=spf1 ip4:40.92.0.0/15 ip4:40.107.0.0/16 ip4:52.100.0.0/15 ip4:52.102.0.0/16 ip4:52.103.0.0/17 ip4:104.47.0.0/17 ip6:2a01:111:f400::/48 ip6:2a01:111:f403::/49 ip6:2a01:111:f403:8000::/51 ip6:2a01:111:f403:c000::/51 ip6:2a01:111:f403:f000::/52 -all";
const CLEAN = [
  { engine: "Arclight", verdict: "clean" as const },
  { engine: "Vigilo", verdict: "clean" as const },
  { engine: "Northwatch", verdict: "clean" as const },
  { engine: "Kestrel", verdict: "clean" as const },
  { engine: "Bastion", verdict: "clean" as const },
];
const FRESH = [
  { engine: "Arclight", verdict: "unrated" as const },
  { engine: "Vigilo", verdict: "suspicious" as const, note: "Newly registered" },
  { engine: "Northwatch", verdict: "unrated" as const },
  { engine: "Kestrel", verdict: "unrated" as const },
  { engine: "Bastion", verdict: "unrated" as const },
];

export const case_: PhishCase = {
  id: "pump-parts-quote",
  title: "Parts quote with a payment link",
  channel: "email",
  level: "expert",
  org: { name: "Kortbeke Frozen Foods", sector: "Frozen vegetable processor (four processing lines)", country: "Belgium", size: "about 340 staff", mailPlatform: "Exchange Online (EU region)", domain: "kortbeke.be" },
  brief:
    "Alert ALR-0412871 from the web proxy's data loss prevention policy, Tue 08/12/2026 10:14 CET. Rule PCI-PAN-WEB: a payment card number in a web request from " + NB + ", user s.dewaele (Maintenance Planner), " +
    "to shop.pumvara.eu, a host in the proxy category Newly Registered Domains. The policy runs in alert mode. The user has not contacted IT. " +
    "A mail search for the host returned the message shown here. Work the alert and choose the response.",
  artifact: {
    kind: "email",
    folder: "Inbox",
    fromName: "Ruud Kamphorst",
    fromAddress: "r.kamphorst@pumvara.eu",
    fromSpot: "s1",
    to: "Sofie Dewaele <s.dewaele@kortbeke.be>",
    cc: "Joris Vanacker <j.vanacker@kortbeke.be>",
    date: "Tue 08/12/2026 09:47",
    dateSpot: "s3",
    subject: SUBJECT,
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "External email | This message comes from outside Kortbeke Frozen Foods. Check the sender before you click links or open attachments." },
    ],
    body: [
      { t: "p", inl: [{ t: "spot", spot: "s5", text: "Hi Sofie," }] },
      { t: "p", inl: [{ t: "spot", spot: "s6", text: "Thank you for your request of Thursday. Quote Q-26-04812 is below, at your contract prices for 2026." }] },
      { t: "table", rows: [
        [["Item"], ["Qty"], ["Amount"]],
        [["Mechanical seal kit 45 mm, EPDM/SiC, for pump P-304"], ["2"], ["EUR 1,224.80"]],
        [["O-ring set, FKM, food grade"], ["4"], ["EUR 187.60"]],
        [["Shaft sleeve 45 mm, AISI 316"], ["1"], ["EUR 113.50"]],
        [["Shipping"], [""], ["EUR 39.00"]],
        [[{ t: "spot", spot: "s7", text: "Total (intra-EU supply, VAT reverse charge)", bold: true }], [""], [{ t: "spot", spot: "s16", text: "EUR 1,564.90", bold: true }]],
      ] },
      { t: "p", inl: [{ t: "spot", spot: "s8", text: "Two seal kits are in stock in Venlo. If the quote is paid today they leave with tonight's shipment and arrive on Wednesday 9 December, before your line 3 stop. The quote is valid until Friday 11 December." }] },
      { t: "p", inl: [{ t: "spot", spot: "s9", text: "You can pay it as before with your purchasing card in our web shop. Since our name change the shop runs at shop.pumvara.eu; your customer account (KBF-20417) and your order history have moved with it." }] },
      { t: "p", inl: [{ t: "link", spot: "s10", text: "Pay quote Q-26-04812 online", href: QUOTE }] },
      { t: "p", inl: [{ t: "spot", spot: "s11", text: "If you prefer an invoice on 30 days instead, just reply and I will switch the order." }] },
      { t: "p", inl: ["Kind regards,"] },
      { t: "p", inl: [{ t: "spot", spot: "s12", text: "Ruud Kamphorst | Sales | Pumvara B.V. (formerly Dornveld Technics B.V.) | Venlo, the Netherlands" }] },
      { t: "p", inl: [{ t: "link", spot: "s13", text: "www.pumvara.eu", href: SITE }] },
      { t: "small", inl: [{ t: "spot", spot: "s14", text: "Dornveld Technics is now Pumvara. Our old addresses keep working until 31 March 2027: " }, { t: "link", spot: "s15", text: "www.dornveld-technics.nl", href: OLD_SITE }] },
      { t: "hr" },
      { t: "small", inl: [{ t: "spot", spot: "s17", text: "From: Sofie Dewaele <s.dewaele@kortbeke.be> | Sent: Thursday, 3 December 2026 14:22 | To: Ruud Kamphorst <r.kamphorst@pumvara.eu> | Subject: Quote request: seal kits for pump P-304" }] },
      { t: "p", inl: [{ t: "spot", spot: "s18", text: "Hi Ruud, could you quote two seal kits for our blancher pump P-304 (the same as order 2026-0877 in October), plus O-rings and a shaft sleeve? We stop line 3 for maintenance on 14 December and need the parts before then. Thanks, Sofie" }] },
    ],
    headerSpots: [
      { spot: "h1", header: "Authentication-Results", match: "spf=pass (sender IP is 40.107.105.92)" },
      { spot: "h2", header: "DKIM-Signature", match: "d=pumvara.eu" },
      { spot: "h3", header: "Received", match: "EUR03-AM7-obe.outbound.protection.outlook.com (40.107.105.92)" },
      { spot: "h4", header: "Return-Path", match: "r.kamphorst@pumvara.eu" },
      { spot: "h5", header: "X-OriginatorOrg", match: "pumvara.eu" },
      { spot: "h6", header: "In-Reply-To", match: "PA4PR03MB7342B7E19A4C2D58F0E6A3D9C1B27" },
    ],
    reportedBy: "Found by mail search for the host of alert ALR-0412871 (web proxy DLP), not reported by the user",
    rawHeaders: `Received: from PA4PR03MB7342.eurprd03.prod.outlook.com (::1) by
 AS8PR03MB8811.eurprd03.prod.outlook.com with HTTPS; Tue, 8 Dec 2026 08:47:33
 +0000
Received: from DU7P195CA0011.EURP195.PROD.OUTLOOK.COM (2603:10a6:10:54d::15)
 by PA4PR03MB7342.eurprd03.prod.outlook.com (2603:10a6:102:10c::8) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10394.7; Tue, 8 Dec
 2026 08:47:32 +0000
Received: from AM2PEPF0001C711.eurprd05.prod.outlook.com
 (2603:10a6:10:54d:cafe::2b) by DU7P195CA0011.outlook.office365.com
 (2603:10a6:10:54d::15) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10394.7 via Frontend Transport; Tue,
 8 Dec 2026 08:47:32 +0000
Received: from EUR03-AM7-obe.outbound.protection.outlook.com (40.107.105.92) by
 AM2PEPF0001C711.mail.protection.outlook.com (10.167.16.94) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.10394.7
 via Frontend Transport; Tue, 8 Dec 2026 08:47:31 +0000
ARC-Seal: i=1; a=rsa-sha256; s=arcselector10001; d=microsoft.com; cv=none;
 b=WBGmgmG9xpSm38t8nJ/4DLzc4/+HniPLawPdVdZlhwF6ZdK5y8ryo0LASInv
 FS7bG9Uu+AigwibZ7kyiULbcmQva5khmZFjaMUqfBLusTdCgUHNx/02wUQFyumOmBTJ0MEI4
 4Y0/iFmQa06USAhkMpo4LdQVp6C7tHRBV/tKvdk3W1KKCiBxs4E/YW2PtRW5BsE9tj+L6ErI
 C9Z8WoVYOtxDDwoNJIEb3tuXw49b4rBu8Qi2BJvp0x7H2/h84OItow0fU4LRVxy1sXGZestD
 QGliwnz+hfyIW2v6xXMequPSMo9QscN9x9jzBV0sm8U5OUg0Xa1V+UzGZ5+0f1vcOg==
ARC-Authentication-Results: i=1; mx.microsoft.com 1; spf=pass
 smtp.mailfrom=pumvara.eu; dmarc=pass action=none header.from=pumvara.eu;
 dkim=pass header.d=pumvara.eu; arc=none
ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=microsoft.com;
 s=arcselector10001;
 h=From:Date:Subject:Message-ID:Content-Type:MIME-Version:X-MS-Exchange-AntiSpam-MessageData-ChunkCount:X-MS-Exchange-AntiSpam-MessageData-0:X-MS-Exchange-AntiSpam-MessageData-1;
 bh=xq9vBS4AmaQUnJYSJ2BA8kvh1DWZk06z2gR1o35RCNA=;
 b=D44KsRqaQp/CSPhBGc9zEKLNQAhFcU7OmmOqqR8ISc8go/Ny19/uwH6CEZ3K
 DTnY/Qkxp5FCHSNvQt4SX1tzHUUUHrajXFbwhVO2WdF66m6yeYNxPj8DTiKCF0fhHWrkeFmo
 43mDXjyFvs62QwUuD0/UDHu950BlO0vX1MWYv7+cyvZ7fxuK8hrcVuHP4Nlnl7JsIsqi6HIL
 bTlH6joZGxPQmyoDfg7COd6qMx0IXMmFM5iUXMQTk0c5KAEULa6Tdg7DPIc4FzLjPKGHuCl2
 d29nOTdbwTfpbHQk6pXnpPFZ1ZkriFZLLaFqxVc5vug9E8gOKh/R37IYY1Eo5nRHgw==
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=pumvara.eu;
 s=selector1;
 h=From:Date:Subject:Message-ID:Content-Type:MIME-Version:X-MS-Exchange-SenderADCheck;
 bh=xq9vBS4AmaQUnJYSJ2BA8kvh1DWZk06z2gR1o35RCNA=;
 b=0+d434sXsivxfHwRdR1Ok8gpwvq5HXyoiCqtr0TgsXGzu4QQoXnYMqzSOGAP
 nyUG8JpHUqUNp6lfH0lCc1GspKEBPqjL6clmAz5cp9YELdYslf/i5axSnlfG8NDdU+9vVW6J
 S9t9KXuS+dXFdJR+4bIXJiTkojHQfrw/0/i/7DMpSBGD7Pz84nUxsHK4zh2Ectgo3Q5DiCgZ
 XcY8aXzrVGt4aM0FumwAQmPer1tAZ8oLROFlzomgjMGncPETTIsWlsv16d2wpHcPpYiR5weQ
 NQYHWtIT81HC064Yd1PISDE6wR4MtoxZ1iW+swHEqMWz6G3ajCJSVVSWu9yy/UsDhw==
Received: from AM9PR03MB6917.eurprd03.prod.outlook.com (2603:10a6:20b:2d6::11)
 by DB9PR03MB7520.eurprd03.prod.outlook.com (2603:10a6:10:2c4::9) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10394.7; Tue, 8 Dec
 2026 08:47:29 +0000
Received: from AM9PR03MB6917.eurprd03.prod.outlook.com
 ([fe80::8a41:2c7d:b3e9:61f0]) by AM9PR03MB6917.eurprd03.prod.outlook.com
 ([fe80::8a41:2c7d:b3e9:61f0%4]) with mapi id 15.20.10394.007; Tue, 8 Dec 2026
 08:47:28 +0000
From: Ruud Kamphorst <r.kamphorst@pumvara.eu>
To: Sofie Dewaele <s.dewaele@kortbeke.be>
CC: Joris Vanacker <j.vanacker@kortbeke.be>
Subject: RE: Quote request: seal kits for pump P-304
Thread-Topic: Quote request: seal kits for pump P-304
Thread-Index: Ad2DKV20fxiL7vjENeulQhdHDjAhJwDx2K8n
Date: Tue, 8 Dec 2026 08:47:27 +0000
Message-ID:
 ${MSG_ID}
References: ${ORIG_ID}
In-Reply-To: ${ORIG_ID}
Accept-Language: nl-NL, en-US
Content-Language: en-US
X-MS-Has-Attach:
X-MS-TNEF-Correlator:
X-MS-Exchange-SenderADCheck: 1
Authentication-Results-Original: dkim=none (message not signed)
 header.d=none;dmarc=none action=none header.from=pumvara.eu;
Content-Type: multipart/alternative;
 boundary="_000_AM9PR03MB69174C1E8B2D0A6F93E5D7B2C4A18AM9PR03MB6917eurp_"
MIME-Version: 1.0
Return-Path: <r.kamphorst@pumvara.eu>
X-OriginatorOrg: pumvara.eu
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 08:47:32.1180
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 e138a3a9-d3f7-4e49-96cb-08df5507e54c
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: ${TENANT}:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 AM2PEPF0001C711:EE_|PA4PR03MB7342:EE_|AS8PR03MB8811:EE_
X-MS-Exchange-Organization-AuthSource:
 AM2PEPF0001C711.eurprd05.prod.outlook.com
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: e138a3a9-d3f7-4e49-96cb-08df5507e54c
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|1800799024|376014|82310400026;
X-Forefront-Antispam-Report:
 CIP:40.107.105.92;CTRY:NL;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:EUR03-AM7-obe.outbound.protection.outlook.com;PTR:mail-am7eur03on2092.outbound.protection.outlook.com;CAT:NONE;SFS:(13230040)(1800799024)(376014)(82310400026);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 08:47:31.9044
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: e138a3a9-d3f7-4e49-96cb-08df5507e54c
X-MS-Exchange-CrossTenant-Id: ${TENANT}
X-MS-Exchange-CrossTenant-AuthSource:
 AM2PEPF0001C711.eurprd05.prod.outlook.com
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: PA4PR03MB7342
X-MS-Exchange-Transport-EndToEndLatency: 00:00:05.2207714
X-MS-Exchange-Processed-By-BccFoldering: 15.20.10394.007
X-Microsoft-Antispam-Mailbox-Delivery:
 ucf:0;jmr:0;auth:0;dest:I;ENG:(910001)(944506478)(944626604)(920097)(930097)(3100021)(140003);`,
    gateway: {
      mxHop: "AM2PEPF0001C711.mail.protection.outlook.com",
      stamp: `Authentication-Results: spf=pass (sender IP is 40.107.105.92)
 smtp.mailfrom=pumvara.eu; dkim=pass (signature was verified)
 header.d=pumvara.eu;dmarc=pass action=none
 header.from=pumvara.eu;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of pumvara.eu designates
 40.107.105.92 as permitted sender) receiver=protection.outlook.com;
 client-ip=40.107.105.92; helo=EUR03-AM7-obe.outbound.protection.outlook.com;
 pr=C`,
    },
  },
  tools: {
    people: [
      { user: "r.kamphorst", role: "Sales at Pumvara, our pump-parts supplier (outside our directory)" },
      { user: "s.dewaele", role: "Maintenance planner" },
      { user: "a.bekaert", role: "Accounts payable" },
      { user: "f.claeys", role: "Finance controller" },
      { user: "m.desmet", role: "Maintenance technician, processing lines" },
      { user: "j.vanacker", role: "Line maintenance supervisor" },
    ],
    urls: [
      {
        url: QUOTE,
        finalUrl: QUOTE,
        finalTitle: "Quote Q-26-04812 | Pumvara web shop",
        formAction: "https://shop.pumvara.eu/checkout/payment",
        httpRequests: [
          { method: "GET", url: QUOTE, status: 200, note: "text/html, 38 KB; Server: nginx" },
          { method: "GET", url: "https://shop.pumvara.eu/assets/shop.css", status: 200, note: "text/css, 27 KB" },
          { method: "GET", url: "https://shop.pumvara.eu/assets/checkout.js", status: 200, note: "application/javascript, 21 KB" },
        ],
        screenshotNote: "Pumvara web shop page 'Quote Q-26-04812' for customer KBF-20417 (Kortbeke Frozen Foods): the three parts lines and shipping, total EUR 1,564.90, then a card form (cardholder name, card number, expiry, CVC) with a button 'Pay EUR 1,564.90'. The form posts to /checkout/payment on shop.pumvara.eu. Header links: Catalogue, My account, Contact.",
      },
      {
        url: SITE,
        finalUrl: SITE,
        finalTitle: "Pumvara | Pumps, seals and spare parts for the food industry",
        httpRequests: [
          { method: "GET", url: SITE, status: 200, note: "text/html, 61 KB; Server: nginx" },
          { method: "GET", url: "https://www.pumvara.eu/assets/site.css", status: 200, note: "text/css, 33 KB" },
        ],
        screenshotNote: "Company home page with a banner 'Dornveld Technics is now Pumvara', product groups (pumps, mechanical seals, valves, hygienic fittings), a 'Web shop' link to shop.pumvara.eu and a contact page with an address in Venlo, the Netherlands.",
      },
      {
        url: OLD_SITE,
        redirects: [
          { url: OLD_SITE, status: 301 },
          { url: SITE, status: 200 },
        ],
        finalUrl: SITE,
        finalTitle: "Pumvara | Pumps, seals and spare parts for the food industry",
        httpRequests: [
          { method: "GET", url: OLD_SITE, status: 301, note: "Location: https://www.pumvara.eu/; Server: nginx" },
          { method: "GET", url: SITE, status: 200, note: "text/html, 61 KB; Server: nginx" },
        ],
        screenshotNote: "The same Pumvara home page as www.pumvara.eu, reached through a 301 from www.dornveld-technics.nl.",
      },
    ],
    domains: [
      {
        domain: "pumvara.eu",
        registered: "2026-11-17",
        registrar: "Lekstroom Hosting B.V.",
        registrant: "NOT DISCLOSED (EURid public WHOIS)",
        nameServers: ["ns1.lekstroom-dns.nl", "ns2.lekstroom-dns.nl"],
        mx: ["0 pumvara-eu.mail.protection.outlook.com"],
        spf: "v=spf1 include:spf.protection.outlook.com -all",
        dmarc: "v=DMARC1; p=none; rua=mailto:dmarc@pumvara.eu",
        dkim: [{ selector: "selector1", cname: "selector1-pumvara-eu._domainkey.dornveldtechnics.r-v1.dkim.mail.microsoft", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2uo3zoYdSOKO+odZpqqOmg6UysInhQo63407SMSS2uhhC1Tcq6pYyPygAZQ8G6mzrnhxdNpkYSMNx2Wveg0c011gtUMQy/rCtCkvevsDPnIheRU8yjVMyaHTIgXTeoZ7xvSjBjpOxSfPc1b+kUV6Brh6HjoW9t7UB65tGiRIwW8SiIzbBNWz428P4A2MI5m3rN1CxIlR0G9KGLM7H88zFqVA+75G4G8Sr8Uj5RdP0mZLqVlKXJpQbVjmL+VsdBoYIxRsMH+jo43SVM1NQsaKBoHEGTcT7pbBy2ek7nso08JNm1EDgs/MRr8oxnSnf+CWEFvF6ShT0TXDkwZ7w/RzfQIDAQAB" }],
        a: ["198.51.100.243"],
        asn: "AS64710 (Lekstroom Hosting B.V., NL)",
        reputation: [{ engine: "Arclight", verdict: "unrated" }, { engine: "Vigilo", verdict: "suspicious", note: "Registered 2026-11-17" }, { engine: "Northwatch", verdict: "unrated" }, { engine: "Kestrel", verdict: "unrated" }, { engine: "Bastion", verdict: "unrated" }],
        categories: ["Business"],
        firstSeen: "2026-11-18",
        cert: {
          issuer: "Let's Encrypt YR2",
          subject: "CN=pumvara.eu",
          san: ["pumvara.eu", "www.pumvara.eu", "shop.pumvara.eu"],
          notBefore: "2026-11-18",
          notAfter: "2027-02-16",
          ctFirstSeen: "2026-11-18",
        },
      },
      {
        domain: "shop.pumvara.eu",
        a: ["198.51.100.244"],
        asn: "AS64710 (Lekstroom Hosting B.V., NL)",
        reputation: [{ engine: "Arclight", verdict: "unrated" }, { engine: "Vigilo", verdict: "suspicious", note: "Parent domain registered 2026-11-17" }, { engine: "Northwatch", verdict: "unrated" }, { engine: "Kestrel", verdict: "unrated" }, { engine: "Bastion", verdict: "unrated" }],
        categories: ["Shopping"],
      },
      {
        domain: "dornveld-technics.nl",
        registered: "2010-03-02",
        registrar: "Lekstroom Hosting B.V.",
        registrant: "Not shown (SIDN public WHOIS)",
        nameServers: ["ns1.lekstroom-dns.nl", "ns2.lekstroom-dns.nl"],
        mx: ["0 dornveld-technics-nl.mail.protection.outlook.com"],
        spf: "v=spf1 include:spf.protection.outlook.com -all",
        dmarc: "v=DMARC1; p=quarantine; rua=mailto:dmarc@dornveld-technics.nl",
        dkim: [{ selector: "selector1", cname: "selector1-dornveld-technics-nl._domainkey.dornveldtechnics.onmicrosoft.com", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAm70mYQUfRPUHjiyP9P8Rc2LK1RBRGFBGkvMyE7GH2VIfUQN00PhOQcjuTupd1lLNmRYhdvvJieUiENlwT6MBuYq47C5ozYNVa6Y0l4RwECtCmfcNsoONrNqHgjw4ZudHrZEmrxwD7xXJY310NfBPh+GiLO3UB7CG2MLO6DT0giJB2xCNqUy6UBvl4tWyBTjmBLoow12ZVLs8b8XoY+j2Q48MNRy5YRZ/bAoC45smxqIl75WWHrmI4hEyQgfVZtAvZlA3/J0SKk9IJSJuEeRZLhwlspoHKQAWY5JHvvPzlbaFp382mL5afyNrVsU6p9Rqk0QHh+CqambdabNZ6gY+SwIDAQAB" }],
        a: ["198.51.100.243"],
        asn: "AS64710 (Lekstroom Hosting B.V., NL)",
        reputation: CLEAN,
        categories: ["Business", "Industrial equipment"],
        firstSeen: "2010-03-15",
        cert: {
          issuer: "Let's Encrypt YR1",
          subject: "CN=dornveld-technics.nl",
          san: ["dornveld-technics.nl", "www.dornveld-technics.nl", "shop.dornveld-technics.nl"],
          notBefore: "2026-10-30",
          notAfter: "2027-01-28",
          ctFirstSeen: "2026-10-30",
        },
      },
      {
        domain: "spf.protection.outlook.com",
        spf: MS_SPF,
        reputation: CLEAN,
        categories: ["Email hosting"],
      },
    ],
    ips: [
      {
        ip: "40.107.105.92",
        asn: "AS8075 (Microsoft Corporation)",
        country: "Netherlands",
        rdns: "mail-am7eur03on2092.outbound.protection.outlook.com",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean", note: "Exchange Online outbound relay (shared by many tenants)" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
      { ip: "198.51.100.243", asn: "AS64710 (Lekstroom Hosting B.V.)", country: "Netherlands", rdns: "web-ams-17.lekstroom-dns.nl", reputation: CLEAN },
      { ip: "198.51.100.244", asn: "AS64710 (Lekstroom Hosting B.V.)", country: "Netherlands", rdns: "shop-ams-04.lekstroom-dns.nl", reputation: CLEAN },
    ],
    messageTrace: { recipients: 2, delivered: 2 },
    proxyTz: "CET/CEST (Europe/Brussels)",
    proxyLogs: [
      { spot: "e8", time: "2026-10-13 14:05:58", user: USER, host: NB, clientIp: NB_IP, method: "POST", url: "https://shop.dornveld-technics.nl/checkout/payment", status: 302, bytes: 412, requestBytes: 1176, location: "https://shop.dornveld-technics.nl/checkout/3ds?o=2026-0877", referer: "https://shop.dornveld-technics.nl/cart", action: "allowed", userAgent: UA_OCT, category: "Business" },
      { spot: "e9", time: "2026-12-07 15:31:12", user: "m.desmet@kortbeke.be", host: "KFF-WS-0218", clientIp: "10.84.20.31", method: "GET", url: "https://www.pumvara.eu/catalogue/valves", status: 200, bytes: 48530, action: "allowed", userAgent: UA, category: "Newly Registered Domains" },
      { spot: "e10", time: "2026-12-08 09:52:08", user: USER, host: NB, clientIp: NB_IP, method: "GET", url: OLD_SITE, status: 301, bytes: 303, location: SITE, action: "allowed", userAgent: UA, category: "Business" },
      { spot: "e11", time: "2026-12-08 09:52:08", user: USER, host: NB, clientIp: NB_IP, method: "GET", url: SITE, status: 200, bytes: 61204, action: "allowed", userAgent: UA, category: "Newly Registered Domains" },
      { spot: "e12", time: "2026-12-08 10:13:51", user: USER, host: NB, clientIp: NB_IP, method: "GET", url: QUOTE, status: 200, bytes: 38912, action: "allowed", userAgent: UA, category: "Newly Registered Domains" },
      { spot: "e13", time: "2026-12-08 10:14:36", user: USER, host: NB, clientIp: NB_IP, method: "POST", url: "https://shop.pumvara.eu/checkout/payment", status: 302, bytes: 418, requestBytes: 1203, location: "https://shop.pumvara.eu/checkout/3ds?o=SO-26-11873", referer: QUOTE, action: "allowed (DLP rule PCI-PAN-WEB matched, alert ALR-0412871)", userAgent: UA, category: "Newly Registered Domains" },
      { spot: "e14", time: "2026-12-08 10:14:37", user: USER, host: NB, clientIp: NB_IP, method: "GET", url: "https://shop.pumvara.eu/checkout/3ds?o=SO-26-11873", status: 200, bytes: 9134, referer: QUOTE, action: "allowed", userAgent: UA, category: "Newly Registered Domains" },
      { spot: "e15", time: "2026-12-08 10:14:58", user: USER, host: NB, clientIp: NB_IP, method: "GET", url: "https://shop.pumvara.eu/checkout/complete?o=SO-26-11873", status: 200, bytes: 12877, referer: "https://shop.pumvara.eu/checkout/3ds?o=SO-26-11873", action: "allowed", userAgent: UA, category: "Newly Registered Domains" },
    ],
    mailboxSearch: {
      tz: "CET/CEST (Europe/Brussels)",
      rows: [
        { spot: "e1", time: "2026-12-08 09:47:31", recipient: USER, sender: "r.kamphorst@pumvara.eu", subject: SUBJECT, status: "Delivered (Inbox)", messageId: MSG_ID },
        { spot: "e2", time: "2026-12-08 09:47:31", recipient: "j.vanacker@kortbeke.be", sender: "r.kamphorst@pumvara.eu", subject: SUBJECT, status: "Delivered (Inbox)", messageId: MSG_ID },
        { spot: "e3", time: "2026-12-03 14:22:41", recipient: "r.kamphorst@pumvara.eu", sender: USER, subject: "Quote request: seal kits for pump P-304", status: "Sent (outbound)", messageId: ORIG_ID },
        { spot: "e4", time: "2026-11-23 10:05:19", recipient: USER, sender: "service@dornveld-technics.nl", subject: M1_SUBJECT, status: "Delivered (Inbox)", messageId: M1_ID, open: "m1" },
        { spot: "e5", time: "2026-11-23 10:05:19", recipient: "ap@kortbeke.be", sender: "service@dornveld-technics.nl", subject: M1_SUBJECT, status: "Delivered (Inbox)", messageId: M1_ID },
        { spot: "e6", time: "2026-10-13 14:07:02", recipient: USER, sender: "webshop@dornveld-technics.nl", subject: "Order 2026-0877 confirmed", status: "Delivered (Inbox)", messageId: "<shop-order-2026-0877.1791893222@shop.dornveld-technics.nl>" },
        { spot: "e7", time: "2026-12-08 10:15:04", recipient: USER, sender: "webshop@pumvara.eu", subject: "Order SO-26-11873: payment received", status: "Delivered (Inbox)", messageId: "<shop-order-SO-26-11873.1796721304@shop.pumvara.eu>" },
      ],
      messages: [
        {
          id: "m1",
          from: "Dornveld Technics <service@dornveld-technics.nl>",
          to: "Dornveld Technics <service@dornveld-technics.nl>",
          date: "Mon 23/11/2026 10:05",
          subject: M1_SUBJECT,
          rawHeaders: `Received: from PA4PR03MB7342.eurprd03.prod.outlook.com (::1) by
 AS8PR03MB8811.eurprd03.prod.outlook.com with HTTPS; Mon, 23 Nov 2026 09:05:20
 +0000
Received: from DU7P195CA0004.EURP195.PROD.OUTLOOK.COM (2603:10a6:10:54d::8)
 by PA4PR03MB7342.eurprd03.prod.outlook.com (2603:10a6:102:10c::8) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10394.7; Mon, 23 Nov
 2026 09:05:19 +0000
Received: from AM2PEPF0001C70E.eurprd05.prod.outlook.com
 (2603:10a6:10:54d:cafe::5c) by DU7P195CA0004.outlook.office365.com
 (2603:10a6:10:54d::8) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10394.7 via Frontend Transport; Mon,
 23 Nov 2026 09:05:19 +0000
Authentication-Results: spf=pass (sender IP is 40.107.105.92)
 smtp.mailfrom=dornveld-technics.nl; dkim=pass (signature was verified)
 header.d=dornveld-technics.nl;dmarc=pass action=none
 header.from=dornveld-technics.nl;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of dornveld-technics.nl
 designates 40.107.105.92 as permitted sender)
 receiver=protection.outlook.com; client-ip=40.107.105.92;
 helo=EUR03-AM7-obe.outbound.protection.outlook.com; pr=C
Received: from EUR03-AM7-obe.outbound.protection.outlook.com (40.107.105.92) by
 AM2PEPF0001C70E.mail.protection.outlook.com (10.167.16.91) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.10394.7
 via Frontend Transport; Mon, 23 Nov 2026 09:05:18 +0000
ARC-Seal: i=1; a=rsa-sha256; s=arcselector10001; d=microsoft.com; cv=none;
 b=EXo2Q+f2VW/p5/UED/8QxDu65fp+UFQvgaed76VFuWMtfPpBcczJIqr0mRF9
 1HQlD6fypzo4m9+Q4dvmIB83VzNmd7u2nZi0Z8fJA/lJe/efczn5xKNnkWAkk48cUjz1AVWA
 q9Sm3jfTueDwpUhm9e3klNRRpwLHMcGorK7uE6DJuXnG73svtNRCp0uGT5TyXmbMmsZZ7FtB
 lWnaT++vkdF0TeJIuNwPS9XMzOk/G49Pz9bj6Aq+Zicx799IOa/wImGjW+K6/1beVNdrRmq3
 UY1Ko86md93u5tlU/ddTxgGDdwk4cdqIxzktwQHmzpQbmmU/GNI7i6WfOwM/0Ouvew==
ARC-Authentication-Results: i=1; mx.microsoft.com 1; spf=pass
 smtp.mailfrom=dornveld-technics.nl; dmarc=pass action=none
 header.from=dornveld-technics.nl; dkim=pass header.d=dornveld-technics.nl;
 arc=none
ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=microsoft.com;
 s=arcselector10001;
 h=From:Date:Subject:Message-ID:Content-Type:MIME-Version:X-MS-Exchange-AntiSpam-MessageData-ChunkCount:X-MS-Exchange-AntiSpam-MessageData-0:X-MS-Exchange-AntiSpam-MessageData-1;
 bh=e63xrv7Pre+L64tMpU8o+yqzQ2YH7BW7A519UhWYvE4=;
 b=4E2Qwqqco81SLakcgWaqfScbDXVAUlphMcGX99DPAMyZiA8KJKk/qQRiMUVj
 zp+4KFk20GagWm4iTKx9406FZplQBdfHi4WHfN58mDqm0BX8kXdUu3K0FmUmVh13i5gMMBXx
 7/v88rXBv3Gq4GXEDHKvNfSukONQc8vF4b6FA3OavBKYacVkwZZEfgKTzMDqfDWhatgLQTdk
 oReOmyzLCkR4VCEl+4GUsJ2HvmICj9/UQoJWcJ+ibmD3VYzCDUGOrtSI2NG+PjGW6gb9IAx8
 3SJr5W40z+CvSA4NwfJz36f7uhHepGe1Toa2P226Ehkb1JHKQpDEzBKSvjGiWIoiHQ==
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=dornveld-technics.nl;
 s=selector1;
 h=From:Date:Subject:Message-ID:Content-Type:MIME-Version:X-MS-Exchange-SenderADCheck;
 bh=e63xrv7Pre+L64tMpU8o+yqzQ2YH7BW7A519UhWYvE4=;
 b=Y3eFQ3T6SePprElUn4JaE8WP+kLIqfXcMtukGy4wvECJYFco5HrAXHiB/MKP
 gBRmUC3T+LNss2TtRjeu7wLIGxx8x1v6z8ydZCavspP8rNULJKVYC9nLCcOJ/oQk5+BDCbsQ
 FeQPNPqAamcUx1AGfCvP9jgje5/WTcoGxhgxJlA/NcchJvasRLvXoqCKf3wkjMUR/slA8RTD
 ZFAITPUY0qFvG6IqPqoJECYVi2HRp6oXZUukHe3nRrtj1Mx7ChwZSPVrB8MftgsraVhYt8X6
 KJk8fn2OghJWze+9yKpwuI+pnNtZqjE5shXqPdVQQl/jd6VbkFsnzvxsWq9B5o0vxg==
Received: from AM9PR03MB6917.eurprd03.prod.outlook.com (2603:10a6:20b:2d6::11)
 by DB9PR03MB7520.eurprd03.prod.outlook.com (2603:10a6:10:2c4::9) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10394.7; Mon, 23 Nov
 2026 09:05:16 +0000
Received: from AM9PR03MB6917.eurprd03.prod.outlook.com
 ([fe80::8a41:2c7d:b3e9:61f0]) by AM9PR03MB6917.eurprd03.prod.outlook.com
 ([fe80::8a41:2c7d:b3e9:61f0%4]) with mapi id 15.20.10394.007; Mon, 23 Nov 2026
 09:05:15 +0000
From: Dornveld Technics <service@dornveld-technics.nl>
To: Dornveld Technics <service@dornveld-technics.nl>
Subject: Dornveld Technics becomes Pumvara on 1 December
Thread-Topic: Dornveld Technics becomes Pumvara on 1 December
Date: Mon, 23 Nov 2026 09:05:14 +0000
Message-ID:
 ${M1_ID}
Accept-Language: nl-NL, en-US
Content-Language: en-US
X-MS-Has-Attach:
X-MS-Exchange-SenderADCheck: 1
Authentication-Results-Original: dkim=none (message not signed)
 header.d=none;dmarc=none action=none header.from=dornveld-technics.nl;
Content-Type: multipart/alternative;
 boundary="_000_AM9PR03MB6917E2B05C7D41A93F8E6B1D0C5A3AM9PR03MB6917eurp_"
MIME-Version: 1.0
Return-Path: <service@dornveld-technics.nl>
X-OriginatorOrg: dornveld-technics.nl
X-MS-Exchange-Organization-Network-Message-Id:
 dfc157c5-f4b0-470b-b38f-08df4940e515
X-MS-Exchange-Organization-AuthAs: Anonymous
X-Microsoft-Antispam: BCL:0;ARA:13230040|1800799024|376014;
X-Forefront-Antispam-Report:
 CIP:40.107.105.92;CTRY:NL;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:EUR03-AM7-obe.outbound.protection.outlook.com;PTR:mail-am7eur03on2092.outbound.protection.outlook.com;CAT:NONE;SFS:(13230040)(1800799024)(376014);DIR:INB;
X-MS-Exchange-CrossTenant-Id: ${TENANT}`,
          body:
            "Dear customer,\n\n" +
            "On 1 December 2026 Dornveld Technics B.V. becomes Pumvara B.V. It is the same company with the same people, the same Chamber of Commerce entry and the same bank account.\n\n" +
            "What changes:\n" +
            "- Our name, on invoices from 1 December.\n" +
            "- Our website and web shop: www.pumvara.eu and shop.pumvara.eu. Your web shop account, your prices and your order history move with you; you sign in with the same email address and password.\n" +
            "- Our email addresses: firstname initial and surname @pumvara.eu, for example r.kamphorst@pumvara.eu. Mail to @dornveld-technics.nl keeps arriving until 31 March 2027, and www.dornveld-technics.nl forwards to the new site.\n\n" +
            "What does not change: our bank account, our payment terms and your card payments in the web shop. We will not send you new bank details. If anyone asks you to pay to a new account in our name, call your contact on the number you already have.\n\n" +
            "Kind regards,\nThe Dornveld Technics team (Pumvara from 1 December)\nVenlo, the Netherlands",
        },
      ],
    },
    businessRecords: [
      {
        spot: "e16",
        system: "Web proxy: data loss prevention",
        title: "Alert ALR-0412871",
        fields: [
          { k: "Rule", v: "PCI-PAN-WEB: payment card number in an HTTP request body to a host in the category Newly Registered Domains" },
          { k: "Mode", v: "Alert (request allowed)" },
          { k: "Time", v: "2026-12-08 10:14:36 CET" },
          { k: "User", v: "s.dewaele@kortbeke.be" },
          { k: "Device", v: NB + " (" + NB_IP + ")" },
          { k: "Destination", v: "POST https://shop.pumvara.eu/checkout/payment" },
          { k: "Matched data", v: "1 card number (Luhn-valid, shown as **** **** **** 4417), 1 expiry date, 1 three-digit security code field" },
          { k: "Alerts for this user in 2026", v: "1 (this one)" },
        ],
      },
      {
        spot: "e17",
        system: "ERP: purchasing",
        title: "PO-2026-1187: seal kits for pump P-304 (line 3 blancher)",
        fields: [
          { k: "Supplier", v: "30418 Pumvara B.V." },
          { k: "Supplier quote", v: "Q-26-04812 of 2026-12-08" },
          { k: "Lines", v: "2 x mechanical seal kit 45 mm EUR 1,224.80; 4 x O-ring set FKM EUR 187.60; 1 x shaft sleeve 45 mm EUR 113.50; shipping EUR 39.00" },
          { k: "Total", v: "EUR 1,564.90 (intra-EU supply, VAT reverse charge)" },
          { k: "Payment", v: "Purchasing card ending 4417 (cardholder s.dewaele)" },
          { k: "Requested by", v: "s.dewaele@kortbeke.be, 2026-12-08 09:58 CET" },
          { k: "Approved", v: "j.vanacker@kortbeke.be (Maintenance Manager), 2026-12-08 10:06 CET" },
          { k: "Card transaction", v: "Matched 2026-12-08 10:16 CET: EUR 1,564.90, merchant PUMVARA BV, order SO-26-11873" },
        ],
      },
      {
        spot: "e18",
        system: "ERP vendor master (read-only view)",
        title: "Vendor 30418 Pumvara B.V.",
        fields: [
          { k: "Name", v: "Pumvara B.V. (until 2026-11-30: Dornveld Technics B.V.)" },
          { k: "Supplier since", v: "2014-05" },
          { k: "Chamber of Commerce entry", v: "Unchanged; name change filed 2026-11-12" },
          { k: "Email domains", v: "pumvara.eu (added 2026-11-24); dornveld-technics.nl (until 2027-03-31)" },
          { k: "Web shop", v: "shop.pumvara.eu (added 2026-11-24); before: shop.dornveld-technics.nl" },
          { k: "Bank account", v: "NL** **** **** **** 3381 (masked), unchanged since 2014" },
          { k: "Payment methods", v: "Purchasing card in the web shop, or invoice at 30 days" },
          { k: "Last change", v: "2026-11-24 10:31 CET by a.bekaert@kortbeke.be (Accounts Payable), second approver f.claeys@kortbeke.be (Finance Controller)" },
          { k: "Change basis", v: "Supplier letter of 2026-11-23; call-back on 2026-11-24 10:12 CET to the number on file since 2014, answered by r.kamphorst (Sales)" },
        ],
      },
      {
        spot: "e19",
        system: "Purchasing card programme (issuer portal)",
        title: "Card ending 4417 (s.dewaele): authorisation 2026-12-08 10:14:55 CET",
        fields: [
          { k: "Merchant name", v: "PUMVARA BV VENLO NL" },
          { k: "Acquirer merchant ID", v: "490118273354" },
          { k: "MCC", v: "5085 (Industrial supplies)" },
          { k: "Amount", v: "EUR 1,564.90" },
          { k: "Channel", v: "E-commerce, 3-D Secure 2.2" },
          { k: "Cardholder authentication", v: "Challenge approved in the issuer app on the cardholder's enrolled phone, 10:14:52 CET" },
          { k: "Merchant order reference", v: "SO-26-11873" },
          { k: "Result", v: "Approved" },
        ],
      },
      {
        spot: "e20",
        system: "Purchasing card programme (issuer portal)",
        title: "Card ending 4417 (s.dewaele): authorisation 2026-10-13 14:06:20 CEST",
        fields: [
          { k: "Merchant name", v: "DORNVELD TECHNICS BV VENLO NL" },
          { k: "Acquirer merchant ID", v: "490118273354" },
          { k: "MCC", v: "5085 (Industrial supplies)" },
          { k: "Amount", v: "EUR 2,118.35" },
          { k: "Channel", v: "E-commerce, 3-D Secure 2.2" },
          { k: "Cardholder authentication", v: "Challenge approved in the issuer app on the cardholder's enrolled phone, 14:06:12 CEST" },
          { k: "Merchant order reference", v: "2026-0877" },
          { k: "Result", v: "Approved" },
        ],
      },
    ],
  },
};
