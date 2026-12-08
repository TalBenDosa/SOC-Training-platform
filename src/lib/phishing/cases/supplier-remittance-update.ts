import type { PhishCase } from "../types";

export const case_: PhishCase = {
  id: "supplier-remittance-update",
  title: "Supplier remittance details",
  channel: "email",
  level: "expert",
  company: "medcore",
  brief:
    "j.vandijk (Finance) forwarded a supplier email to the SOC at 14:20 under the supplier master-data procedure, before Friday's payment run. " +
    "Review it, decide what it is and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Anna Berg",
    fromAddress: "anna.berg@lindqvistmedical.se",
    fromSpot: "s1",
    replyTo: "Anna Berg <anna.berg@lindqvist-medical.se>",
    replyToSpot: "s5",
    to: "j.vandijk@medcorehealth.org",
    cc: "Accounts Payable <ap@medcorehealth.org>",
    date: "Tue 08/12/2026 14:06",
    dateSpot: "s3",
    subject: "RE: Invoices INV-2026-1184 and INV-2026-1201 - payment status",
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "[EXTERNAL] This message came from outside MedCore. Do not click links or open attachments unless you recognise the sender." },
    ],
    body: [
      { t: "p", inl: [{ t: "spot", spot: "s7", text: "Hi Jeroen," }] },
      { t: "p", inl: [{ t: "spot", spot: "s8", text: "Thank you for confirming that both invoices are approved for payment." }] },
      { t: "p", inl: [
        "Please note that ",
        { t: "spot", spot: "s9", text: "following our annual bank audit, our account at Varnsund Bank has been closed for incoming payments" },
        ". ",
        { t: "spot", spot: "s10", text: "Please update our remittance details before Friday's payment run and use the new account below for INV-2026-1184 and INV-2026-1201 (total EUR 86,420.00)." },
      ] },
      { t: "table", rows: [
        [["Account holder"], [{ t: "spot", spot: "s11", text: "LMS Trading SIA" }]],
        [["Bank"], [{ t: "spot", spot: "s12", text: "Daugmala Commercial Bank, Riga, Latvia" }]],
        [["IBAN"], [{ t: "spot", spot: "s13", text: "LV31 DGML 0000 4417 2093 8" }]],
        [["BIC"], ["DGMLLV2X"]],
      ] },
      { t: "p", inl: [{ t: "spot", spot: "s14", text: "The confirmation letter on our letterhead is attached for your records. Kindly confirm once the details are updated." }] },
      { t: "p", inl: ["Kind regards,"] },
      { t: "p", inl: [{ t: "spot", spot: "s15", text: "Anna Berg", bold: true }] },
      { t: "small", inl: [{ t: "spot", spot: "s16", text: "Accounts Receivable | Lindqvist Medical Supplies AB | Tel. +46 8 465 004 90 | Sveavägen 41, 111 34 Stockholm" }] },
      { t: "hr" },
      { t: "small", inl: [{ t: "spot", spot: "s17", text: "From: Jeroen van Dijk <j.vandijk@medcorehealth.org> | Sent: Monday, 7 December 2026 16:41 | To: Anna Berg <anna.berg@lindqvistmedical.se> | Cc: Accounts Payable | Subject: RE: Invoices INV-2026-1184 and INV-2026-1201 - payment status" }] },
      { t: "p", inl: [{ t: "spot", spot: "s18", text: "Hi Anna, both invoices are approved and scheduled for our payment run on Friday 11 December. Best regards, Jeroen" }] },
      { t: "hr" },
      { t: "small", inl: [{ t: "spot", spot: "s19", text: "From: Anna Berg <anna.berg@lindqvistmedical.se> | Sent: Monday, 7 December 2026 10:12 | To: Jeroen van Dijk <j.vandijk@medcorehealth.org> | Subject: Invoices INV-2026-1184 and INV-2026-1201 - payment status" }] },
      { t: "p", inl: [{ t: "spot", spot: "s20", text: "Dear Jeroen, could you let us know when INV-2026-1184 (EUR 41,870.00) and INV-2026-1201 (EUR 44,550.00) will be paid? Thank you in advance." }] },
      { t: "small", inl: [{ t: "spot", spot: "s21", text: "Anna Berg | Accounts Receivable | Lindqvist Medical Supplies AB | Tel. +46 8 465 004 70 | Sveavägen 41, 111 34 Stockholm" }] },
    ],
    attachments: [
      {
        spot: "a1",
        name: "Bank_change_confirmation_LMS.pdf",
        size: "148 KB",
        mime: "application/pdf",
        sha256: "6bfa9cee7bd068632563271b2e1669e851df57b67b2ff7e6fbeec0db7013fc5e",
        analysis: {
          magic: "PDF document, version 1.7, 1 page",
          details: [
            "Producer: Microsoft Word for Microsoft 365; created 2026-12-07 22:48 +01:00; Author field empty.",
            "No JavaScript, no embedded files, no launch actions, no form fields, no links.",
            "Text: a letter on Lindqvist Medical Supplies letterhead announcing the account LMS Trading SIA, IBAN LV31 DGML 0000 4417 2093 8, signed 'Anna Berg, Accounts Receivable'.",
            "The signature is a pasted image; the PDF carries no digital signature.",
            "Hash lookup: unknown to all five engines.",
          ],
        },
      },
    ],
    headerSpots: [
      { spot: "h1", header: "DKIM-Signature", match: "d=lindqvistmedical.se" },
      { spot: "h2", header: "Reply-To", match: "lindqvist-medical.se" },
      { spot: "h3", header: "X-OriginatorOrg", match: "lindqvistmedical.se" },
      { spot: "h4", header: "Received", match: "EUR05-DB8-obe.outbound.protection.outlook.com (40.107.20.58)" },
      { spot: "h5", header: "Return-Path", match: "anna.berg@lindqvistmedical.se" },
    ],
    reportedBy: "j.vandijk@medcorehealth.org forwarded as attachment to soc@medcorehealth.org, Tue 08/12/2026 14:20",
    rawHeaders: `Received: from AM8PR04MB7745.eurprd04.prod.outlook.com (::1) by
 AM9PR04MB8411.eurprd04.prod.outlook.com with HTTPS; Tue, 8 Dec 2026 13:06:15
 +0000
Received: from AS9PR06CA0388.eurprd06.prod.outlook.com (2603:10a6:20b:460::21)
 by AM8PR04MB7745.eurprd04.prod.outlook.com (2603:10a6:20b:3c4::16) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.8293.22; Tue, 8 Dec
 2026 13:06:14 +0000
Received: from AM4PEPF00027A63.eurprd04.prod.outlook.com
 (2603:10a6:20b:460:cafe::5e) by AS9PR06CA0388.outlook.office365.com
 (2603:10a6:20b:460::21) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.8293.22 via Frontend Transport; Tue,
 8 Dec 2026 13:06:14 +0000
Received: from EUR05-DB8-obe.outbound.protection.outlook.com (40.107.20.58) by
 AM4PEPF00027A63.mail.protection.outlook.com (10.167.16.81) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.8293.22
 via Frontend Transport; Tue, 8 Dec 2026 13:06:13 +0000
ARC-Seal: i=1; a=rsa-sha256; s=arcselector10001; d=microsoft.com; cv=none;
 b=Gq7Lm2Xc9Rt4Vb0Nw5Kz8Pj1Fh6Sd3Ye2Ua7Io4Ox9Lr0Tb5Qm8Wn3Cv6Hk1Ez4Jp
ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=microsoft.com;
 s=arcselector10001;
 h=From:Date:Subject:Message-ID:Content-Type:MIME-Version:X-MS-Exchange-AntiSpam-MessageData-ChunkCount:X-MS-Exchange-AntiSpam-MessageData-0:X-MS-Exchange-AntiSpam-MessageData-1;
 bh=Lr5Vb8Nc1Xq4Tz7Ym0Kw3Pf6Hj9Sd2Ga5Ue8Io1Ok4=;
 b=Pz3Kv6Wn9Rc2Lb5Xq8Tm1Hj4Fs7Gd0Ye3Ua6Io9Ox2Nr5Tb8Qm1Wl4Cv7Hk0Ez3Jp
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=lindqvistmedical.se;
 s=selector1;
 h=From:Date:Subject:Message-ID:Content-Type:MIME-Version:X-MS-Exchange-SenderADCheck;
 bh=Lr5Vb8Nc1Xq4Tz7Ym0Kw3Pf6Hj9Sd2Ga5Ue8Io1Ok4=;
 b=Hx2Qm7Kc4Vb9Rt0Lw5Nz1Pj8Fs3Gd6Ye0Ua2Io7Ox4Lr9Tb2Qm5Wn8Cv1Hk6Ez3Jq
Received: from DB9PR08MB7146.eurprd08.prod.outlook.com (2603:10a6:10:2a4::18)
 by DU0PR08MB9301.eurprd08.prod.outlook.com (2603:10a6:10:47d::9) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.8293.22; Tue, 8 Dec
 2026 13:06:12 +0000
Received: from DB9PR08MB7146.eurprd08.prod.outlook.com
 ([fe80::5c1a:9b2e:41d0:7c3e]) by DB9PR08MB7146.eurprd08.prod.outlook.com
 ([fe80::5c1a:9b2e:41d0:7c3e%5]) with mapi id 15.20.8293.020; Tue, 8 Dec 2026
 13:06:11 +0000
From: Anna Berg <anna.berg@lindqvistmedical.se>
To: Jeroen van Dijk <j.vandijk@medcorehealth.org>
CC: Accounts Payable <ap@medcorehealth.org>
Reply-To: Anna Berg <anna.berg@lindqvist-medical.se>
Subject: RE: Invoices INV-2026-1184 and INV-2026-1201 - payment status
Thread-Topic: Invoices INV-2026-1184 and INV-2026-1201 - payment status
Thread-Index: AQHbSf3k2Lq7Vb0Nw5Kz8Pj1Fh6Sd3YeAAB4c9KAAAGbQ
Date: Tue, 8 Dec 2026 13:06:10 +0000
Message-ID:
 <DB9PR08MB71462C3F8A1E5D0B7AC94E1AF4A12@DB9PR08MB7146.eurprd08.prod.outlook.com>
References:
 <DB9PR08MB71468E2A0C4F1B7D9E3A5C2BF4A09@DB9PR08MB7146.eurprd08.prod.outlook.com>
 <AM8PR04MB7745E1D2B9C04F6A8E3D7B1CF2A33@AM8PR04MB7745.eurprd04.prod.outlook.com>
In-Reply-To:
 <AM8PR04MB7745E1D2B9C04F6A8E3D7B1CF2A33@AM8PR04MB7745.eurprd04.prod.outlook.com>
Accept-Language: sv-SE, en-US
Content-Language: en-US
X-MS-Has-Attach: yes
X-MS-TNEF-Correlator:
X-MS-Exchange-SenderADCheck: 1
Content-Type: multipart/mixed;
	boundary="_004_DB9PR08MB71462C3F8A1E5D0B7AC94E1AF4A12DB9PR08MB7146eurp_"
MIME-Version: 1.0
Return-Path: anna.berg@lindqvistmedical.se
X-OriginatorOrg: lindqvistmedical.se
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 13:06:14.3301
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 4e9a13c7-b2d0-48f5-9a61-08dd17e1c0a8
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: 768740b9-44ef-4d51-95aa-b8de0fb44774:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 AM4PEPF00027A63:EE_|AM8PR04MB7745:EE_|AM9PR04MB8411:EE_
X-MS-Exchange-Organization-AuthSource:
 AM4PEPF00027A63.eurprd04.prod.outlook.com
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: 4e9a13c7-b2d0-48f5-9a61-08dd17e1c0a8
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|1800799024|376014|82310400026;
X-Forefront-Antispam-Report:
 CIP:40.107.20.58;CTRY:IE;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:EUR05-DB8-obe.outbound.protection.outlook.com;PTR:mail-db8eur05on2058.outbound.protection.outlook.com;CAT:NONE;SFS:(13230040)(1800799024)(376014)(82310400026);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 13:06:13.9012
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: 4e9a13c7-b2d0-48f5-9a61-08dd17e1c0a8
X-MS-Exchange-CrossTenant-Id: 768740b9-44ef-4d51-95aa-b8de0fb44774
X-MS-Exchange-CrossTenant-AuthSource:
 AM4PEPF00027A63.eurprd04.prod.outlook.com
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: AM8PR04MB7745
X-MS-Exchange-Transport-EndToEndLatency: 00:00:04.1173508
X-MS-Exchange-Processed-By-BccFoldering: 15.20.8293.020
X-Microsoft-Antispam-Mailbox-Delivery:
 ucf:0;jmr:0;auth:0;dest:I;ENG:(910001)(944506478)(944626604)(920097)(930097)(3100021)(140003);`,
  },
  tools: {
    urls: [],
    domains: [
      {
        domain: "lindqvistmedical.se",
        registered: "2004-09-21",
        registrar: "Nordreg AB",
        registrant: "Lindqvist Medical Supplies AB",
        nameServers: ["ns1.nordreg-dns.se", "ns2.nordreg-dns.se"],
        mx: ["0 lindqvistmedical-se.mail.protection.outlook.com"],
        spf: "v=spf1 include:spf.protection.outlook.com -all",
        dmarc: "v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@lindqvistmedical.se",
        dkim: [{ selector: "selector1", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAm2Hx2Qm7Kc4Vb9Rt0Lw5Nz1Pj8Fs3Gd6Ye0Ua2Io7Ox4Lr9Tb2Qm5Wn8Cv1Hk6Ez3JqLr5Vb8Nc1Xq4Tz7Ym0Kw3Pf6Hj9QIDAQAB" }],
        a: ["198.51.100.82"],
        asn: "AS64549 (Gota Hosting AB, SE)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Health and medicine", "Business"],
        firstSeen: "2004-10-03",
      },
      {
        domain: "spf.protection.outlook.com",
        registrant: "Microsoft Corporation (Exchange Online outbound, SPF include; record as published on 2026-12-09)",
        spf: "v=spf1 ip4:40.92.0.0/15 ip4:40.107.0.0/16 ip4:52.100.0.0/15 ip4:52.102.0.0/16 ip4:52.103.0.0/17 ip4:104.47.0.0/17 ip6:2a01:111:f400::/48 ip6:2a01:111:f403::/49 ip6:2a01:111:f403:8000::/51 ip6:2a01:111:f403:c000::/51 ip6:2a01:111:f403:f000::/52 -all",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Email hosting"],
      },
      {
        domain: "lindqvist-medical.se",
        registered: "2026-12-02",
        registrar: "Nordreg AB",
        registrant: "Private person (not disclosed)",
        nameServers: ["ns1.hostinglane-dns.net", "ns2.hostinglane-dns.net"],
        mx: ["10 mx.lindqvist-medical.se"],
        spf: "v=spf1 a mx -all",
        a: ["203.0.113.131"],
        asn: "AS64536 (Brisa Hosting S.L., ES)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "suspicious", note: "Newly registered; one-character variant of lindqvistmedical.se" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Newly registered domain"],
        firstSeen: "2026-12-03",
      },
    ],
    ips: [
      {
        ip: "40.107.20.58",
        asn: "AS8075 (Microsoft Corporation)",
        country: "Ireland",
        rdns: "mail-db8eur05on2058.outbound.protection.outlook.com",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean", note: "Exchange Online outbound relay (shared by many tenants)" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
    ],
    messageTrace: {
      recipients: 2,
      delivered: 2,
      replied: 0,
      note:
        "Delivered to j.vandijk and the shared ap@medcorehealth.org mailbox. 12 earlier messages from anna.berg@lindqvistmedical.se since March 2026, all with the signature 'Tel. +46 8 465 004 70' and none with a Reply-To. " +
        "ERP vendor master: Lindqvist Medical Supplies AB, account at Varnsund Bank AB, Stockholm (IBAN masked in the ERP view: SE** **** **** **** **** 2093), last changed 2023-02-14; vendor call-back number +46 8 465 004 70.",
    },
  },
  skills: ["Vendor email compromise", "Reply-To on a look-alike domain", "Authentication pass from a real but hijacked account", "Comparing a message with its own thread history", "Out-of-band verification of payment changes"],
};
