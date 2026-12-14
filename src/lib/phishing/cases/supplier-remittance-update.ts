import type { PhishCase } from "../types";

export const case_: PhishCase = {
  id: "supplier-remittance-update",
  title: "Supplier remittance details",
  channel: "email",
  level: "advanced",
  org: { name: "Farmagros", sector: "Pharmacy wholesaler", country: "Denmark", size: "about 900 staff", mailPlatform: "Exchange Online (EU region)", domain: "farmagros.dk" },
  brief:
    "ERP control alert FIN-VM-07 ('Vendor bank change less than 5 days before a payment run') at 15:02 on change request CR-2026-0912 for vendor 40217 Lindqvist Medical Supplies AB. " +
    "The change was entered by s.abildgaard (Accounts Payable) at 14:31; the second approval by j.thybo is on hold until the SOC closes this ticket. " +
    "The change names a supplier email of 14:06 as its source document; the mail search found it in the Accounts Payable mailbox and it is attached, with the ERP records. " +
    "Decide what the email is, mark what supports your decision, scope it and choose the response.",
  artifact: {
    kind: "email",
    folder: "Inbox",
    fromName: "Anna Berg",
    fromAddress: "anna.berg@lindqvistmedical.se",
    fromSpot: "s1",
    to: "r.holmgaard@farmagros.dk",
    cc: "Accounts Payable <ap@farmagros.dk>",
    date: "Tue 08/12/2026 14:06",
    dateSpot: "s3",
    subject: "RE: Invoices INV-2026-1184 and INV-2026-1201 - payment status",
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "External email: this message was sent from outside Farmagros. Think before you click, open or reply." },
    ],
    body: [
      { t: "p", inl: [{ t: "spot", spot: "s7", text: "Hi Rasmus," }] },
      { t: "p", inl: [{ t: "spot", spot: "s8", text: "Thank you for confirming that both invoices are approved for payment." }] },
      { t: "p", inl: [
        "Please note that ",
        { t: "spot", spot: "s9", text: "following our annual bank audit, our account at Varnsund Bank has been closed for incoming payments" },
        ". ",
        { t: "spot", spot: "s10", text: "Please update our remittance details before Friday's payment run and use our new account for INV-2026-1184 and INV-2026-1201 (total EUR 86,420.00)." },
      ] },
      { t: "p", inl: [{ t: "spot", spot: "s14", text: "The new account details are in the attached confirmation letter on our letterhead. Kindly confirm once the details are updated." }] },
      { t: "p", inl: ["Kind regards,"] },
      { t: "p", inl: [{ t: "spot", spot: "s15", text: "Anna Berg", bold: true }] },
      { t: "small", inl: [{ t: "spot", spot: "s16", text: "Accounts Receivable | Lindqvist Medical Supplies AB | Tel. +46 8 465 004 90 | Sveavägen 41, 111 34 Stockholm" }] },
      { t: "hr" },
      { t: "small", inl: [{ t: "spot", spot: "s17", text: "From: Rasmus Holmgaard <r.holmgaard@farmagros.dk> | Sent: Monday, 7 December 2026 16:41 | To: Anna Berg <anna.berg@lindqvistmedical.se> | Cc: Accounts Payable | Subject: RE: Invoices INV-2026-1184 and INV-2026-1201 - payment status" }] },
      { t: "p", inl: [{ t: "spot", spot: "s18", text: "Hi Anna, both invoices are approved and scheduled for our payment run on Friday 11 December. Best regards, Rasmus" }] },
      { t: "hr" },
      { t: "small", inl: [{ t: "spot", spot: "s19", text: "From: Anna Berg <anna.berg@lindqvistmedical.se> | Sent: Monday, 7 December 2026 11:12 | To: Rasmus Holmgaard <r.holmgaard@farmagros.dk> | Subject: Invoices INV-2026-1184 and INV-2026-1201 - payment status" }] },
      { t: "p", inl: [{ t: "spot", spot: "s20", text: "Dear Rasmus, could you let us know when INV-2026-1184 (EUR 41,870.00) and INV-2026-1201 (EUR 44,550.00) will be paid? Thank you in advance." }] },
      { t: "small", inl: [{ t: "spot", spot: "s21", text: "Anna Berg | Accounts Receivable | Lindqvist Medical Supplies AB | Tel. +46 8 465 004 90 | Sveavägen 41, 111 34 Stockholm" }] },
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
            "Text: a letter on Lindqvist Medical Supplies letterhead announcing the new account: holder 'Lindqvist Medical Supplies SIA', Daugmala Commercial Bank, Riga, IBAN LV31 DGML 0000 4417 2093 8, BIC DGMLLV2X; signed 'Anna Berg, Accounts Receivable'.",
            "The signature is a pasted image; the PDF carries no digital signature.",
            "Hash lookup: unknown to all five engines.",
          ],
        },
      },
    ],
    headerSpots: [
      { spot: "h6", header: "Authentication-Results", match: "spf=pass (sender IP is 40.107.20.58)" },
      { spot: "h1", header: "DKIM-Signature", match: "d=lindqvistmedical.se" },
      { spot: "h2", header: "Reply-To", match: "lindqvist-medical.se" },
      { spot: "h3", header: "X-OriginatorOrg", match: "lindqvistmedical.se" },
      { spot: "h4", header: "Received", match: "EUR05-DB8-obe.outbound.protection.outlook.com (40.107.20.58)" },
      { spot: "h5", header: "Return-Path", match: "anna.berg@lindqvistmedical.se" },
    ],
    reportedBy: "Not reported by a user: found by mail search for the source document of ERP control alert FIN-VM-07 (CR-2026-0912), Tue 08/12/2026 15:06",
    rawHeaders: `Received: from AM8PR04MB7745.eurprd04.prod.outlook.com (::1) by
 AM9PR04MB8411.eurprd04.prod.outlook.com with HTTPS; Tue, 8 Dec 2026 13:06:15
 +0000
Received: from AS9PR06CA0388.eurprd06.prod.outlook.com (2603:10a6:20b:460::21)
 by AM8PR04MB7745.eurprd04.prod.outlook.com (2603:10a6:20b:3c4::16) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10436.4; Tue, 8 Dec
 2026 13:06:14 +0000
Received: from AM4PEPF00027A63.eurprd04.prod.outlook.com
 (2603:10a6:20b:460:cafe::5e) by AS9PR06CA0388.outlook.office365.com
 (2603:10a6:20b:460::21) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10436.4 via Frontend Transport; Tue,
 8 Dec 2026 13:06:14 +0000
Received: from EUR05-DB8-obe.outbound.protection.outlook.com (40.107.20.58) by
 AM4PEPF00027A63.mail.protection.outlook.com (10.167.16.81) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.10436.4
 via Frontend Transport; Tue, 8 Dec 2026 13:06:13 +0000
ARC-Seal: i=1; a=rsa-sha256; s=arcselector10001; d=microsoft.com; cv=none;
 b=FOFhAad+RJo0mQSbKdrJbKnlFv77dVrQXtbpglq4/uhkfvo74W5gB2ncOFzH
	 ByZtmS/2GqFIY2NElJ9ZKHdJ3ngdOUuiRLhDz7CNTLSOtgQWRZt6oIrk4Oy4avsF+nLrKYeB
	 U4pplmlKKuT5evyhOgTwtxwebYA1uG72AYlYUk9OJBXwVqQrv5gZCsQZ53yLnsCU948jU9cD
	 COP0GaVFb1GkT7tAaYIGiy+b40B6otUeaVT10GJulyVxP3xK7zg+zbdExx+Ix0CZrziFLe/T
	 DvXbjFVd774zT0rCsVd+YaMtXpFm5S6GEQc06RrqbLSKGru/chz59hTjHtC1Y3ut2A==
ARC-Authentication-Results: i=1; mx.microsoft.com 1; spf=pass
 smtp.mailfrom=lindqvistmedical.se; dmarc=pass action=none
 header.from=lindqvistmedical.se; dkim=pass header.d=lindqvistmedical.se;
 arc=none
ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=microsoft.com;
 s=arcselector10001;
 h=From:Date:Subject:Message-ID:Content-Type:MIME-Version:X-MS-Exchange-AntiSpam-MessageData-ChunkCount:X-MS-Exchange-AntiSpam-MessageData-0:X-MS-Exchange-AntiSpam-MessageData-1;
 bh=ZVBGl9xhIrPgdX/vRDq3so1yCCCB2kAC61HxOok71Zw=;
 b=kdC8/lIYiv0J41jXjTI12pejRV0kB+vow7enCMmWKn6+Kc49hV3qdXaBy82+
	 D2YSAZiq/XIs2IHVv7qMEkybeIh6jO97lIXYIpUiM2jXuYRewo709C48HLJDBmj6sz1pWuEJ
	 Fjb/LuvfkzChgLRSUkxUdpLnqKjGlE03J1vJ+qvFObg4rN9uae9x6dH32+XL2fmpfA/l6lwG
	 ICGkd2s6aejBcMg9JDJXJoHZ9tOLYhyu1m7zNDXsUewXCpDWLPDDyuJm+K+OUrQFp2vjmrDR
	 adYw0Lpx1SH3SL5225bCVrh1SfLAD5BXdeDoY69JZpifKYi0MzZhm1tdwcW8TvD4bw==
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=lindqvistmedical.se;
 s=selector1;
 h=From:Date:Subject:Message-ID:Content-Type:MIME-Version:X-MS-Exchange-SenderADCheck;
 bh=ZVBGl9xhIrPgdX/vRDq3so1yCCCB2kAC61HxOok71Zw=;
 b=br7S4DoNeAY7OK5SaGYXvZoZsm09YqsMJIyjVXJqeXnZGYRKEmuS3lQJwMQ7
	 Jl5llIhHdY2aG0zSHgH/VB8ESFhb3xmxnG0ebE1OqDK+SCgGPy8NwjTU82Sj5bEPEyh9vqyw
	 o028PhP+MRO4CZiDBXrZgwxwYaVTduyueFcdo0GHbNPbZspidPpt4V9Im2R+EqPpr5vV6BTc
	 GVcVUiYPfWEYQJgDrU6IMXNRhJI4iglA7FEKNp6Me6xK3MtwfK5LqvC0m7aTW+Fi0IpIC9eM
	 IBAyJbkw/YaWNGCewH0v52NyGfAHg4a8XUbEN/CMHuMn1IdJv7UIugRyfraSUnD4zA==
Received: from DB9PR08MB7146.eurprd08.prod.outlook.com (2603:10a6:10:2a4::18)
 by DU0PR08MB9301.eurprd08.prod.outlook.com (2603:10a6:10:47d::9) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10436.4; Tue, 8 Dec
 2026 13:06:12 +0000
Received: from DB9PR08MB7146.eurprd08.prod.outlook.com
 ([fe80::5c1a:9b2e:41d0:7c3e]) by DB9PR08MB7146.eurprd08.prod.outlook.com
 ([fe80::5c1a:9b2e:41d0:7c3e%5]) with mapi id 15.20.10436.004; Tue, 8 Dec 2026
 13:06:11 +0000
From: Anna Berg <anna.berg@lindqvistmedical.se>
To: Rasmus Holmgaard <r.holmgaard@farmagros.dk>
CC: Accounts Payable <ap@farmagros.dk>
Reply-To: Anna Berg <anna.berg@lindqvist-medical.se>
Subject: RE: Invoices INV-2026-1184 and INV-2026-1201 - payment status
Thread-Topic: Invoices INV-2026-1184 and INV-2026-1201 - payment status
Thread-Index: AQHdhjN8CEKgSxn3PI1k+/b5Dg4TsQALezpdADhaLyQ=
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
Authentication-Results-Original: dkim=none (message not signed)
 header.d=none;dmarc=none action=none header.from=lindqvistmedical.se;
Content-Type: multipart/mixed;
	boundary="_004_DB9PR08MB71462C3F8A1E5D0B7AC94E1AF4A12DB9PR08MB7146eurp_"
MIME-Version: 1.0
Return-Path: <anna.berg@lindqvistmedical.se>
X-OriginatorOrg: lindqvistmedical.se
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 13:06:14.3301
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 4e9a13c7-b2d0-48f5-9a61-08df552c0921
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: c393fd0e-1cc6-4be5-b836-46bf0324aac3:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 AM4PEPF00027A63:EE_|AM8PR04MB7745:EE_|AM9PR04MB8411:EE_
X-MS-Exchange-Organization-AuthSource:
 AM4PEPF00027A63.eurprd04.prod.outlook.com
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: 4e9a13c7-b2d0-48f5-9a61-08df552c0921
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|1800799024|376014|82310400026;
X-Forefront-Antispam-Report:
 CIP:40.107.20.58;CTRY:IE;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:EUR05-DB8-obe.outbound.protection.outlook.com;PTR:mail-db8eur05on2058.outbound.protection.outlook.com;CAT:NONE;SFS:(13230040)(1800799024)(376014)(82310400026);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 13:06:13.9012
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: 4e9a13c7-b2d0-48f5-9a61-08df552c0921
X-MS-Exchange-CrossTenant-Id: c393fd0e-1cc6-4be5-b836-46bf0324aac3
X-MS-Exchange-CrossTenant-AuthSource:
 AM4PEPF00027A63.eurprd04.prod.outlook.com
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: AM8PR04MB7745
X-MS-Exchange-Transport-EndToEndLatency: 00:00:04.1173508
X-MS-Exchange-Processed-By-BccFoldering: 15.20.10436.004
X-Microsoft-Antispam-Mailbox-Delivery:
 ucf:0;jmr:0;auth:0;dest:I;ENG:(910001)(944506478)(944626604)(920097)(930097)(3100021)(140003);`,
    gateway: {
      mxHop: "AM4PEPF00027A63.mail.protection.outlook.com",
      stamp: `Authentication-Results: spf=pass (sender IP is 40.107.20.58)
 smtp.mailfrom=lindqvistmedical.se; dkim=pass (signature was verified)
 header.d=lindqvistmedical.se;dmarc=pass action=none
 header.from=lindqvistmedical.se;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of lindqvistmedical.se
 designates 40.107.20.58 as permitted sender) receiver=protection.outlook.com;
 client-ip=40.107.20.58; helo=EUR05-DB8-obe.outbound.protection.outlook.com;
 pr=C`,
    },
  },
  tools: {
    people: [
      { user: "s.abildgaard", role: "Accounts payable clerk (entered the bank change)" },
      { user: "j.thybo", role: "Finance, second approver for vendor bank changes" },
      { user: "r.holmgaard", role: "Accounts payable clerk" },
      { user: "m.kjaergaard", role: "Purchasing manager, medical devices" },
    ],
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
        dkim: [{ selector: "selector1", cname: "selector1-lindqvistmedical-se._domainkey.lindqvistmed.onmicrosoft.com", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxTx8vzwJRvVJWA2bdhs91Ur5UvA1zrzCWeReWl4AZ85iKe2gJ9ggygRd1u0ZgZrSWZkr8TWc1fr1IvMcAHjq1oBijqWvxR9dUvBI6G5YwRuKUKzMpjsBb7sSLc9pQw0daTAZjylDYbNU0kpmB+FDtGr0iJ+c35juuHFDTIc4FqXoyos1mcG2ozHwsytBGEDXSeVjJ71yNEuf4uxXHks2OEcprJMGeHtpgq9eLAUr8G75Jv1iiXh32sqvPuLmVn46jQ1QPTZIiFGyL+lMDmm1x9bLRTxYEem7HyshT2Dm6132YPOJ50QJ7O1i2CrKYUl2VDWcGT/QWD/QKwqz8Ri55wIDAQAB" }],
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
        a: ["203.0.113.143"],
        asn: "AS64536 (Brisa Hosting S.L., ES)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "suspicious", note: "Newly registered" },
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
    messageTrace: { recipients: 2, delivered: 2 },
    mailboxSearch: {
      tz: "CET/CEST (Europe/Copenhagen)",
      rows: [
        { spot: "e9", time: "2026-12-08 14:24:51", recipient: "anna.berg@lindqvist-medical.se", sender: "s.abildgaard@farmagros.dk", subject: "RE: Invoices INV-2026-1184 and INV-2026-1201 - payment status", status: "Sent (outbound)", messageId: "<AM0PR04MB65237F1C9A2E40B58D3C61E2A0B17@AM0PR04MB6523.eurprd04.prod.outlook.com>" },
        { spot: "e1", time: "2026-12-08 14:06:13", recipient: "r.holmgaard@farmagros.dk", sender: "anna.berg@lindqvistmedical.se", subject: "RE: Invoices INV-2026-1184 and INV-2026-1201 - payment status", status: "Delivered (Inbox)", messageId: "<DB9PR08MB71462C3F8A1E5D0B7AC94E1AF4A12@DB9PR08MB7146.eurprd08.prod.outlook.com>" },
        { spot: "e2", time: "2026-12-08 14:06:13", recipient: "ap@farmagros.dk", sender: "anna.berg@lindqvistmedical.se", subject: "RE: Invoices INV-2026-1184 and INV-2026-1201 - payment status", status: "Delivered (Inbox)", messageId: "<DB9PR08MB71462C3F8A1E5D0B7AC94E1AF4A12@DB9PR08MB7146.eurprd08.prod.outlook.com>" },
        { spot: "e5", time: "2026-12-07 16:41:18", recipient: "anna.berg@lindqvistmedical.se", sender: "r.holmgaard@farmagros.dk", subject: "RE: Invoices INV-2026-1184 and INV-2026-1201 - payment status", status: "Sent (outbound)", messageId: "<AM8PR04MB7745E1D2B9C04F6A8E3D7B1CF2A33@AM8PR04MB7745.eurprd04.prod.outlook.com>" },
        { spot: "e3", time: "2026-12-07 11:12:39", recipient: "r.holmgaard@farmagros.dk", sender: "anna.berg@lindqvistmedical.se", subject: "Invoices INV-2026-1184 and INV-2026-1201 - payment status", status: "Delivered (Inbox)", messageId: "<DB9PR08MB71468E2A0C4F1B7D9E3A5C2BF4A09@DB9PR08MB7146.eurprd08.prod.outlook.com>", open: "m1" },
        { spot: "e6", time: "2026-11-12 09:41:05", recipient: "ap@farmagros.dk", sender: "anna.berg@lindqvistmedical.se", subject: "Invoice INV-2026-1122", status: "Delivered (Inbox)", messageId: "<DB9PR08MB7146C41437441147ED6230CA6@DB9PR08MB7146.eurprd08.prod.outlook.com>" },
        { spot: "e7", time: "2026-11-02 08:55:27", recipient: "m.kjaergaard@farmagros.dk", sender: "anna.berg@lindqvistmedical.se", subject: "Price list 2027 and delivery calendar", status: "Delivered (Inbox)", messageId: "<DB9PR08MB71465E0B29D7C3A1F48B06D2E@DB9PR08MB7146.eurprd08.prod.outlook.com>" },
        { spot: "e8", time: "2026-10-08 10:03:51", recipient: "ap@farmagros.dk", sender: "anna.berg@lindqvistmedical.se", subject: "Statement of account September 2026", status: "Delivered (Inbox)", messageId: "<DB9PR08MB71466ACB766D115B464C02E66@DB9PR08MB7146.eurprd08.prod.outlook.com>" },
      ],
      messages: [
        {
          id: "m1",
          from: "Anna Berg <anna.berg@lindqvistmedical.se>",
          to: "Rasmus Holmgaard <r.holmgaard@farmagros.dk>",
          date: "Mon, 7 Dec 2026 10:12:38 +0000",
          subject: "Invoices INV-2026-1184 and INV-2026-1201 - payment status",
          rawHeaders: `Received: from AM8PR04MB7745.eurprd04.prod.outlook.com (::1) by
 AM9PR04MB8411.eurprd04.prod.outlook.com with HTTPS; Mon, 7 Dec 2026 10:12:41
 +0000
Received: from AS9PR06CA0219.eurprd06.prod.outlook.com (2603:10a6:20b:45e::26)
 by AM8PR04MB7745.eurprd04.prod.outlook.com (2603:10a6:20b:3c4::16) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10436.4; Mon, 7 Dec
 2026 10:12:40 +0000
Received: from AM4PEPF00027A63.eurprd04.prod.outlook.com
 (2603:10a6:20b:45e:cafe::7b) by AS9PR06CA0219.outlook.office365.com
 (2603:10a6:20b:45e::26) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10436.4 via Frontend Transport; Mon,
 7 Dec 2026 10:12:40 +0000
Authentication-Results: spf=pass (sender IP is 40.107.20.58)
 smtp.mailfrom=lindqvistmedical.se; dkim=pass (signature was verified)
 header.d=lindqvistmedical.se;dmarc=pass action=none
 header.from=lindqvistmedical.se;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of lindqvistmedical.se
 designates 40.107.20.58 as permitted sender) receiver=protection.outlook.com;
 client-ip=40.107.20.58; helo=EUR05-DB8-obe.outbound.protection.outlook.com;
 pr=C
Received: from EUR05-DB8-obe.outbound.protection.outlook.com (40.107.20.58) by
 AM4PEPF00027A63.mail.protection.outlook.com (10.167.16.81) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.10436.4
 via Frontend Transport; Mon, 7 Dec 2026 10:12:39 +0000
ARC-Seal: i=1; a=rsa-sha256; s=arcselector10001; d=microsoft.com; cv=none;
 b=H+SxlPnTmq9HUZ6ZOF2g8YBtZCNUDif4Xfdn0xn8Qmpk8O8/SLR1k9an9bdN
	 NvK82afduNt+0dhZyLckd1B7G74xgGQdf9163DCcRg1kjCx6chBiqIoK7+PdRI9Gqis75QVy
	 wGcvoDwewXYIR4Q26GX4iElDMLenExMEXisyZC/nhEg2W1sSdOv0aJ59rFzst5vE/7+qkfON
	 /C0JLF9L0/82mgw8Fae9aWk22u/nKVnPfgA/3ozqDGj5l5SnvNaJz+HeBB6OVPKkGJSTfUX4
	 Orby/ILUB5mNyN9CU2p61gIM+KIoIRBBxdnaeqY5DYvKNqlNpp97bcFbDVcRCoB6HQ==
ARC-Authentication-Results: i=1; mx.microsoft.com 1; spf=pass
 smtp.mailfrom=lindqvistmedical.se; dmarc=pass action=none
 header.from=lindqvistmedical.se; dkim=pass header.d=lindqvistmedical.se;
 arc=none
ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=microsoft.com;
 s=arcselector10001;
 h=From:Date:Subject:Message-ID:Content-Type:MIME-Version:X-MS-Exchange-AntiSpam-MessageData-ChunkCount:X-MS-Exchange-AntiSpam-MessageData-0:X-MS-Exchange-AntiSpam-MessageData-1;
 bh=sMwyZ2OMA0Pb45mb2GrVGIodC+m5nOtfEbb/4f0M9G4=;
 b=FPPGvMQFM8aYaHujLAFgzi9tp5KsRZnmTmiWQouf8xShQowkEwRrVXSfmCqJ
	 PE61IebU+PskjLVhF/ni0nd2b1nCW+TIeMv8VglzydXKlxrnELTKBuVlck16OxzSbjuqZtv3
	 smSeSv8RBTMjzoqMG0QufnGZt024Ct37Lffsi0vpB3TeVWSwaNjOmdnnJ7N2J1GGjIVm6Ynl
	 fCGpow2fge6H/hyOPuQjx63Fer4omfcSIhVBSCY2dstgLGZPZFYCAofkE75OPi4ZimljbpQo
	 9KH680s5osYKfacipB5ftXeegLGpWxGMWLhBHZnJDI8YjDe0iQTW8CNsVrhF+okIqQ==
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=lindqvistmedical.se;
 s=selector1;
 h=From:Date:Subject:Message-ID:Content-Type:MIME-Version:X-MS-Exchange-SenderADCheck;
 bh=sMwyZ2OMA0Pb45mb2GrVGIodC+m5nOtfEbb/4f0M9G4=;
 b=Sykqa1ONZ8kgHTElhG3o1lOrllArXmbla0jn4llGRN0Tdd9Jo26wK4MEw5pE
	 Ku9LjXlJG/8TU9FZgV1/x/Mgx5AJM/qyAKJXTfzKhxI/KLs+LcnR1oH9XPPZrQlfxcRCVIUP
	 X7lIzPGkxY3PIYb6ME9424JwMPxm31a5RxTl1uVjKM8NViUPhGQzRwhEBqw4UBFKQJ5/RnKV
	 TsVvVOg1gKW92yvwZBocuqYYdcmntlLEojXcY4wWFnn5wRGGOinUNDK09B3J/YXtE7ys3nhy
	 4LIBhaLxdEsVXW6Vif7B9q8MzsmSzjcTKUYHv3I/T9G2YylPrvpK1fQCFcuGu7vnBw==
Received: from DB9PR08MB7146.eurprd08.prod.outlook.com (2603:10a6:10:2a4::18)
 by DU0PR08MB9301.eurprd08.prod.outlook.com (2603:10a6:10:47d::9) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10436.4; Mon, 7 Dec
 2026 10:12:38 +0000
Received: from DB9PR08MB7146.eurprd08.prod.outlook.com
 ([fe80::5c1a:9b2e:41d0:7c3e]) by DB9PR08MB7146.eurprd08.prod.outlook.com
 ([fe80::5c1a:9b2e:41d0:7c3e%5]) with mapi id 15.20.10436.004; Mon, 7 Dec 2026
 10:12:38 +0000
From: Anna Berg <anna.berg@lindqvistmedical.se>
To: Rasmus Holmgaard <r.holmgaard@farmagros.dk>
Subject: Invoices INV-2026-1184 and INV-2026-1201 - payment status
Thread-Topic: Invoices INV-2026-1184 and INV-2026-1201 - payment status
Thread-Index: AQHdhjN8CEKgSxn3PI1k+/b5Dg4TsQ==
Date: Mon, 7 Dec 2026 10:12:38 +0000
Message-ID:
 <DB9PR08MB71468E2A0C4F1B7D9E3A5C2BF4A09@DB9PR08MB7146.eurprd08.prod.outlook.com>
Accept-Language: sv-SE, en-US
Content-Language: en-US
X-MS-Has-Attach:
X-MS-Exchange-SenderADCheck: 1
Content-Type: multipart/alternative;
	boundary="_000_DB9PR08MB71468E2A0C4F1B7D9E3A5C2BF4A09DB9PR08MB7146eurp_"
MIME-Version: 1.0
Return-Path: <anna.berg@lindqvistmedical.se>
X-OriginatorOrg: lindqvistmedical.se
X-MS-Exchange-Organization-AuthAs: Anonymous
X-Microsoft-Antispam: BCL:0;ARA:13230040|1800799024|376014;
X-Forefront-Antispam-Report:
 CIP:40.107.20.58;CTRY:IE;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:EUR05-DB8-obe.outbound.protection.outlook.com;PTR:mail-db8eur05on2058.outbound.protection.outlook.com;CAT:NONE;SFS:(13230040)(1800799024)(376014);DIR:INB;
X-MS-Exchange-CrossTenant-Id: c393fd0e-1cc6-4be5-b836-46bf0324aac3`,
          body: "Dear Rasmus, could you let us know when INV-2026-1184 (EUR 41,870.00) and INV-2026-1201 (EUR 44,550.00) will be paid? Thank you in advance.\n\nAnna Berg | Accounts Receivable | Lindqvist Medical Supplies AB | Tel. +46 8 465 004 70 | Sveavägen 41, 111 34 Stockholm",
        },
      ],
    },
    businessRecords: [
      {
        spot: "e4",
        system: "ERP vendor master (read-only view)",
        title: "Vendor 40217 Lindqvist Medical Supplies AB",
        fields: [
          { k: "Bank", v: "Varnsund Bank AB, Stockholm" },
          { k: "IBAN", v: "SE** **** **** **** **** 7466 (masked)" },
          { k: "Last bank change", v: "2023-02-14" },
          { k: "Call-back number", v: "+46 8 465 004 70 (verified at onboarding)" },
          { k: "Owner", v: "r.holmgaard" },
          { k: "Open items", v: "INV-2026-1184 EUR 41,870.00; INV-2026-1201 EUR 44,550.00; payment run Fri 11 Dec 2026" },
          { k: "Pending change", v: "CR-2026-0912 (bank details)" },
        ],
      },
      {
        spot: "e10",
        system: "ERP vendor master change log",
        title: "Change request CR-2026-0912, vendor 40217 Lindqvist Medical Supplies AB",
        fields: [
          { k: "Created", v: "2026-12-08 14:31:07" },
          { k: "Requested by", v: "s.abildgaard" },
          { k: "Field", v: "Bank details" },
          { k: "Old value", v: "Varnsund Bank AB, Stockholm; SE** **** **** **** **** 7466 (masked)" },
          { k: "New value", v: "Daugmala Commercial Bank, Riga; LV31 DGML 0000 4417 2093 8; BIC DGMLLV2X; account holder Lindqvist Medical Supplies SIA" },
          { k: "Payee name check (bank)", v: "Match: Lindqvist Medical Supplies SIA (2026-12-08 14:31:09)" },
          { k: "Source document", v: "Email 2026-12-08 14:06 from anna.berg@lindqvistmedical.se, attachment Bank_change_confirmation_LMS.pdf" },
          { k: "Call-back (number, time, person)", v: "-" },
          { k: "Assigned to", v: "j.thybo (second approval)" },
          { k: "Status", v: "On hold: control FIN-VM-07 (bank change 3 days before the payment run of 2026-12-11) at 15:02:44" },
        ],
      },
      {
        spot: "e11",
        system: "ERP vendor master change log",
        title: "Change request CR-2026-0907, vendor 40388 Kvisthøj Emballage ApS",
        fields: [
          { k: "Created", v: "2026-12-08 09:52:30" },
          { k: "Requested by", v: "s.abildgaard" },
          { k: "Field", v: "Postal address" },
          { k: "New value", v: "Industrivej 12, 4000 Roskilde" },
          { k: "Source document", v: "Vendor change form, signed, received 2026-12-04" },
          { k: "Call-back (number, time, person)", v: "Number from vendor master, 2026-12-08 10:05, accounts department" },
          { k: "Assigned to", v: "j.thybo (second approval)" },
          { k: "Status", v: "Approved 2026-12-08 11:20:14" },
        ],
      },
    ],
  },
};
