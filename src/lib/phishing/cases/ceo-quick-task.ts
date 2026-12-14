import type { PhishCase } from "../types";

export const case_: PhishCase = {
  id: "ceo-quick-task",
  title: "A quick task from the CEO",
  channel: "email",
  level: "beginner",
  org: { name: "Quillbarrow Software", sector: "Software start-up (field-service scheduling)", country: "United Kingdom", size: "about 60 staff", mailPlatform: "Exchange Online (UK region)", domain: "quillbarrow.co.uk" },
  brief:
    "b.farrant (Account Executive) forwarded a message to the SOC mailbox at 08:20 and asked whether he should go ahead with the request. " +
    "Work the report: decide what it is, mark what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Gareth Pennock",
    fromAddress: "exec.garethpennock@orbimail.io",
    fromSpot: "s1",
    replyTo: "gareth.pennock@quillbarrow-ceo.com",
    replyToSpot: "s16",
    to: "b.farrant@quillbarrow.co.uk",
    date: "Tue 08/12/2026 07:58",
    dateSpot: "s3",
    subject: "Are you at your desk?",
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "External sender: this message came from outside Quillbarrow Software. Check the address before you reply, click or open anything." },
      { spot: "s5", text: "You don't often get email from exec.garethpennock@orbimail.io. Learn why this is important" },
    ],
    body: [
      { t: "p", inl: [{ t: "spot", spot: "s6", text: "Ben," }] },
      { t: "p", inl: [
        { t: "spot", spot: "s7", text: "Are you at your desk? I need you to handle a quick task for me" },
        " ",
        { t: "spot", spot: "s8", text: "and keep it between us for now, it is a surprise." },
      ] },
      { t: "p", inl: [
        { t: "spot", spot: "s9", text: "I'm in back-to-back client meetings at the Manchester client site until late and can't take calls." },
        " ",
        { t: "spot", spot: "s17", text: "Reply here when you see this." },
      ] },
      { t: "p", inl: [
        { t: "spot", spot: "s19", text: "I want to thank a few of our top clients before the holidays." },
        " Please buy ",
        { t: "spot", spot: "s10", text: "8 Cartwell gift cards of £200 each", bold: true },
        " from any store near the office, scratch the back of each card and send me clear photos of the codes ",
        { t: "spot", spot: "s11", text: "within the next hour" },
        ".",
      ] },
      { t: "p", inl: [{ t: "spot", spot: "s12", text: "I will reimburse you personally today, just keep the receipts." }] },
      { t: "p", inl: [{ t: "spot", spot: "s18", text: "Thanks," }] },
      { t: "p", inl: [{ t: "spot", spot: "s13", text: "Gareth" }] },
      { t: "small", inl: [{ t: "spot", spot: "s14", text: "Gareth Pennock | Chief Executive Officer | Quillbarrow Software Ltd." }] },
      { t: "small", inl: [{ t: "spot", spot: "s15", text: "Sent from my mobile" }] },
    ],
    headerSpots: [
      { spot: "h7", header: "Authentication-Results", match: "spf=pass (sender IP is 198.51.100.211)" },
      { spot: "h1", header: "Reply-To", match: "gareth.pennock@quillbarrow-ceo.com" },
      { spot: "h2", header: "DKIM-Signature", match: "d=orbimail.io" },
      { spot: "h3", header: "X-Originating-IP", match: "203.0.113.74" },
      { spot: "h4", header: "Return-Path", match: "exec.garethpennock@orbimail.io" },
      { spot: "h5", header: "X-MS-Exchange-Organization-AuthAs", match: "Anonymous" },
      { spot: "h6", header: "Received", match: "out-04.smtp.orbimail.io (198.51.100.211)" },
    ],
    reportedBy: "b.farrant@quillbarrow.co.uk, forwarded as an attachment to soc@quillbarrow.co.uk, Tue 08/12/2026 08:20",
    rawHeaders: `Received: from LO4P265MB6331.GBRP265.PROD.OUTLOOK.COM (::1) by
 CWLP265MB5129.GBRP265.PROD.OUTLOOK.COM with HTTPS; Tue, 8 Dec 2026 07:58:35
 +0000
Received: from LO2P265CA0507.GBRP265.PROD.OUTLOOK.COM (2603:10a6:600:13b::19)
 by LO4P265MB6331.GBRP265.PROD.OUTLOOK.COM (2603:10a6:600:2a7::9) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10427.6; Tue, 8 Dec
 2026 07:58:34 +0000
Received: from LO1PEPF00002A51.GBRP265.PROD.OUTLOOK.COM
 (2603:10a6:600:13b:cafe::d2) by LO2P265CA0507.outlook.office365.com
 (2603:10a6:600:13b::19) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10427.6 via Frontend Transport; Tue,
 8 Dec 2026 07:58:34 +0000
Received: from out-04.smtp.orbimail.io (198.51.100.211) by
 LO1PEPF00002A51.mail.protection.outlook.com (10.167.242.71) with Microsoft
 SMTP Server (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id
 15.20.10427.6 via Frontend Transport; Tue, 8 Dec 2026 07:58:33 +0000
Received: from webmail-07.int.orbimail.io (unknown [10.44.3.17])
	by out-04.smtp.orbimail.io (Orbimail SMTP) with ESMTPSA id 7Hq2Lp0Xz4nR
	for <b.farrant@quillbarrow.co.uk>; Tue, 08 Dec 2026 08:58:31 +0100 (CET)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=orbimail.io;
	s=pm2024; t=1796716711;
	h=From:Reply-To:To:Subject:Date:Message-ID:MIME-Version:Content-Type;
	bh=8qf7NwB77KKM+AoasTcuqdOKi8LHrJN3KPXs8KpYHTA=;
	b=7ulZVP2Hi7nmmTNiMy53s1sCrc/hsI6VyAjc4ZLpyPTxMy9MP1zbQCf98Cqg
	 b+hfzdzx1+8mm1ycW0OYRVdy40fknGWHw73Gp78oiQgOskrnPYMFj2bUpyu5FuZ2nLIZG3Jd
	 Da4du3A2W1FN2rAJs6mtfMqTASuRB2WXAL7NQSMiSG6dYGYn/6H1s/wTQ37uwcicpxOrG83C
	 DeiBt7MuGJoIneJINICwsz/Z0ELaqu1DJtWxTPORcltrmsCv61wrxKOJ79shoEi8Q7eRUJz1
	 qcOyMBREeXo1bBvbJX+GG7vaj/dsI/3zNggdQp111+IoO+8GcDsngvHblRYlfjyomw==
From: Gareth Pennock <exec.garethpennock@orbimail.io>
Reply-To: Gareth Pennock <gareth.pennock@quillbarrow-ceo.com>
To: b.farrant@quillbarrow.co.uk
Subject: Are you at your desk?
Date: Tue, 08 Dec 2026 08:58:31 +0100
Message-ID: <pm.1796716711.Qd4xN8cW2fLb@orbimail.io>
X-Mailer: Orbimail Webmail 4.2
X-Originating-IP: [203.0.113.74]
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8
Return-Path: <exec.garethpennock@orbimail.io>
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 07:58:34.2210
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 b7e14d09-2c3a-4f81-0d55-08df55010e1c
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: 83492602-ae10-464c-8fd1-70e9166705a1:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 LO1PEPF00002A51:EE_|LO4P265MB6331:EE_|CWLP265MB5129:EE_
X-MS-Exchange-Organization-AuthSource:
 LO1PEPF00002A51.GBRP265.PROD.OUTLOOK.COM
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: b7e14d09-2c3a-4f81-0d55-08df55010e1c
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|376014|82310400026|1800799024;
X-Forefront-Antispam-Report:
 CIP:198.51.100.211;CTRY:DE;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:out-04.smtp.orbimail.io;PTR:out-04.smtp.orbimail.io;CAT:NONE;SFS:(13230040)(376014)(82310400026)(1800799024);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 07:58:33.9871
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: b7e14d09-2c3a-4f81-0d55-08df55010e1c
X-MS-Exchange-CrossTenant-Id: 83492602-ae10-464c-8fd1-70e9166705a1
X-MS-Exchange-CrossTenant-AuthSource:
 LO1PEPF00002A51.GBRP265.PROD.OUTLOOK.COM
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: LO4P265MB6331
X-MS-Exchange-Transport-EndToEndLatency: 00:00:01.6610442
X-MS-Exchange-Processed-By-BccFoldering: 15.20.10427.006
X-Microsoft-Antispam-Mailbox-Delivery:
 ucf:0;jmr:0;auth:0;dest:I;ENG:(910001)(944506478)(944626604)(920097)(930097)(3100021)(140003);`,
    gateway: {
      mxHop: "LO1PEPF00002A51.mail.protection.outlook.com",
      stamp: `Authentication-Results: spf=pass (sender IP is 198.51.100.211)
 smtp.mailfrom=orbimail.io; dkim=pass (signature was verified)
 header.d=orbimail.io;dmarc=pass action=none
 header.from=orbimail.io;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of orbimail.io designates
 198.51.100.211 as permitted sender) receiver=protection.outlook.com;
 client-ip=198.51.100.211; helo=out-04.smtp.orbimail.io; pr=C`,
    },
  },
  tools: {
    people: [
      { user: "b.farrant", role: "Account executive (forwarded the message)" },
      { user: "n.oduya", role: "Office manager" },
      { user: "f.lindsay", role: "Customer success lead" },
      { user: "c.marwood", role: "Junior developer" },
    ],
    urls: [],
    domains: [
      {
        domain: "orbimail.io",
        registered: "2011-04-19",
        registrar: "MarkMonitor Inc.",
        registrant: "Orbimail GmbH",
        nameServers: ["ns1.orbimail.io", "ns2.orbimail.io"],
        mx: ["10 mx1.orbimail.io", "10 mx2.orbimail.io"],
        spf: "v=spf1 include:_spf.orbimail.io -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@orbimail.io",
        dkim: [{ selector: "pm2024", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAvYyHRI85mqxomQWyBSvHT8rrw73yXbQu69JlaV1cj4wbIRmKMirYCKQlzctCa6e3VorlLE70NmjaLHNOayJ6YkxZGX5RLfFUNoxDoSIqSyBBTh44qvvSL9cbPlJP8c+/J/29lNhFYqphwnzSBhwYFOXtkmBvsXwORKyw9n4+YfcCIoofGAo1YeiknoUgFW1y99OfHAmCov3iTLtznTc5SlNC1K+O1JPEUw7AGVuHyIgDB53ZznE6AYpzWn5SAAElbUR/MmwLrKJod1lK+gIwRAu/GCHgEGNTvUE28bul+CxRtqKqUmwiUCV+tkhV8ZRCrcHFRXawwQkanMz8WDOhhwIDAQAB" }],
        a: ["198.51.100.212"],
        asn: "AS64610 (Orbimail GmbH, DE)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Free webmail"],
        cert: {
          issuer: "Sectigo RSA Domain Validation Secure Server CA",
          subject: "CN=orbimail.io",
          san: ["orbimail.io", "www.orbimail.io", "mail.orbimail.io"],
          notBefore: "2026-09-15",
          notAfter: "2027-04-02",
          ctFirstSeen: "2026-09-15",
        },
      },
      {
        domain: "_spf.orbimail.io",
        spf: "v=spf1 ip4:198.51.100.208/29 ip4:198.51.100.216/30 -all",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Free webmail"],
      },
      {
        domain: "quillbarrow-ceo.com",
        registered: "2026-12-05",
        registrar: "Hostinger Operations, UAB",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.dns-parking.com", "ns2.dns-parking.com"],
        mx: ["10 mail.quillbarrow-ceo.com"],
        spf: "v=spf1 a mx -all",
        a: ["203.0.113.75"],
        asn: "AS64520 (Kaleido Cloud SRL, RO)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "suspicious", note: "Newly registered" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Newly registered domain"],
        firstSeen: "2026-12-06",
      },
      {
        domain: "quillbarrow.co.uk",
        registered: "2019-02-14",
        registrar: "Nominet UK registrar member",
        registrant: "Quillbarrow Software Ltd.",
        nameServers: ["ns-cloud-c1.googledomains.com", "ns-cloud-c2.googledomains.com"],
        mx: ["0 quillbarrow-co-uk.mail.protection.outlook.com"],
        spf: "v=spf1 include:spf.protection.outlook.com -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@quillbarrow.co.uk",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Software"],
      },
    ],
    ips: [
      {
        ip: "198.51.100.211",
        asn: "AS64610 (Orbimail GmbH)",
        country: "Germany",
        rdns: "out-04.smtp.orbimail.io",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
      {
        ip: "203.0.113.74",
        asn: "AS64520 (Kaleido Cloud SRL)",
        country: "Romania",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "suspicious", note: "Address in the published server list of 1 commercial VPN service" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
    ],
    messageTrace: { recipients: 4, delivered: 4 },
    mailboxSearch: {
      tz: "GMT (UTC+0)",
      rows: [
        { spot: "e1", time: "2026-12-08 07:58:33", recipient: "b.farrant@quillbarrow.co.uk", sender: "exec.garethpennock@orbimail.io", subject: "Are you at your desk?", status: "Delivered", messageId: "<pm.1796716711.Qd4xN8cW2fLb@orbimail.io>" },
        { spot: "e2", time: "2026-12-08 07:59:47", recipient: "n.oduya@quillbarrow.co.uk", sender: "exec.garethpennock@orbimail.io", subject: "Are you at your desk?", status: "Delivered", messageId: "<pm.1796716785.Rt5Wc8Ns1Kq3@orbimail.io>" },
        { time: "2026-12-08 08:01:12", recipient: "f.lindsay@quillbarrow.co.uk", sender: "exec.garethpennock@orbimail.io", subject: "Are you at your desk?", status: "Delivered", messageId: "<pm.1796716870.Bv2Hx6Lm9Pd4@orbimail.io>" },
        { time: "2026-12-08 08:03:05", recipient: "c.marwood@quillbarrow.co.uk", sender: "exec.garethpennock@orbimail.io", subject: "Are you at your desk?", status: "Delivered", messageId: "<pm.1796716983.Kj7Ty3Qa0Ze8@orbimail.io>" },
        { spot: "e3", time: "2026-12-08 08:11:26", recipient: "gareth.pennock@quillbarrow-ceo.com", sender: "n.oduya@quillbarrow.co.uk", subject: "RE: Are you at your desk?", status: "Sent (outbound)", messageId: "<LO4P265MB71162C3A9F0E4D81B7A5LO4P265MB7116@LO4P265MB7116.GBRP265.PROD.OUTLOOK.COM>" },
        { spot: "e4", time: "2026-12-07 17:42:09", recipient: "sales@quillbarrow.co.uk", sender: "gareth.pennock@quillbarrow.co.uk", subject: "Q4 pipeline review moved to Thursday", status: "Delivered", messageId: "<CWLP265MB5370E8D14A2B9F06C3E1CWLP265MB5370@CWLP265MB5370.GBRP265.PROD.OUTLOOK.COM>" },
      ],
    },
    businessRecords: [
      {
        spot: "e5",
        system: "Directory (Entra ID)",
        title: "Gareth Pennock",
        fields: [
          { k: "Mail", v: "gareth.pennock@quillbarrow.co.uk" },
          { k: "Job title", v: "Chief Executive Officer" },
          { k: "Office", v: "Bristol" },
          { k: "Mobile", v: "+44 7700 900214" },
          { k: "Other mail addresses", v: "none" },
        ],
      },
      {
        system: "Finance policy (intranet)",
        title: "Client gifts and hospitality",
        fields: [
          { k: "Who buys", v: "Office Manager, by company card" },
          { k: "Approval", v: "Purchase order in the finance system, approved by the budget holder" },
          { k: "Gift cards", v: "Not used for client gifts" },
        ],
      },
    ],
  },
};
