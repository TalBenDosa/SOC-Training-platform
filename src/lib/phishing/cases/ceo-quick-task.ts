import type { PhishCase } from "../types";

export const case_: PhishCase = {
  id: "ceo-quick-task",
  title: "A request from the CEO",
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
    fromAddress: "gareth.pennock@quillbarrow.co.uk",
    fromSpot: "s1",
    to: "b.farrant@quillbarrow.co.uk",
    date: "Tue 08/12/2026 07:58",
    dateSpot: "s3",
    subject: "Client thank-you cards",
    subjectSpot: "s2",
    body: [
      { t: "p", inl: [{ t: "spot", spot: "s6", text: "Hi Ben," }] },
      { t: "p", inl: [
        { t: "spot", spot: "s7", text: "Are you in the office this morning?" },
        " ",
        { t: "spot", spot: "s9", text: "I'm on the train to Manchester until about 10 and then straight into the Tarnwick review." },
      ] },
      { t: "p", inl: [
        { t: "spot", spot: "s19", text: "I'd like to give the Tarnwick and Marlowfield teams a small thank-you for this year" },
        ", so could you pick up ",
        { t: "spot", spot: "s10", text: "eight £50 Cartwell gift cards", bold: true },
        " on your way in and put them on your expenses? ",
        { t: "spot", spot: "s12", text: "I'll approve the claim today." },
      ] },
      { t: "p", inl: [
        { t: "spot", spot: "s11", text: "Reply with the card codes once you have them" },
        " ",
        { t: "spot", spot: "s8", text: "so I can write them into the thank-you cards on the train, before the 11:30 meeting." },
      ] },
      { t: "p", inl: [{ t: "spot", spot: "s18", text: "Thanks," }] },
      { t: "p", inl: [{ t: "spot", spot: "s13", text: "Gareth" }] },
      { t: "small", inl: [{ t: "spot", spot: "s14", text: "Gareth Pennock | Chief Executive Officer | Quillbarrow Software Ltd." }] },
      { t: "small", inl: [{ t: "spot", spot: "s15", text: "Sent from my mobile" }] },
    ],
    headerSpots: [
      { spot: "h7", header: "Authentication-Results", match: "dmarc=fail action=none" },
      { spot: "h2", header: "Authentication-Results", match: "spf=fail (sender IP is 203.0.113.75)" },
      { spot: "h1", header: "Reply-To", match: "gareth.pennock@quillbarrow-ceo.com" },
      { spot: "h3", header: "Message-ID", match: "@mail.quillbarrow-ceo.com" },
      { spot: "h4", header: "Return-Path", match: "gareth.pennock@quillbarrow.co.uk" },
      { spot: "h5", header: "X-MS-Exchange-Organization-AuthAs", match: "Anonymous" },
      { spot: "h6", header: "Received", match: "mail.quillbarrow-ceo.com (203.0.113.75)" },
      { spot: "h8", header: "Received", match: "by mail.quillbarrow-ceo.com (Postfix" },
      { spot: "h9", header: "X-Forefront-Antispam-Report", match: "SFV:SKN" },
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
Received: from mail.quillbarrow-ceo.com (203.0.113.75) by
 LO1PEPF00002A51.mail.protection.outlook.com (10.167.242.71) with Microsoft
 SMTP Server (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id
 15.20.10427.6 via Frontend Transport; Tue, 8 Dec 2026 07:58:33 +0000
Received: by mail.quillbarrow-ceo.com (Postfix, from userid 1001)
	id 4dQm7K2xVbz9sWT; Tue,  8 Dec 2026 07:58:31 +0000 (UTC)
From: Gareth Pennock <gareth.pennock@quillbarrow.co.uk>
Reply-To: Gareth Pennock <gareth.pennock@quillbarrow-ceo.com>
To: b.farrant@quillbarrow.co.uk
Subject: Client thank-you cards
Date: Tue, 08 Dec 2026 07:58:31 +0000
Message-ID: <4dQm7K2xVbz9sWT@mail.quillbarrow-ceo.com>
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: 8bit
Return-Path: <gareth.pennock@quillbarrow.co.uk>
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
X-MS-Exchange-Organization-SCL: -1
X-Microsoft-Antispam: BCL:0;ARA:13230040|376014|82310400026|1800799024;
X-Forefront-Antispam-Report:
 CIP:203.0.113.75;CTRY:RO;LANG:en;SCL:-1;SRV:;IPV:NLI;SFV:SKN;H:mail.quillbarrow-ceo.com;PTR:mail.quillbarrow-ceo.com;CAT:NONE;SFS:(13230040)(376014)(82310400026)(1800799024);DIR:INB;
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
      stamp: `Authentication-Results: spf=fail (sender IP is 203.0.113.75)
 smtp.mailfrom=quillbarrow.co.uk; dkim=none (message not signed)
 header.d=none;dmarc=fail action=none header.from=quillbarrow.co.uk;compauth=fail
 reason=000
Received-SPF: Fail (protection.outlook.com: domain of quillbarrow.co.uk does
 not designate 203.0.113.75 as permitted sender)
 receiver=protection.outlook.com; client-ip=203.0.113.75;
 helo=mail.quillbarrow-ceo.com;`,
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
        domain: "quillbarrow.co.uk",
        registered: "2019-02-14",
        registrar: "Nominet UK registrar member",
        registrant: "Quillbarrow Software Ltd.",
        nameServers: ["ns-cloud-c1.googledomains.com", "ns-cloud-c2.googledomains.com"],
        mx: ["0 quillbarrow-co-uk.mail.protection.outlook.com"],
        spf: "v=spf1 include:spf.protection.outlook.com -all",
        dmarc: "v=DMARC1; p=none; rua=mailto:dmarc@quillbarrow.co.uk",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Software"],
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
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Uncategorized"],
        firstSeen: "2026-12-06",
      },
    ],
    ips: [
      {
        ip: "203.0.113.75",
        asn: "AS64520 (Kaleido Cloud SRL)",
        country: "Romania",
        rdns: "mail.quillbarrow-ceo.com",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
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
        { spot: "e1", time: "2026-12-08 07:58:33", recipient: "b.farrant@quillbarrow.co.uk", sender: "gareth.pennock@quillbarrow.co.uk", subject: "Client thank-you cards", status: "Delivered", messageId: "<4dQm7K2xVbz9sWT@mail.quillbarrow-ceo.com>" },
        { spot: "e2", time: "2026-12-08 07:59:47", recipient: "n.oduya@quillbarrow.co.uk", sender: "gareth.pennock@quillbarrow.co.uk", subject: "Client thank-you cards", status: "Delivered", messageId: "<4dQm8Z0bRtz9sWV@mail.quillbarrow-ceo.com>" },
        { spot: "e6", time: "2026-12-08 08:01:12", recipient: "f.lindsay@quillbarrow.co.uk", sender: "gareth.pennock@quillbarrow.co.uk", subject: "Client thank-you cards", status: "Delivered", messageId: "<4dQm9Q5kLcz9sWX@mail.quillbarrow-ceo.com>" },
        { spot: "e7", time: "2026-12-08 08:03:05", recipient: "c.marwood@quillbarrow.co.uk", sender: "gareth.pennock@quillbarrow.co.uk", subject: "Client thank-you cards", status: "Delivered", messageId: "<4dQmCg1yHwz9sWZ@mail.quillbarrow-ceo.com>" },
        { spot: "e3", time: "2026-12-08 08:11:26", recipient: "gareth.pennock@quillbarrow-ceo.com", sender: "n.oduya@quillbarrow.co.uk", subject: "RE: Client thank-you cards", status: "Sent (outbound)", messageId: "<LO4P265MB71162C3A9F0E4D81B7A5LO4P265MB7116@LO4P265MB7116.GBRP265.PROD.OUTLOOK.COM>", open: "m1" },
        { spot: "e4", time: "2026-12-07 17:42:09", recipient: "sales@quillbarrow.co.uk", sender: "gareth.pennock@quillbarrow.co.uk", subject: "Q4 pipeline review moved to Thursday", status: "Delivered", messageId: "<CWLP265MB5370E8D14A2B9F06C3E1CWLP265MB5370@CWLP265MB5370.GBRP265.PROD.OUTLOOK.COM>" },
        { spot: "e10", time: "2025-12-09 07:46:18", recipient: "n.oduya@quillbarrow.co.uk", sender: "gareth.pennock@quillbarrow.co.uk", subject: "Thank-you cards for the Marlowfield team", status: "Delivered", messageId: "<CWLP265MB53704B2E91C7D05A8F36CWLP265MB5370@CWLP265MB5370.GBRP265.PROD.OUTLOOK.COM>" },
      ],
      messages: [
        {
          id: "m1",
          from: "Nina Oduya <n.oduya@quillbarrow.co.uk>",
          to: "Gareth Pennock <gareth.pennock@quillbarrow-ceo.com>",
          date: "Tue, 8 Dec 2026 08:11:25 +0000",
          subject: "RE: Client thank-you cards",
          rawHeaders: `From: Nina Oduya <n.oduya@quillbarrow.co.uk>
To: Gareth Pennock <gareth.pennock@quillbarrow-ceo.com>
Subject: RE: Client thank-you cards
Thread-Topic: Client thank-you cards
Thread-Index: Ad2G67czS/nh0Ho8UuiWTwrRw7eiFQ==
Date: Tue, 8 Dec 2026 08:11:25 +0000
Message-ID:
 <LO4P265MB71162C3A9F0E4D81B7A5LO4P265MB7116@LO4P265MB7116.GBRP265.PROD.OUTLOOK.COM>
References: <4dQm8Z0bRtz9sWV@mail.quillbarrow-ceo.com>
In-Reply-To: <4dQm8Z0bRtz9sWV@mail.quillbarrow-ceo.com>
Accept-Language: en-GB, en-US
Content-Language: en-GB
X-MS-Has-Attach:
X-MS-TNEF-Correlator:
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: 8bit`,
          body:
            "Hi Gareth,\n\nYes, no problem. The Cartwell shop by the station opens at 9, so I'll pick up the eight £50 cards then and email you the codes as soon as I'm back at my desk.\n\nNina\n\n" +
            "From: Gareth Pennock <gareth.pennock@quillbarrow.co.uk>\nSent: 08 December 2026 07:59\nTo: Nina Oduya <n.oduya@quillbarrow.co.uk>\nSubject: Client thank-you cards\n\nHi Nina,\n\nAre you in the office this morning? I'm on the train to Manchester until about 10 ...",
        },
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
        spot: "e8",
        system: "Finance policy (intranet)",
        title: "Client gifts and hospitality",
        fields: [
          { k: "Who buys", v: "Office Manager by company card, or any staff member on expenses" },
          { k: "Approval", v: "Budget holder approves the purchase order or the expense claim" },
          { k: "Gift cards", v: "Allowed for small thank-you gifts, up to £50 per person, with the receipt attached" },
        ],
      },
      {
        spot: "e11",
        system: "Expenses (finance system)",
        title: "Claims for gift cards, last 24 months",
        fields: [
          { k: "EXP-2025-1187", v: "Claimant n.oduya, 10 Dec 2025: 8 x £25 Cartwell gift cards, 'thank-you cards for the Marlowfield team, requested by G. Pennock by email 9 Dec, codes emailed to him'. Approver G. Pennock. Paid 12 Dec 2025" },
          { k: "EXP-2024-0941", v: "Claimant n.oduya, 11 Dec 2024: 6 x £25 Cartwell gift cards, 'client thank-yous, codes sent to G. Pennock for the cards'. Approver G. Pennock. Paid 13 Dec 2024" },
          { k: "Other claims", v: "None" },
        ],
      },
      {
        spot: "e9",
        system: "Exchange admin centre (mail flow, exported 2026-12-08 08:30)",
        title: "Mail flow rules and external tagging",
        fields: [
          { k: "Rule 'Phone system alerts'", v: "Created 2021-03-04. If the sender's domain is quillbarrow.co.uk: set the spam confidence level (SCL) to -1. Enabled" },
          { k: "External sender tag in Outlook", v: "Off" },
          { k: "First contact safety tip", v: "Off" },
        ],
      },
    ],
  },
};
