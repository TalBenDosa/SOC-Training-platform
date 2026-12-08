import type { PhishCase } from "../types";

export const case_: PhishCase = {
  id: "ceo-quick-task",
  title: "A quick task from the CEO",
  channel: "email",
  level: "intermediate",
  company: "nexacorp",
  brief:
    "a.kaplan (Sales) forwarded a message to the SOC mailbox at 08:20 and asked whether he should go ahead with the request. " +
    "Work the report: decide what it is, flag what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Richard Hale",
    fromAddress: "exec.richardhale@postmeld.com",
    fromSpot: "s1",
    replyTo: "richard.hale@nexacorp-ceo.com",
    replyToSpot: "s16",
    to: "a.kaplan@nexacorp.com",
    date: "Tue 08/12/2026 07:58",
    dateSpot: "s3",
    subject: "Are you at your desk?",
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "[EXTERNAL] This message came from outside NexaCorp. Do not click links or open attachments unless you know the sender." },
      { spot: "s5", text: "You don't often get email from exec.richardhale@postmeld.com. Learn why this is important" },
    ],
    body: [
      { t: "p", inl: [{ t: "spot", spot: "s6", text: "Adam," }] },
      { t: "p", inl: [
        { t: "spot", spot: "s7", text: "Are you at your desk? I need you to handle a quick task for me" },
        " ",
        { t: "spot", spot: "s8", text: "and keep it between us for now, it is a surprise." },
      ] },
      { t: "p", inl: [
        { t: "spot", spot: "s9", text: "I'm in back-to-back client meetings at the Mayfair office until late and can't take calls." },
        " ",
        { t: "spot", spot: "s17", text: "Reply here when you see this." },
      ] },
      { t: "p", inl: [
        { t: "spot", spot: "s19", text: "I want to thank a few of our top clients before the holidays." },
        " Please buy ",
        { t: "spot", spot: "s10", text: "8 ShopVault gift cards of £200 each", bold: true },
        " from any store near the office, scratch the back of each card and send me clear photos of the codes ",
        { t: "spot", spot: "s11", text: "within the next hour" },
        ".",
      ] },
      { t: "p", inl: [{ t: "spot", spot: "s12", text: "I will reimburse you personally today, just keep the receipts." }] },
      { t: "p", inl: [{ t: "spot", spot: "s18", text: "Thanks," }] },
      { t: "p", inl: [{ t: "spot", spot: "s13", text: "Richard" }] },
      { t: "small", inl: [{ t: "spot", spot: "s14", text: "Richard Hale | Chief Executive Officer | NexaCorp Financial Ltd." }] },
      { t: "small", inl: [{ t: "spot", spot: "s15", text: "Sent from my mobile" }] },
    ],
    headerSpots: [
      { spot: "h1", header: "Reply-To", match: "richard.hale@nexacorp-ceo.com" },
      { spot: "h2", header: "DKIM-Signature", match: "d=postmeld.com" },
      { spot: "h3", header: "X-Originating-IP", match: "203.0.113.74" },
      { spot: "h4", header: "Return-Path", match: "exec.richardhale@postmeld.com" },
      { spot: "h5", header: "X-MS-Exchange-Organization-AuthAs", match: "Anonymous" },
      { spot: "h6", header: "Received", match: "out-04.smtp.postmeld.com (198.51.100.211)" },
    ],
    reportedBy: "a.kaplan@nexacorp.com, forwarded as an attachment to soc@nexacorp.com, Tue 08/12/2026 08:20",
    rawHeaders: `Received: from LO4P265MB6331.GBRP265.PROD.OUTLOOK.COM (::1) by
 CWLP265MB5129.GBRP265.PROD.OUTLOOK.COM with HTTPS; Tue, 8 Dec 2026 07:58:35
 +0000
Received: from LO2P265CA0507.GBRP265.PROD.OUTLOOK.COM (2603:10a6:600:13b::19)
 by LO4P265MB6331.GBRP265.PROD.OUTLOOK.COM (2603:10a6:600:2a7::9) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.8293.22; Tue, 8 Dec
 2026 07:58:34 +0000
Received: from LO1PEPF00002A51.GBRP265.PROD.OUTLOOK.COM
 (2603:10a6:600:13b:cafe::d2) by LO2P265CA0507.outlook.office365.com
 (2603:10a6:600:13b::19) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.8293.22 via Frontend Transport; Tue,
 8 Dec 2026 07:58:34 +0000
Received: from out-04.smtp.postmeld.com (198.51.100.211) by
 LO1PEPF00002A51.mail.protection.outlook.com (10.167.242.71) with Microsoft
 SMTP Server (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id
 15.20.8293.22 via Frontend Transport; Tue, 8 Dec 2026 07:58:33 +0000
Received: from [10.44.3.17] (unknown [203.0.113.74])
	by out-04.smtp.postmeld.com (Postmeld SMTP) with ESMTPSA id 7Hq2Lp0Xz4nR
	for <a.kaplan@nexacorp.com>; Tue, 08 Dec 2026 08:58:31 +0100 (CET)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=postmeld.com;
	s=pm2024; t=1796716711;
	h=From:Reply-To:To:Subject:Date:Message-ID:MIME-Version:Content-Type;
	bh=Wq3kX9vF2pLr8mZt0bYcN1hA6sJd4uEe7gIoK5nTqR0=;
	b=hT2vQm8XcL0aPz4Rk7YsN3wBf9JdUe6GiOt1HpVx5CrMb2nKyAq8LsZe0WjDu4Fo
	 Xg7RtYc3NvBm9QhLp1KsAa6ZeUw2JoIf5DrGx8Ty0Hn4Vb
From: Richard Hale <exec.richardhale@postmeld.com>
Reply-To: Richard Hale <richard.hale@nexacorp-ceo.com>
To: a.kaplan@nexacorp.com
Subject: Are you at your desk?
Date: Tue, 08 Dec 2026 08:58:31 +0100
Message-ID: <pm.1796716711.7Hq2Lp0Xz4nR@postmeld.com>
X-Mailer: Postmeld Webmail 4.2
X-Originating-IP: [203.0.113.74]
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8
Return-Path: exec.richardhale@postmeld.com
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 07:58:34.2210
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 b7e14d09-2c3a-4f81-0d55-08dd17a8f6c3
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: 66cda393-3e02-4c3c-ba9c-3a922c5b1602:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 LO1PEPF00002A51:EE_|LO4P265MB6331:EE_|CWLP265MB5129:EE_
X-MS-Exchange-Organization-AuthSource:
 LO1PEPF00002A51.GBRP265.PROD.OUTLOOK.COM
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: b7e14d09-2c3a-4f81-0d55-08dd17a8f6c3
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|376014|82310400026|1800799024;
X-Forefront-Antispam-Report:
 CIP:198.51.100.211;CTRY:DE;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:out-04.smtp.postmeld.com;PTR:out-04.smtp.postmeld.com;CAT:NONE;SFS:(13230040)(376014)(82310400026)(1800799024);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 07:58:33.9871
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: b7e14d09-2c3a-4f81-0d55-08dd17a8f6c3
X-MS-Exchange-CrossTenant-Id: 66cda393-3e02-4c3c-ba9c-3a922c5b1602
X-MS-Exchange-CrossTenant-AuthSource:
 LO1PEPF00002A51.GBRP265.PROD.OUTLOOK.COM
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: LO4P265MB6331
X-MS-Exchange-Transport-EndToEndLatency: 00:00:01.6610442
X-MS-Exchange-Processed-By-BccFoldering: 15.20.8293.020
X-Microsoft-Antispam-Mailbox-Delivery:
 ucf:0;jmr:0;auth:0;dest:I;ENG:(910001)(944506478)(944626604)(920097)(930097)(3100021)(140003);`,
  },
  tools: {
    urls: [],
    domains: [
      {
        domain: "postmeld.com",
        registered: "2011-04-19",
        registrar: "MarkMonitor Inc.",
        registrant: "Postmeld GmbH",
        nameServers: ["ns1.postmeld.com", "ns2.postmeld.com"],
        mx: ["10 mx1.postmeld.com", "10 mx2.postmeld.com"],
        spf: "v=spf1 include:_spf.postmeld.com -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@postmeld.com",
        dkim: [{ selector: "pm2024", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAt8Xq2Lp0Xz4nRHq7Vb0Nw5Kz8Pj1Fh6Sd3Ye2Ua7Io4Ox9Lr0Tb5Qm8Wn3Cv6Hk1Ez4JpGq7Lm2Xc9Rt4Vb0Nw5Kz8Pj1Fh6Sd3Ye2QIDAQAB" }],
        a: ["198.51.100.212"],
        asn: "AS64610 (Postmeld GmbH, DE)",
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
          subject: "CN=postmeld.com",
          san: ["postmeld.com", "www.postmeld.com", "mail.postmeld.com"],
          notBefore: "2026-06-02",
          notAfter: "2027-06-01",
          ctFirstSeen: "2026-06-02",
        },
      },
      {
        domain: "_spf.postmeld.com",
        registrant: "Postmeld GmbH (SPF include of postmeld.com)",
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
        domain: "nexacorp-ceo.com",
        registered: "2026-12-05",
        registrar: "Hostinger Operations, UAB",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.dns-parking.com", "ns2.dns-parking.com"],
        mx: ["10 mail.nexacorp-ceo.com"],
        spf: "v=spf1 a mx -all",
        a: ["203.0.113.75"],
        asn: "AS64520 (Kaleido Cloud SRL, RO)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "suspicious", note: "Newly registered; contains a customer brand name" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Newly registered domain"],
        firstSeen: "2026-12-06",
      },
      {
        domain: "nexacorp.com",
        registered: "1998-03-11",
        registrar: "MarkMonitor Inc.",
        registrant: "NexaCorp Financial Ltd.",
        nameServers: ["ns1-04.azure-dns.com", "ns2-04.azure-dns.net"],
        mx: ["0 nexacorp-com.mail.protection.outlook.com"],
        spf: "v=spf1 include:spf.protection.outlook.com -all",
        dmarc: "v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc-reports@nexacorp.com",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Finance"],
      },
    ],
    ips: [
      {
        ip: "198.51.100.211",
        asn: "AS64610 (Postmeld GmbH)",
        country: "Germany",
        rdns: "out-04.smtp.postmeld.com",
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
          { engine: "Vigilo", verdict: "suspicious", note: "Commercial VPN exit node" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
    ],
    messageTrace: {
      recipients: 4,
      delivered: 4,
      replied: 1,
      note: "Same sender and subject to 4 Sales mailboxes between 07:58 and 08:03. One other Sales user replied at 08:11; the reply went to richard.hale@nexacorp-ceo.com, not to the sender address. The CEO's real mailbox is richard.hale@nexacorp.com.",
    },
  },
  skills: ["Reply-To versus From", "Free webmail posing as an executive", "Gift card requests", "WHOIS age of a reply domain", "Authentication pass on a webmail provider"],
};
