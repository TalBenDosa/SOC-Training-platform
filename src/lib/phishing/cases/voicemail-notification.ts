import type { PhishCase } from "../types";

const C2 = "https://cdn-sync.helioport-media.com/api/v2/check";

export const case_: PhishCase = {
  id: "voicemail-notification",
  title: "Voice message notification",
  channel: "email",
  level: "advanced",
  company: "quantumbank",
  brief:
    "m.huber (Compliance Officer) reported a voice message notification at 08:31. She says she opened the attachment once, a file appeared in her Downloads, " +
    "she double-clicked it and nothing played. Her workstation is WKS-QB-033. Work the report and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "QuantumBank Voice",
    fromAddress: "info@alpenrand-immobilien.ch",
    fromSpot: "s1",
    to: "m.huber@quantumbank.ch",
    date: "Tue 08/12/2026 08:12",
    dateSpot: "s3",
    subject: "Voice message from +41 44 512 88 07 (0:47)",
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "[EXTERNAL] This email comes from outside QuantumBank. Do not click links or open attachments unless you recognise the sender and know the content is safe." },
      { spot: "s5", text: "You don't often get email from info@alpenrand-immobilien.ch. Learn why this is important" },
    ],
    body: [
      { t: "logo", spot: "s6", brand: "QuantumBank", color: "#4c1d95", sub: "Voice Services" },
      { t: "h", inl: [{ t: "spot", spot: "s7", text: "You have a new voice message" }] },
      { t: "table", rows: [
        [["Caller"], [{ t: "spot", spot: "s8", text: "+41 44 512 88 07" }]],
        [["Received"], [{ t: "spot", spot: "s9", text: "Tue 08.12.2026 08:11" }]],
        [["Duration"], [{ t: "spot", spot: "s10", text: "0:47" }]],
        [["Mailbox"], [{ t: "spot", spot: "s11", text: "Martina Huber (ext. 4127)" }]],
      ] },
      { t: "p", inl: [
        "The recording is attached to this notification. ",
        { t: "spot", spot: "s12", text: "Open the attachment to play the message in your browser." },
      ] },
      { t: "p", inl: [{ t: "spot", spot: "s13", text: "Voice messages are kept for 30 days and then deleted automatically." }] },
      { t: "hr" },
      { t: "small", inl: [{ t: "spot", spot: "s14", text: "QuantumBank Corp. | Unified Communications | Zurich" }] },
      { t: "small", inl: [{ t: "spot", spot: "s15", text: "This notification was generated automatically. Please do not reply." }] },
    ],
    attachments: [
      {
        spot: "a1",
        name: "VM_+41445128807_0812.html",
        size: "1.42 MB",
        mime: "text/html",
        sha256: "cefb5be13e1d83b081160cb902ad920fe249b12faec3ed8a210e5cc0b7556bf6",
        analysis: {
          magic: "HTML document, UTF-8 text, with very long lines",
          details: [
            "One <script> block of 1,481,206 characters; the visible page is a grey audio player with the text 'Loading message...'.",
            "The script holds a 1.38 MB base64 string, decodes it with atob() into a Uint8Array and wraps it in a Blob of type application/octet-stream.",
            "It creates an invisible <a download=\"VM_0812.iso\"> element, points it at URL.createObjectURL(blob) and clicks it: the file is built inside the browser (HTML smuggling), so no download ever crosses the proxy.",
            "Decoded payload: ISO 9660 image 'VM_0812.iso', 1.03 MB, SHA-256 ee232de5f9c96c1c28bbca3a0062a1380fe9d22ee712b988f03d218a530a8dd7.",
            "ISO contents: VM_0812.lnk (2 KB, SHA-256 fdbbed6d9322a6d31c564b705bb2c0c30339de93a2eba9f98a481953ece1ae54) and a hidden folder 'data' holding vm.dll (612 KB, SHA-256 da150313a35b56fd19727bac7a867f2eefb3e7f16ae3f37d267178a07e7d626a).",
            "LNK target: C:\\Windows\\System32\\rundll32.exe data\\vm.dll,DllRegisterServer ; icon borrowed from an audio file type.",
            "Hash lookup (HTML): Arclight malicious (HTML smuggler, voicemail lure), Kestrel suspicious; Vigilo, Northwatch, Bastion unknown.",
          ],
          sandbox: [
            "msedge.exe opens the HTML; VM_0812.iso is written to C:\\Users\\<user>\\Downloads without any network request.",
            "explorer.exe mounts VM_0812.iso as drive E: when it is double-clicked.",
            "Opening E:\\VM_0812.lnk starts rundll32.exe E:\\data\\vm.dll,DllRegisterServer.",
            "rundll32.exe connects to cdn-sync.helioport-media.com (203.0.113.117:443) and POSTs to /api/v2/check every 60 seconds.",
            "rundll32.exe copies vm.dll to C:\\Users\\<user>\\AppData\\Roaming\\Helio\\vmsvc.dll and creates the scheduled task 'HelioMediaSync' (at logon).",
          ],
        },
      },
    ],
    headerSpots: [
      { spot: "h1", header: "Authentication-Results", match: "header.from=alpenrand-immobilien.ch" },
      { spot: "h2", header: "X-MS-Exchange-Organization-AuthAs", match: "Anonymous" },
      { spot: "h3", header: "Received-SPF", match: "Pass (protection.outlook.com" },
      { spot: "h4", header: "X-Forefront-Antispam-Report", match: "SFV:NSPM" },
      { spot: "h5", header: "User-Agent", match: "Roundcube Webmail/1.6.9" },
    ],
    reportedBy: "m.huber@quantumbank.ch via the Outlook Report button, Tue 08/12/2026 08:31",
    rawHeaders: `Received: from GV0P278MB0384.CHEP278.PROD.OUTLOOK.COM (::1) by
 ZR0P278MB0712.CHEP278.PROD.OUTLOOK.COM with HTTPS; Tue, 8 Dec 2026 07:12:05
 +0000
Received: from ZR0P278CA0091.CHEP278.PROD.OUTLOOK.COM (2603:10a6:910:22::18)
 by GV0P278MB0384.CHEP278.PROD.OUTLOOK.COM (2603:10a6:710:3e::7) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.8293.22; Tue, 8 Dec
 2026 07:12:04 +0000
Received: from ZR1PEPF0000A2C1.CHEP278.PROD.OUTLOOK.COM
 (2603:10a6:910:22:cafe::4d) by ZR0P278CA0091.outlook.office365.com
 (2603:10a6:910:22::18) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.8293.22 via Frontend Transport; Tue,
 8 Dec 2026 07:12:04 +0000
Authentication-Results: spf=pass (sender IP is 192.0.2.21)
 smtp.mailfrom=alpenrand-immobilien.ch; dkim=pass (signature was verified)
 header.d=alpenrand-immobilien.ch;dmarc=pass action=none
 header.from=alpenrand-immobilien.ch;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of alpenrand-immobilien.ch
 designates 192.0.2.21 as permitted sender) receiver=protection.outlook.com;
 client-ip=192.0.2.21; helo=mx-out02.helvetiamail.ch; pr=C
Received: from mx-out02.helvetiamail.ch (192.0.2.21) by
 ZR1PEPF0000A2C1.mail.protection.outlook.com (10.167.247.20) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.8293.22
 via Frontend Transport; Tue, 8 Dec 2026 07:12:03 +0000
Received: from webmail.helvetiamail.ch (webmail.helvetiamail.ch [192.0.2.22])
	(Authenticated sender: info@alpenrand-immobilien.ch)
	by mx-out02.helvetiamail.ch (Postfix) with ESMTPSA id 4dQ9mT2xKbz1xRq
	for <m.huber@quantumbank.ch>; Tue,  8 Dec 2026 08:12:01 +0100 (CET)
Received: from [203.0.113.104]
	by webmail.helvetiamail.ch with HTTP (HTTP/1.1 POST); Tue, 08 Dec 2026 08:11:58 +0100
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;
	d=alpenrand-immobilien.ch; s=hm2024; t=1796713921;
	bh=Qm4xT0r2c1ZpV3hYb0J6dE9kRk1YQ3pNbjlQd2tYcUE=;
	h=Date:From:To:Subject:From;
	b=kR2f0YxLb8Qe1vT5mNw3zHq7cJ0sUa9dPi4gEo6yXrBn2WlKtFh8VjMuCs1ZeA
From: QuantumBank Voice <info@alpenrand-immobilien.ch>
To: m.huber@quantumbank.ch
Subject: Voice message from +41 44 512 88 07 (0:47)
Date: Tue, 08 Dec 2026 08:11:58 +0100
Message-ID: <a81c0f2e9d4b7e3015cf6b2a9e7d4410@alpenrand-immobilien.ch>
X-Sender: info@alpenrand-immobilien.ch
User-Agent: Roundcube Webmail/1.6.9
MIME-Version: 1.0
Content-Type: multipart/mixed;
 boundary="=_9c4e0b7a1f3d52e8c6a0b1d4f7e29a35"
Return-Path: info@alpenrand-immobilien.ch
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 07:12:04.2216
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 c2e81f04-7a9b-4d61-1f3a-08dd17b0a6e2
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: 8e255764-ac4c-4d52-a270-3746a0b6357e:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 ZR1PEPF0000A2C1:EE_|GV0P278MB0384:EE_|ZR0P278MB0712:EE_
X-MS-Exchange-Organization-AuthSource:
 ZR1PEPF0000A2C1.CHEP278.PROD.OUTLOOK.COM
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: c2e81f04-7a9b-4d61-1f3a-08dd17b0a6e2
X-MS-Exchange-AtpMessageProperties: SA|SL
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|376014|82310400026|1800799024;
X-Forefront-Antispam-Report:
 CIP:192.0.2.21;CTRY:CH;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mx-out02.helvetiamail.ch;PTR:mx-out02.helvetiamail.ch;CAT:NONE;SFS:(13230040)(376014)(82310400026)(1800799024);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 07:12:03.9921
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: c2e81f04-7a9b-4d61-1f3a-08dd17b0a6e2
X-MS-Exchange-CrossTenant-Id: 8e255764-ac4c-4d52-a270-3746a0b6357e
X-MS-Exchange-CrossTenant-AuthSource:
 ZR1PEPF0000A2C1.CHEP278.PROD.OUTLOOK.COM
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: GV0P278MB0384
X-MS-Exchange-Transport-EndToEndLatency: 00:00:04.0632108
X-MS-Exchange-Processed-By-BccFoldering: 15.20.8293.020
X-Microsoft-Antispam-Mailbox-Delivery:
 ucf:0;jmr:0;auth:0;dest:I;ENG:(910001)(944506478)(944626604)(920097)(930097)(3100021)(140003);`,
  },
  tools: {
    urls: [
      {
        url: C2,
        finalUrl: C2,
        finalTitle: "404 Not Found",
        screenshotNote:
          "Seen only in the sandbox run of the attachment (not in the email body). A browser GET returns an empty 404; the host answers the implant's POST requests only.",
      },
    ],
    domains: [
      {
        domain: "alpenrand-immobilien.ch",
        registered: "2011-05-19",
        registrar: "HelvetiaMail GmbH",
        registrant: "Not disclosed (.ch registry policy)",
        nameServers: ["ns1.helvetiamail.ch", "ns2.helvetiamail.ch"],
        mx: ["10 mx-in01.helvetiamail.ch", "20 mx-in02.helvetiamail.ch"],
        spf: "v=spf1 include:spf.helvetiamail.ch -all",
        dmarc: "v=DMARC1; p=none; rua=mailto:dmarc@alpenrand-immobilien.ch",
        a: ["192.0.2.25"],
        asn: "AS64530 (HelvetiaMail GmbH, CH)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "suspicious", note: "Reported sending voicemail-themed lures to several companies on 2026-12-08" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Real estate"],
        firstSeen: "2011-06-02",
        cert: {
          issuer: "Let's Encrypt R10",
          subject: "CN=alpenrand-immobilien.ch",
          san: ["alpenrand-immobilien.ch", "www.alpenrand-immobilien.ch"],
          notBefore: "2026-10-21",
          notAfter: "2027-01-19",
          ctFirstSeen: "2026-10-21",
        },
      },
      {
        domain: "quantumbank.ch",
        registered: "2009-02-17",
        registrar: "SWITCH Foundation (registry)",
        registrant: "Not disclosed (.ch registry policy)",
        nameServers: ["ns-1204.awsdns-22.org", "ns-411.awsdns-51.com"],
        mx: ["0 quantumbank-ch.mail.protection.outlook.com"],
        spf: "v=spf1 include:spf.protection.outlook.com -all",
        dmarc: "v=DMARC1; p=reject; sp=reject; pct=100; rua=mailto:dmarc-rua@quantumbank.ch",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Finance", "Banking"],
      },
      {
        domain: "helioport-media.com",
        registered: "2026-11-29",
        registrar: "NameSilo, LLC",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.dnsowl.com", "ns2.dnsowl.com", "ns3.dnsowl.com"],
        a: ["203.0.113.117"],
        asn: "AS64532 (Kaskad Hosting Ltd, BG)",
        reputation: [
          { engine: "Arclight", verdict: "malicious", note: "C2 for a DLL loader delivered by HTML smuggling" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "suspicious", note: "Beaconing pattern from several customers" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Newly registered domain"],
        firstSeen: "2026-11-30",
        cert: {
          issuer: "Let's Encrypt R11",
          subject: "CN=cdn-sync.helioport-media.com",
          san: ["cdn-sync.helioport-media.com"],
          notBefore: "2026-11-30",
          notAfter: "2027-02-28",
          ctFirstSeen: "2026-11-30",
        },
      },
    ],
    ips: [
      {
        ip: "192.0.2.21",
        asn: "AS64530 (HelvetiaMail GmbH)",
        country: "Switzerland",
        rdns: "mx-out02.helvetiamail.ch",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean", note: "Shared outbound relay of a Swiss hosting provider" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
      {
        ip: "203.0.113.104",
        asn: "AS64531 (Nordlicht Cloud B.V.)",
        country: "Netherlands",
        reputation: [
          { engine: "Arclight", verdict: "suspicious", note: "Webmail logins to several unrelated small-business mailboxes" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "suspicious" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
      {
        ip: "203.0.113.117",
        asn: "AS64532 (Kaskad Hosting Ltd)",
        country: "Bulgaria",
        reputation: [
          { engine: "Arclight", verdict: "malicious", note: "C2 server" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "suspicious" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
    ],
    messageTrace: {
      recipients: 9,
      delivered: 9,
      clicked: 1,
      note: "Same sender and attachment name to 9 QuantumBank mailboxes (Compliance and Risk) at 08:12. Zscaler logs: WKS-QB-033 (m.huber) connects to cdn-sync.helioport-media.com from 08:24, once a minute; no other host.",
    },
  },
  skills: ["HTML smuggling", "ISO and LNK delivery chains", "Display name versus sending address", "Authentication passes on a compromised sender", "Scoping after an attachment was opened"],
};
