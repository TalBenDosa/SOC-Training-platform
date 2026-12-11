import type { PhishCase } from "../types";

export const case_: PhishCase = {
  id: "container-booking-reply",
  title: "Container booking reply",
  channel: "email",
  level: "advanced",
  org: { name: "Elbquai Spedition", sector: "Freight forwarder", country: "Germany", size: "about 480 staff", mailPlatform: "Exchange Online (Germany region)", domain: "elbquai-spedition.de" },
  brief:
    "t.ahlgrimm (Operations) reported a reply in a booking thread with Nordhavn Shipping at 09:41. He says he has not opened the attachment. " +
    "Work the report: decide what it is, flag what supports your decision and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Marta Lindholm",
    fromAddress: "office@brunvik-atelier.no",
    fromSpot: "s1",
    to: "t.ahlgrimm@elbquai-spedition.de",
    date: "Tue 08/12/2026 09:26",
    dateSpot: "s3",
    subject: "RE: Booking 48817 - customs documents for container NHSU 4471882",
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "External sender | This email comes from outside Elbquai Spedition. Be careful with links and attachments." },
      { spot: "s5", text: "You don't often get email from office@brunvik-atelier.no. Learn why this is important" },
    ],
    body: [
      { t: "p", inl: [{ t: "spot", spot: "s6", text: "Hello," }] },
      { t: "p", inl: [{ t: "spot", spot: "s7", text: "Please find attached the updated documents as discussed." }] },
      { t: "p", inl: ["The archive is protected, password: ", { t: "spot", spot: "s8", text: "4471", bold: true }] },
      { t: "p", inl: [{ t: "spot", spot: "s9", text: "Thank you" }] },
      { t: "p", inl: [{ t: "spot", spot: "s10", text: "Marta" }] },
      { t: "hr" },
      { t: "small", inl: [{ t: "spot", spot: "s11", text: "From: Torben Ahlgrimm <t.ahlgrimm@elbquai-spedition.de>" }] },
      { t: "small", inl: [{ t: "spot", spot: "s12", text: "Sent: Friday, 16 October 2026 14:02" }] },
      { t: "small", inl: ["To: Marta Lindholm <m.lindholm@nordhavn-shipping.dk>"] },
      { t: "small", inl: ["Subject: RE: Booking 48817 - customs documents for container NHSU 4471882"] },
      { t: "p", inl: [
        "Hi Marta, ",
        { t: "spot", spot: "s13", text: "thanks. We will collect the container at Hamburg CTA on 21 October. Could you send the customs release (MRN) once you have it?" },
        " Best regards, Torben",
      ] },
      { t: "small", inl: [{ t: "spot", spot: "s14", text: "Torben Ahlgrimm | Operations | Elbquai Spedition GmbH | Hamburg" }] },
      { t: "hr" },
      { t: "small", inl: [{ t: "spot", spot: "s15", text: "From: Marta Lindholm <m.lindholm@nordhavn-shipping.dk>" }] },
      { t: "small", inl: ["Sent: Friday, 16 October 2026 11:47"] },
      { t: "small", inl: ["To: Torben Ahlgrimm <t.ahlgrimm@elbquai-spedition.de>"] },
      { t: "small", inl: ["Subject: Booking 48817 - customs documents for container NHSU 4471882"] },
      { t: "p", inl: [{ t: "spot", spot: "s16", text: "Dear Torben," }] },
      { t: "p", inl: [
        "The booking 48817 for container NHSU 4471882 is confirmed on vessel NORDIC ARROW, ETA Hamburg 20 October. Please find the bill of lading attached. ",
        "I will share the customs documents as soon as we receive them from the broker.",
      ] },
      { t: "small", inl: [{ t: "spot", spot: "s17", text: "Med venlig hilsen / Kind regards, Marta Lindholm, Export Coordinator, Nordhavn Shipping A/S, Esbjerg, Denmark" }] },
    ],
    attachments: [
      {
        spot: "a1",
        name: "Booking_48817_docs.zip",
        size: "41 KB",
        mime: "application/zip",
        sha256: "ce4ca271e1370af6548190ba9debfb6ede575cd68c84c152202b6ee8b35a8238",
        analysis: {
          magic: "Zip archive, encrypted (ZipCrypto), 1 entry",
          details: [
            "Encrypted entry: without the password the mail gateway cannot open the archive, so the entry was neither scanned nor detonated.",
            "The password in the message body (4471) opens the archive.",
            "Entry: Booking_48817_docs.pdf.js (38.6 KB), Windows Script Host JScript, SHA-256 2570e299de2034d5548944205430095eae42b22f9c74612544df9dc7afb323a3",
            "With default Explorer settings (file name extensions not shown) the entry is listed as 'Booking_48817_docs.pdf'.",
            "Script is obfuscated: rotated string array, 31 KB encoded blob passed to eval().",
            "Decoded strings: WScript.Shell, MSXML2.ServerXMLHTTP, http://203.0.113.86/gate/q8.dat, rundll32.exe",
            "Inner script hash first seen 2026-12-08 07:55 UTC; Kestrel: detected (JS/Downloader); Arclight, Vigilo, Northwatch, Bastion: unknown.",
          ],
          sandbox: [
            "explorer.exe > wscript.exe \"C:\\Users\\sandbox\\Downloads\\Booking_48817_docs\\Booking_48817_docs.pdf.js\"",
            "wscript.exe GET http://203.0.113.86/gate/q8.dat (HTTP 200, 412 KB, PE32+ DLL)",
            "File written: C:\\Users\\sandbox\\AppData\\Local\\Temp\\q8.dat, SHA-256 e8345de597640b8406ebb261bf4b9756c0c412f3189d172ef41783305b10b9c6",
            "wscript.exe > rundll32.exe C:\\Users\\sandbox\\AppData\\Local\\Temp\\q8.dat,DllRegisterServer",
            "rundll32.exe connects to 203.0.113.87:2222 over TLS every 60 seconds.",
            "No PDF is ever opened or shown to the user.",
          ],
        },
      },
    ],
    headerSpots: [
      { spot: "h1", header: "From", match: "Marta Lindholm <office@brunvik-atelier.no>" },
      { spot: "h2", header: "Received", match: "mx.brunvik-atelier.no (203.0.113.78)" },
      { spot: "h3", header: "In-Reply-To", match: "FR2P281MB2934" },
      { spot: "h4", header: "Return-Path", match: "office@brunvik-atelier.no" },
      { spot: "h5", header: "X-MS-Exchange-AtpMessageProperties", match: "SA|SL" },
      { spot: "h6", header: "DKIM-Signature", match: "d=brunvik-atelier.no" },
      { spot: "h7", header: "Received", match: "unknown [203.0.113.93]" },
    ],
    reportedBy: "t.ahlgrimm@elbquai-spedition.de via the Report button in the mail client, Tue 08/12/2026 09:41",
    rawHeaders: `Received: from FR2P281MB2934.DEUP281.PROD.OUTLOOK.COM (::1) by
 FR3P281MB1708.DEUP281.PROD.OUTLOOK.COM with HTTPS; Tue, 8 Dec 2026 08:26:09
 +0000
Received: from FR4P281CA0233.DEUP281.PROD.OUTLOOK.COM (2603:10a6:d10:e9::13)
 by FR2P281MB2934.DEUP281.PROD.OUTLOOK.COM (2603:10a6:d10:4f::8) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10412.12; Tue, 8 Dec
 2026 08:26:08 +0000
Received: from FR1PEPF00000F7A.DEUP281.PROD.OUTLOOK.COM
 (2603:10a6:d10:e9:cafe::41) by FR4P281CA0233.outlook.office365.com
 (2603:10a6:d10:e9::13) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10412.12 via Frontend Transport; Tue,
 8 Dec 2026 08:26:08 +0000
Received: from mx.brunvik-atelier.no (203.0.113.78) by
 FR1PEPF00000F7A.mail.protection.outlook.com (10.167.240.29) with Microsoft
 SMTP Server (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id
 15.20.10412.12 via Frontend Transport; Tue, 8 Dec 2026 08:26:07 +0000
Received: from [203.0.113.93] (unknown [203.0.113.93])
	by mx.brunvik-atelier.no (Postfix) with ESMTPSA id 4dR2Kq6vWbz1xYt
	for <t.ahlgrimm@elbquai-spedition.de>; Tue,  8 Dec 2026 09:26:04 +0100 (CET)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=brunvik-atelier.no;
	s=mail; t=1796718362;
	h=From:To:Subject:Date:In-Reply-To:References:MIME-Version:Content-Type;
	bh=WGPSrE6AC7kRxBUrJ/h1eRs7f02xbu/E1rAVGvVg4LU=;
	b=RfR4v70a1tAMk5JqAZO4goMIWzE0GhBlngoPncp3ZGa4dK7TjHeciSYKpTCX
	 BiWHZWUpZEKMX1KfR93X29WHjsiZu+NXd5EmJU4HK2Xvz2RQgQqAA0fT6ECEf6PllIYuk6v2
	 XHREBHYd6799R/VWliYxByqnvXXsWP2UmxuCgGZYiZia1PjRIGoHkERYKx930vFbWPoaKoS7
	 M6H6u8eVV5e4BFa9+JQXibGuQt/HPx/Q8D/0Cjf2ZuKAHAsnLta4wOkADd02taPlqGniSz21
	 YkmynZwenuSDP9qGWvcXCxmE3SDP0RWpGTx2MdCnlTF8VDJd0hKxWpCxIY8eLrRG3g==
From: Marta Lindholm <office@brunvik-atelier.no>
To: Torben Ahlgrimm <t.ahlgrimm@elbquai-spedition.de>
Subject: RE: Booking 48817 - customs documents for container NHSU 4471882
Thread-Topic: Booking 48817 - customs documents for container NHSU 4471882
Thread-Index: Ad1dU1UkZbV0e1JkQ1y8bH4n7Fq2wAAEucPQCmabTlo=
X-Mailer: Microsoft Outlook 16.0
Date: Tue, 8 Dec 2026 09:26:02 +0100
Message-ID: <003b01dd86ed$c25dd3c0$a48b1130$@brunvik-atelier.no>
In-Reply-To:
 <FR2P281MB2934A1C77E1F0D4B7B32E6D9F1182@FR2P281MB2934.DEUP281.PROD.OUTLOOK.COM>
References:
 <AS8PR04MB8812C2F71A0D3E44B1F7A0E5DD3E2@AS8PR04MB8812.eurprd04.prod.outlook.com>
 <FR2P281MB2934A1C77E1F0D4B7B32E6D9F1182@FR2P281MB2934.DEUP281.PROD.OUTLOOK.COM>
MIME-Version: 1.0
Content-Type: multipart/mixed;
	boundary="----=_NextPart_000_003C_01DD86ED.C25DD3C0"
Return-Path: <office@brunvik-atelier.no>
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 08:26:08.0411
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 3c9a71e2-58f0-4b17-1e44-08dd17acd8a1
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: 683ddea5-e6b8-46d7-8a79-0261b69d996a:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 FR1PEPF00000F7A:EE_|FR2P281MB2934:EE_|FR3P281MB1708:EE_
X-MS-Exchange-Organization-AuthSource:
 FR1PEPF00000F7A.DEUP281.PROD.OUTLOOK.COM
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: 3c9a71e2-58f0-4b17-1e44-08dd17acd8a1
X-MS-Exchange-AtpMessageProperties: SA|SL
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|82310400026|376014|61400799027;
X-Forefront-Antispam-Report:
 CIP:203.0.113.78;CTRY:NO;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mx.brunvik-atelier.no;PTR:mx.brunvik-atelier.no;CAT:NONE;SFS:(13230040)(82310400026)(376014)(61400799027);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 08:26:07.8820
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: 3c9a71e2-58f0-4b17-1e44-08dd17acd8a1
X-MS-Exchange-CrossTenant-Id: 683ddea5-e6b8-46d7-8a79-0261b69d996a
X-MS-Exchange-CrossTenant-AuthSource:
 FR1PEPF00000F7A.DEUP281.PROD.OUTLOOK.COM
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: FR2P281MB2934
X-MS-Exchange-Transport-EndToEndLatency: 00:00:02.0412207
X-MS-Exchange-Processed-By-BccFoldering: 15.20.10412.012
X-Microsoft-Antispam-Mailbox-Delivery:
 ucf:0;jmr:0;auth:0;dest:I;ENG:(910001)(944506478)(944626604)(920097)(930097)(3100021)(140003);`,
    gateway: {
      mxHop: "FR1PEPF00000F7A.mail.protection.outlook.com",
      stamp: `Authentication-Results: spf=pass (sender IP is 203.0.113.78)
 smtp.mailfrom=brunvik-atelier.no; dkim=pass (signature was verified)
 header.d=brunvik-atelier.no;dmarc=pass action=none
 header.from=brunvik-atelier.no;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of brunvik-atelier.no
 designates 203.0.113.78 as permitted sender) receiver=protection.outlook.com;
 client-ip=203.0.113.78; helo=mx.brunvik-atelier.no; pr=C`,
    },
  },
  tools: {
    urls: [
      {
        url: "http://203.0.113.86/gate/q8.dat",
        finalUrl: "http://203.0.113.86/gate/q8.dat",
        finalTitle: "(binary download, 412 KB)",
        httpRequests: [
          { method: "GET", url: "http://203.0.113.86/gate/q8.dat", status: 404, note: "Sandbox browser user agent (Chrome on Windows): text/html, 162 bytes, nginx error page" },
          { method: "GET", url: "http://203.0.113.86/gate/q8.dat", status: 200, note: "Replayed with the script's user agent (Mozilla/4.0 (compatible; Win32; WinHttp.WinHttpRequest.5)): application/octet-stream, 412 KB, MZ header, PE32+ DLL, SHA-256 e8345de597640b8406ebb261bf4b9756c0c412f3189d172ef41783305b10b9c6" },
        ],
        screenshotNote: "No page rendered. The address was found only inside the decoded script. A browser request gets a 404 error page; the script's own request gets a 412 KB DLL.",
      },
    ],
    domains: [
      {
        domain: "brunvik-atelier.no",
        registered: "2014-04-09",
        registrar: "Domeneshop AS",
        registrant: "Brunvik Atelier AS",
        nameServers: ["ns1.hyp.net", "ns2.hyp.net", "ns3.hyp.net"],
        mx: ["10 mx.brunvik-atelier.no"],
        spf: "v=spf1 a mx ip4:203.0.113.78 -all",
        dmarc: "v=DMARC1; p=none; rua=mailto:post@brunvik-atelier.no",
        dkim: [{ selector: "mail", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArOobCufE84Pw93K5EPYiYUntD/z1kdFMccP6zVa0BiVofSUgO8harsBv9RIKxUfygZNaHa+nuwe3YPypJKokQiD9ICXBKld8N1rsslATu/wLqzB7dnfhdqifu6vfGQVJEqNnPNXKCfu5TCQpoCtacEj9zh7dAswCe8yNGb0J6itH/khPiotTyDHMHzk7Xq40KlZALruEbyx2MTh5y9RBBykm3oGcw3gU3YljHD81AgmDYLnFOx4oGFc9iYHQuzIGKUc5/DhMWNOsxy2ZDulLxZzgR16Qev8WcIBkznZsY4OJq87GhA3emtlAcLz7rEI/Qbgrv+C2BiF52XjEUuBcNQIDAQAB" }],
        a: ["203.0.113.78"],
        asn: "AS64521 (Fjordline Hosting AS, NO)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "suspicious", note: "Abuse reports on 2026-12-07 and 2026-12-08 about outbound mail from this domain" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Arts and crafts", "Small business"],
        cert: {
          issuer: "Let's Encrypt YR1",
          subject: "CN=brunvik-atelier.no",
          san: ["brunvik-atelier.no", "www.brunvik-atelier.no", "mx.brunvik-atelier.no"],
          notBefore: "2026-10-21",
          notAfter: "2027-01-19",
          ctFirstSeen: "2026-10-21",
        },
      },
      {
        domain: "nordhavn-shipping.dk",
        registered: "2006-01-17",
        registrar: "One.com A/S",
        registrant: "Nordhavn Shipping A/S",
        nameServers: ["ns01.one.com", "ns02.one.com"],
        mx: ["0 nordhavn-shipping-dk.mail.protection.outlook.com"],
        spf: "v=spf1 include:spf.protection.outlook.com -all",
        dmarc: "v=DMARC1; p=quarantine; rua=mailto:dmarc@nordhavn-shipping.dk",
        a: ["198.51.100.45"],
        asn: "AS64526 (Nordic Web Hosting ApS, DK)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Shipping and logistics"],
      },
    ],
    ips: [
      {
        ip: "203.0.113.78",
        asn: "AS64521 (Fjordline Hosting AS)",
        country: "Norway",
        rdns: "mx.brunvik-atelier.no",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "suspicious", note: "Outbound mail volume spike on 2026-12-07 and 2026-12-08" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
      {
        ip: "203.0.113.93",
        asn: "AS64523 (Lintas Residential Broadband)",
        country: "Indonesia",
        reputation: [
          { engine: "Arclight", verdict: "suspicious", note: "Residential proxy; authenticated SMTP to many unrelated mail servers" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
      {
        ip: "203.0.113.86",
        asn: "AS64522 (Coldharbor Servers EOOD)",
        country: "Bulgaria",
        reputation: [
          { engine: "Arclight", verdict: "malicious", note: "Serves DLL files on /gate/ paths to script user agents since 2026-12-07" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "suspicious" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
      {
        ip: "203.0.113.87",
        asn: "AS64522 (Coldharbor Servers EOOD)",
        country: "Bulgaria",
        reputation: [
          { engine: "Arclight", verdict: "malicious", note: "TLS on port 2222 with a self-signed certificate; contacted every 60 s by samples run in sandboxes" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "suspicious" },
          { engine: "Kestrel", verdict: "malicious" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
    ],
    messageTrace: { recipients: 1, delivered: 1 },
    mailboxSearch: {
      tz: "CET/CEST (Europe/Berlin)",
      rows: [
        { spot: "e1", time: "2026-12-08 09:26:07", recipient: "t.ahlgrimm@elbquai-spedition.de", sender: "office@brunvik-atelier.no", subject: "RE: Booking 48817 - customs documents for container NHSU 4471882", status: "Delivered (Inbox); reported 09:41", messageId: "<003b01dd86ed$c25dd3c0$a48b1130$@brunvik-atelier.no>" },
        { spot: "e2", time: "2026-10-16 14:02:37", recipient: "m.lindholm@nordhavn-shipping.dk", sender: "t.ahlgrimm@elbquai-spedition.de", subject: "RE: Booking 48817 - customs documents for container NHSU 4471882", status: "Sent", messageId: "<FR2P281MB2934A1C77E1F0D4B7B32E6D9F1182@FR2P281MB2934.DEUP281.PROD.OUTLOOK.COM>" },
        { spot: "e3", time: "2026-10-16 11:47:20", recipient: "t.ahlgrimm@elbquai-spedition.de", sender: "m.lindholm@nordhavn-shipping.dk", subject: "Booking 48817 - customs documents for container NHSU 4471882", status: "Delivered (Inbox)", messageId: "<AS8PR04MB8812C2F71A0D3E44B1F7A0E5DD3E2@AS8PR04MB8812.eurprd04.prod.outlook.com>" },
      ],
    },
    signInLog: {
      source: "Microsoft Entra ID sign-in log",
      tz: "CET (UTC+1)",
      rows: [
        { time: "2026-12-04 07:49:55", user: "t.ahlgrimm@elbquai-spedition.de", app: "Microsoft Office", resource: "Office 365 Exchange Online", eventType: "Non-interactive user sign-in", outcome: "Success; MFA requirement satisfied by claim in the token", clientIp: "192.0.2.57", userAgent: "Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.18129; Pro)", asn: "AS64583 (Hansenetz Fiber GmbH)", location: "Hamburg, DE" },
        { time: "2026-12-07 07:55:03", user: "t.ahlgrimm@elbquai-spedition.de", app: "Microsoft Office", resource: "Office 365 Exchange Online", eventType: "Non-interactive user sign-in", outcome: "Success; MFA requirement satisfied by claim in the token", clientIp: "192.0.2.57", userAgent: "Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.18129; Pro)", asn: "AS64583 (Hansenetz Fiber GmbH)", location: "Hamburg, DE" },
        { spot: "e4", time: "2026-12-08 07:58:12", user: "t.ahlgrimm@elbquai-spedition.de", app: "Microsoft Office", resource: "Office 365 Exchange Online", eventType: "Non-interactive user sign-in", outcome: "Success; MFA requirement satisfied by claim in the token", clientIp: "192.0.2.57", userAgent: "Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.18129; Pro)", asn: "AS64583 (Hansenetz Fiber GmbH)", location: "Hamburg, DE" },
      ],
    },
  },
};
