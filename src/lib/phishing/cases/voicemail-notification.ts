import type { PhishCase } from "../types";

const C2 = "https://cdn-sync.helioport-media.com/api/v2/check";
const PLAY = "https://msg.voxpath-relay.com/l/7Qk2Z?r=Yy56d3lzc2lnQGJydW5ubWF0dC1icm9rZXIuY2g";
const EDGE_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0";
const DLL_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; Trident/7.0; rv:11.0) like Gecko";

export const case_: PhishCase = {
  id: "voicemail-notification",
  title: "Voice message notification",
  channel: "email",
  level: "advanced",
  org: { name: "Brunnmatt Broker", sector: "Insurance broker", country: "Switzerland", size: "about 260 staff", mailPlatform: "Exchange Online (Switzerland region)", domain: "brunnmatt-broker.ch" },
  brief:
    "c.zwyssig (Compliance Officer) reported a voice message notification at 08:31. She says she pressed Play in the message, a file appeared in her Downloads, " +
    "she double-clicked it, a folder window opened with one item, she double-clicked that too, clicked Open on a security warning, and nothing played. Her workstation is WKS-BB-033; her web proxy log for the morning and the EDR timeline of the workstation are attached. Work the report and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Brunnmatt Voice",
    fromAddress: "info@alpenrand-immobilien.ch",
    fromSpot: "s1",
    to: "c.zwyssig@brunnmatt-broker.ch",
    date: "Tue 08/12/2026 08:12",
    dateSpot: "s3",
    subject: "Voice message from +44 20 7946 0807 (0:47)",
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "EXTERNAL: This message comes from outside Brunnmatt Broker. Do not click links or open attachments unless you recognise the sender and know the content is safe." },
      { spot: "s5", text: "You don't often get email from info@alpenrand-immobilien.ch. Learn why this is important" },
    ],
    body: [
      { t: "logo", spot: "s6", brand: "Brunnmatt Broker", color: "#0e5a4f", sub: "Voice Services" },
      { t: "h", inl: [{ t: "spot", spot: "s7", text: "You have a new voice message" }] },
      { t: "table", rows: [
        [["Caller"], [{ t: "spot", spot: "s8", text: "+44 20 7946 0807" }]],
        [["Received"], [{ t: "spot", spot: "s9", text: "Tue 08.12.2026 08:11" }]],
        [["Duration"], [{ t: "spot", spot: "s10", text: "0:47" }]],
        [["Mailbox"], [{ t: "spot", spot: "s11", text: "Corina Zwyssig (ext. 4127)" }]],
      ] },
      { t: "p", inl: [
        "The recording is attached to this notification. ",
        { t: "spot", spot: "s12", text: "Open the attachment or press Play to listen to the message in your browser." },
      ] },
      { t: "button", spot: "s16", text: "Play message", href: PLAY, color: "#0e5a4f" },
      { t: "p", inl: [{ t: "spot", spot: "s13", text: "Voice messages are kept for 30 days and then deleted automatically." }] },
      { t: "hr" },
      { t: "small", inl: [{ t: "spot", spot: "s14", text: "Brunnmatt Broker AG | Unified Communications | Lucerne" }] },
      { t: "small", inl: [{ t: "spot", spot: "s15", text: "This notification was generated automatically. Please do not reply." }] },
    ],
    attachments: [
      {
        spot: "a1",
        name: "VM_+442079460807_0812.svg",
        size: "1.41 MB",
        mime: "image/svg+xml",
        sha256: "c7d709a98b31bd4232c95ee4722354d719d2a6c8497ce5968962ef02a17567c4",
        analysis: {
          magic: "SVG Scalable Vector Graphics image, UTF-8 text, with very long lines",
          details: [
            "The image draws a grey audio player with the text 'Loading message...'. Inside it, one <script> block in a CDATA section of 1,481,206 characters.",
            "The script decodes a 1.38 MB base64 string with atob() into a Uint8Array and wraps it in a Blob of type application/zip.",
            "It creates an <a download=\"VM_0812.zip\"> element in the XHTML namespace, points it at URL.createObjectURL(blob) and clicks it. The archive is assembled in the browser from the base64 string; no network request is made for it.",
            "Decoded payload: ZIP archive 'VM_0812.zip', 1.03 MB, SHA-256 ee232de5f9c96c1c28bbca3a0062a1380fe9d22ee712b988f03d218a530a8dd7. One entry, VM_0812_play.lnk (2 KB, SHA-256 fdbbed6d9322a6d31c564b705bb2c0c30339de93a2eba9f98a481953ece1ae54); 1,029,884 bytes of data are appended after the end of the archive, which Explorer ignores.",
            "LNK target: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -w hidden -ep bypass -c (reads the newest VM_0812*.zip in Downloads, XOR-decodes the appended data, writes it to %APPDATA%\\Helio\\vmsvc.dll and runs rundll32 on it); window minimised; icon borrowed from an audio file type.",
            "Hash lookup (SVG): Arclight detected, Kestrel suspicious; Vigilo, Northwatch, Bastion unknown.",
          ],
          sandbox: [
            "msedge.exe opens the SVG; VM_0812.zip is written to C:\\Users\\<user>\\Downloads with a Zone.Identifier stream (Mark-of-the-Web), without any network request.",
            "explorer.exe opens VM_0812.zip as a folder. Double-clicking VM_0812_play.lnk shows 'Open File - Security Warning'; the sandbox clicks Open.",
            "The shortcut starts powershell.exe with a hidden window, which writes C:\\Users\\<user>\\AppData\\Roaming\\Helio\\vmsvc.dll (612 KB, SHA-256 da150313a35b56fd19727bac7a867f2eefb3e7f16ae3f37d267178a07e7d626a) from the data appended to the ZIP.",
            "powershell.exe starts rundll32.exe vmsvc.dll,DllRegisterServer and creates the scheduled task 'HelioMediaSync' (at logon).",
            "rundll32.exe connects to cdn-sync.helioport-media.com (203.0.113.117:443) and POSTs to /api/v2/check every 60 seconds.",
          ],
        },
      },
    ],
    headerSpots: [
      { spot: "h1", header: "From", match: "Brunnmatt Voice <info@alpenrand-immobilien.ch>" },
      { spot: "h2", header: "X-MS-Exchange-Organization-AuthAs", match: "Anonymous" },
      { spot: "h3", header: "Received", match: "mx-out02.helvenmail.ch (192.0.2.21)" },
      { spot: "h4", header: "X-Forefront-Antispam-Report", match: "SFV:NSPM" },
      { spot: "h5", header: "User-Agent", match: "Roundcube Webmail/1.6.9" },
      { spot: "h6", header: "DKIM-Signature", match: "d=alpenrand-immobilien.ch" },
      { spot: "h7", header: "Received", match: "from [203.0.113.104]" },
    ],
    reportedBy: "c.zwyssig@brunnmatt-broker.ch via the Report button in the mail client, Tue 08/12/2026 08:31",
    rawHeaders: `Received: from GV0P278MB0384.CHEP278.PROD.OUTLOOK.COM (::1) by
 ZR0P278MB0712.CHEP278.PROD.OUTLOOK.COM with HTTPS; Tue, 8 Dec 2026 07:12:05
 +0000
Received: from ZR0P278CA0091.CHEP278.PROD.OUTLOOK.COM (2603:10a6:910:22::18)
 by GV0P278MB0384.CHEP278.PROD.OUTLOOK.COM (2603:10a6:710:3e::7) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10412.12; Tue, 8 Dec
 2026 07:12:04 +0000
Received: from ZR1PEPF0000A2C1.CHEP278.PROD.OUTLOOK.COM
 (2603:10a6:910:22:cafe::4d) by ZR0P278CA0091.outlook.office365.com
 (2603:10a6:910:22::18) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10412.12 via Frontend Transport; Tue,
 8 Dec 2026 07:12:04 +0000
Received: from mx-out02.helvenmail.ch (192.0.2.21) by
 ZR1PEPF0000A2C1.mail.protection.outlook.com (10.167.247.20) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.10412.12
 via Frontend Transport; Tue, 8 Dec 2026 07:12:03 +0000
Received: from webmail.helvenmail.ch (webmail.helvenmail.ch [192.0.2.22])
	(Authenticated sender: info@alpenrand-immobilien.ch)
	by mx-out02.helvenmail.ch (Postfix) with ESMTPSA id 4dQ9mT2xKbz1xRq
	for <c.zwyssig@brunnmatt-broker.ch>; Tue,  8 Dec 2026 08:12:01 +0100 (CET)
Received: from [203.0.113.104]
	by webmail.helvenmail.ch with HTTP (HTTP/1.1 POST); Tue, 08 Dec 2026 08:11:58 +0100
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;
	d=alpenrand-immobilien.ch; s=hm2024; t=1796713921;
	bh=/MzYF+gkXUYkDKfRa86PWXXWmhuqn/bJCTedh6nzHD8=;
	h=Date:From:To:Subject:From;
	b=sLDK98C0bCARxk6zAH9jNHakMKoDPOhp5UNpEFe88juyf1c/HFRFmhIjxM3w
	 i/0A1HX7uwOdy4agshS7VrDoMxWE/adTHQ+Uadvq+u8B9COAi+DJ1F2PNb6Q9j5ffZ10kug9
	 PC4vb+9gOcaLoDp/3cibV/1B9c+npiEp0RZFw0sIqacOIayoeRmqa4Qgq7lgqclGJ2Stk0cI
	 JTlgLAtx+35nYa2OrIPQFv7WUB2mcn9Cyt9zaYR6v2futLR629SFVxpVZfBMxetRpjA3ZNN7
	 NIA1xE7hUY6lILy6YNPcYclibN2MFP+vlO5m74bJkRQiPZskHn8Cb4tBe0sZhvIcsg==
From: Brunnmatt Voice <info@alpenrand-immobilien.ch>
To: c.zwyssig@brunnmatt-broker.ch
Subject: Voice message from +44 20 7946 0807 (0:47)
Date: Tue, 08 Dec 2026 08:11:58 +0100
Message-ID: <a81c0f2e9d4b7e3015cf6b2a9e7d4410@alpenrand-immobilien.ch>
X-Sender: info@alpenrand-immobilien.ch
User-Agent: Roundcube Webmail/1.6.9
MIME-Version: 1.0
Content-Type: multipart/mixed;
 boundary="=_9c4e0b7a1f3d52e8c6a0b1d4f7e29a35"
Return-Path: <info@alpenrand-immobilien.ch>
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 07:12:04.2216
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 c2e81f04-7a9b-4d61-1f3a-08dd17b0a6e2
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: 3f8d6e57-9544-4bea-bb32-b2227869faaa:0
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
 CIP:192.0.2.21;CTRY:CH;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mx-out02.helvenmail.ch;PTR:mx-out02.helvenmail.ch;CAT:NONE;SFS:(13230040)(376014)(82310400026)(1800799024);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 07:12:03.9921
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: c2e81f04-7a9b-4d61-1f3a-08dd17b0a6e2
X-MS-Exchange-CrossTenant-Id: 3f8d6e57-9544-4bea-bb32-b2227869faaa
X-MS-Exchange-CrossTenant-AuthSource:
 ZR1PEPF0000A2C1.CHEP278.PROD.OUTLOOK.COM
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: GV0P278MB0384
X-MS-Exchange-Transport-EndToEndLatency: 00:00:04.0632108
X-MS-Exchange-Processed-By-BccFoldering: 15.20.10412.012
X-Microsoft-Antispam-Mailbox-Delivery:
 ucf:0;jmr:0;auth:0;dest:I;ENG:(910001)(944506478)(944626604)(920097)(930097)(3100021)(140003);`,
    gateway: {
      mxHop: "ZR1PEPF0000A2C1.mail.protection.outlook.com",
      stamp: `Authentication-Results: spf=pass (sender IP is 192.0.2.21)
 smtp.mailfrom=alpenrand-immobilien.ch; dkim=pass (signature was verified)
 header.d=alpenrand-immobilien.ch;dmarc=pass action=none
 header.from=alpenrand-immobilien.ch;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of alpenrand-immobilien.ch
 designates 192.0.2.21 as permitted sender) receiver=protection.outlook.com;
 client-ip=192.0.2.21; helo=mx-out02.helvenmail.ch; pr=C`,
    },
  },
  tools: {
    urls: [
      {
        url: PLAY,
        redirects: [
          { url: PLAY, status: 302 },
          { url: "https://www.brunnmatt-broker.ch/", status: 200 },
        ],
        finalUrl: "https://www.brunnmatt-broker.ch/",
        finalTitle: "Brunnmatt Broker | Insurance brokerage for companies",
        httpRequests: [
          { method: "GET", url: PLAY, status: 302, note: "From the sandbox egress (hosting provider ASN). text/html, 0 bytes; Location: https://www.brunnmatt-broker.ch/" },
          { method: "GET", url: "https://www.brunnmatt-broker.ch/", status: 200, note: "text/html, 84 KB, Brunnmatt Broker public website" },
          { method: "GET", url: PLAY, status: 302, note: "Repeated with a residential proxy exit in Switzerland and an Edge user agent: same 302 to https://www.brunnmatt-broker.ch/" },
        ],
        screenshotNote: "The Brunnmatt Broker public homepage on www.brunnmatt-broker.ch. No player, no download, no form. No request went to any other host after the redirect.",
      },
      {
        url: C2,
        finalUrl: C2,
        finalTitle: "404 Not Found",
        httpRequests: [
          { method: "GET", url: C2, status: 404, note: "text/html, 0 bytes, Server: nginx" },
        ],
        screenshotNote:
          "Address taken from the sandbox run of the attachment (it is not in the email body). A GET returns an empty 404 page. In the attachment run, rundll32.exe sends POST requests to it.",
      },
    ],
    domains: [
      {
        domain: "alpenrand-immobilien.ch",
        registered: "2011-05-19",
        registrar: "Helvenmail GmbH",
        registrant: "Not disclosed (.ch registry policy)",
        nameServers: ["ns1.helvenmail.ch", "ns2.helvenmail.ch"],
        mx: ["10 mx-in01.helvenmail.ch", "20 mx-in02.helvenmail.ch"],
        spf: "v=spf1 include:spf.helvenmail.ch -all",
        dmarc: "v=DMARC1; p=none; rua=mailto:dmarc@alpenrand-immobilien.ch",
        dkim: [{ selector: "hm2024", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAkDNBmrJxlFdgrEe/hHrdKaqvAuJ4ftXyEZfAGibgQlNPbL2h9iW0NKxT6hkodA/i39qF6C/yAnLgwlTI6KZh+SsGIFTWqJwwpdZxMt0asieBDAFuTmF2qIbeqj4JpmMohJWeNHvUXqhN5uTneTQgqQxKDHz29y6cqyKBuQ3ZFU66+8dKmI/AMpVfTp2+dQIKlhAJxcp/7AyLjRW6dtIFpnBF7UpSWgrlFSuJbcoigkDNhCk5HJMYwfWKTcT+YVbMY/hczhnNGqOXxIQKbPjl0v0PGADfEYRLbtvr0AKUbXInBvp5jBCRa0ks36JlovIyE1sWHu26jd2xP+SEfGoFEQIDAQAB" }],
        a: ["192.0.2.25"],
        asn: "AS64530 (Helvenmail GmbH, CH)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "suspicious", note: "Abuse reports on 2026-12-08 about outbound mail from this domain" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Real estate"],
        firstSeen: "2011-06-02",
        cert: {
          issuer: "Let's Encrypt YR1",
          subject: "CN=alpenrand-immobilien.ch",
          san: ["alpenrand-immobilien.ch", "www.alpenrand-immobilien.ch"],
          notBefore: "2026-10-21",
          notAfter: "2027-01-19",
          ctFirstSeen: "2026-10-21",
        },
      },
      {
        domain: "brunnmatt-broker.ch",
        registered: "2004-08-23",
        registrar: "SWITCH Foundation (registry)",
        registrant: "Not disclosed (.ch registry policy)",
        nameServers: ["ns1.brunnmatt-broker.ch", "ns2.brunnmatt-broker.ch"],
        mx: ["0 brunnmattbroker-ch.mail.protection.outlook.com"],
        spf: "v=spf1 include:spf.protection.outlook.com -all",
        dmarc: "v=DMARC1; p=reject; sp=reject; pct=100; rua=mailto:dmarc-rua@brunnmatt-broker.ch",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Finance", "Insurance"],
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
          { engine: "Arclight", verdict: "malicious", note: "Receives periodic POST requests from DLLs run in sandboxes; first seen 2026-11-30" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "suspicious", note: "Connections every 60 s from several customer networks since 2026-12-01" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
        categories: ["Newly registered domain"],
        firstSeen: "2026-11-30",
        cert: {
          issuer: "Let's Encrypt YR2",
          subject: "CN=cdn-sync.helioport-media.com",
          san: ["cdn-sync.helioport-media.com", "media.helioport-media.com"],
          notBefore: "2026-11-30",
          notAfter: "2027-02-28",
          ctFirstSeen: "2026-11-30",
        },
      },
      {
        domain: "spf.helvenmail.ch",
        spf: "v=spf1 ip4:192.0.2.16/29 ip4:192.0.2.24/30 -all",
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
        domain: "voxpath-relay.com",
        registered: "2026-12-06",
        registrar: "NameSilo, LLC",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.dnsowl.com", "ns2.dnsowl.com", "ns3.dnsowl.com"],
        a: ["203.0.113.119"],
        asn: "AS64532 (Kaskad Hosting Ltd, BG)",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "clean", note: "Crawled 2026-12-08: redirects to www.brunnmatt-broker.ch" },
        ],
        categories: ["Newly registered domain"],
        firstSeen: "2026-12-07",
        cert: {
          issuer: "Let's Encrypt YE1",
          subject: "CN=msg.voxpath-relay.com",
          san: ["msg.voxpath-relay.com"],
          notBefore: "2026-12-06",
          notAfter: "2027-03-06",
          ctFirstSeen: "2026-12-06",
        },
      },
    ],
    ips: [
      {
        ip: "192.0.2.21",
        asn: "AS64530 (Helvenmail GmbH)",
        country: "Switzerland",
        rdns: "mx-out02.helvenmail.ch",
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
        asn: "AS64548 (Nordlicht Cloud B.V.)",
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
        ip: "203.0.113.119",
        asn: "AS64532 (Kaskad Hosting Ltd)",
        country: "Bulgaria",
        reputation: [
          { engine: "Arclight", verdict: "unrated" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "unrated" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
      {
        ip: "203.0.113.117",
        asn: "AS64532 (Kaskad Hosting Ltd)",
        country: "Bulgaria",
        reputation: [
          { engine: "Arclight", verdict: "malicious", note: "Hosts cdn-sync.helioport-media.com and media.helioport-media.com" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "suspicious" },
          { engine: "Kestrel", verdict: "unrated" },
          { engine: "Bastion", verdict: "unrated" },
        ],
      },
    ],
    proxyTz: "CET (UTC+1)",
    proxyLogs: [
      { spot: "e1", time: "2026-12-08 08:19:37", user: "c.zwyssig", host: "WKS-BB-033", method: "GET", url: PLAY, status: 302, bytes: 418, action: "allowed", userAgent: EDGE_UA, category: "Newly Registered Domains" },
      { spot: "e2", time: "2026-12-08 08:19:38", user: "c.zwyssig", host: "WKS-BB-033", method: "GET", url: "https://media.helioport-media.com/vm/0812/play.html?mb=4127", status: 200, bytes: 1482915, action: "allowed", userAgent: EDGE_UA, category: "Newly Registered Domains" },
      { time: "2026-12-08 08:19:39", user: "c.zwyssig", host: "WKS-BB-033", method: "GET", url: "https://media.helioport-media.com/vm/0812/player.css", status: 200, bytes: 3120, action: "allowed", userAgent: EDGE_UA, category: "Newly Registered Domains" },
      { time: "2026-12-08 08:21:12", user: "c.zwyssig", host: "WKS-BB-033", method: "GET", url: "https://teams.microsoft.com/v2/", status: 200, bytes: 48211, action: "allowed", userAgent: EDGE_UA, category: "Web Conferencing" },
      { spot: "e3", time: "2026-12-08 08:24:06", user: "c.zwyssig", host: "WKS-BB-033", method: "POST", url: C2, status: 200, bytes: 391, action: "allowed", userAgent: DLL_UA, category: "Newly Registered Domains" },
      { time: "2026-12-08 08:25:06", user: "c.zwyssig", host: "WKS-BB-033", method: "POST", url: C2, status: 200, bytes: 388, action: "allowed", userAgent: DLL_UA, category: "Newly Registered Domains" },
      { time: "2026-12-08 08:26:07", user: "c.zwyssig", host: "WKS-BB-033", method: "POST", url: C2, status: 200, bytes: 391, action: "allowed", userAgent: DLL_UA, category: "Newly Registered Domains" },
      { time: "2026-12-08 08:27:06", user: "c.zwyssig", host: "WKS-BB-033", method: "POST", url: C2, status: 200, bytes: 2604, action: "allowed", userAgent: DLL_UA, category: "Newly Registered Domains" },
    ],
    messageTrace: { recipients: 9, delivered: 9, clicked: 1 },
    mailboxSearch: {
      tz: "CET (UTC+1)",
      rows: [
        { spot: "e4", time: "2026-12-08 08:12:03", recipient: "c.zwyssig@brunnmatt-broker.ch", sender: "info@alpenrand-immobilien.ch", subject: "Voice message from +44 20 7946 0807 (0:47)", status: "Delivered (Inbox)", messageId: "<a81c0f2e9d4b7e3015cf6b2a9e7d4410@alpenrand-immobilien.ch>" },
        { time: "2026-12-08 08:12:03", recipient: "compliance@brunnmatt-broker.ch", sender: "info@alpenrand-immobilien.ch", subject: "Voice message from +44 20 7946 0807 (0:47)", status: "Delivered (Inbox)", messageId: "<36b3216fdaeeb975729fae923d5a4fd1@alpenrand-immobilien.ch>" },
        { time: "2026-12-08 08:12:04", recipient: "r.lauber@brunnmatt-broker.ch", sender: "info@alpenrand-immobilien.ch", subject: "Voice message from +44 20 7946 0807 (0:47)", status: "Delivered (Inbox)", messageId: "<2aabfe228f219e9cb0eb53f16947ccf2@alpenrand-immobilien.ch>" },
        { time: "2026-12-08 08:12:04", recipient: "p.egli@brunnmatt-broker.ch", sender: "info@alpenrand-immobilien.ch", subject: "Voice message from +44 20 7946 0807 (0:47)", status: "Delivered (Inbox)", messageId: "<5ec84d8dbc74254770f58904dba41ecc@alpenrand-immobilien.ch>" },
        { time: "2026-12-08 08:12:04", recipient: "d.frei@brunnmatt-broker.ch", sender: "info@alpenrand-immobilien.ch", subject: "Voice message from +44 20 7946 0807 (0:47)", status: "Delivered (Inbox)", messageId: "<cc3fc1626e53a13043b026c48bbf33fe@alpenrand-immobilien.ch>" },
        { time: "2026-12-08 08:12:05", recipient: "risk@brunnmatt-broker.ch", sender: "info@alpenrand-immobilien.ch", subject: "Voice message from +44 20 7946 0807 (0:47)", status: "Delivered (Inbox)", messageId: "<ff9243a8f506b40928b5b7a767c76fb0@alpenrand-immobilien.ch>" },
        { time: "2026-12-08 08:12:05", recipient: "a.bachmann@brunnmatt-broker.ch", sender: "info@alpenrand-immobilien.ch", subject: "Voice message from +44 20 7946 0807 (0:47)", status: "Delivered (Inbox)", messageId: "<08f86bebb2737f6a6f0fb23c6f5da2ce@alpenrand-immobilien.ch>" },
        { time: "2026-12-08 08:12:06", recipient: "n.kaelin@brunnmatt-broker.ch", sender: "info@alpenrand-immobilien.ch", subject: "Voice message from +44 20 7946 0807 (0:47)", status: "Delivered (Inbox)", messageId: "<c255404e4fb440034d6608697a8d41be@alpenrand-immobilien.ch>" },
        { time: "2026-12-08 08:12:06", recipient: "j.schnyder@brunnmatt-broker.ch", sender: "info@alpenrand-immobilien.ch", subject: "Voice message from +44 20 7946 0807 (0:47)", status: "Delivered (Inbox)", messageId: "<d440e50454f31af3176813e02ea68ef7@alpenrand-immobilien.ch>" },
      ],
    },
    endpointEvents: {
      source: "EDR device timeline",
      tz: "CET (UTC+1)",
      rows: [
        { spot: "e5", time: "2026-12-08 08:19:40", host: "WKS-BB-033", user: "c.zwyssig", kind: "file", action: "FileCreated", process: "msedge.exe", path: "C:\\Users\\c.zwyssig\\Downloads\\VM_0812.zip", sha256: "ee232de5f9c96c1c28bbca3a0062a1380fe9d22ee712b988f03d218a530a8dd7" },
        { spot: "e6", time: "2026-12-08 08:23:51", host: "WKS-BB-033", user: "c.zwyssig", kind: "process", action: "ProcessCreated", process: "powershell.exe", parent: "explorer.exe", commandLine: "powershell.exe -w hidden -ep bypass -c \"$z=gci $env:USERPROFILE\\Downloads\\VM_0812*.zip|sort LastWriteTime|select -l 1;...\"" },
        { spot: "e7", time: "2026-12-08 08:23:53", host: "WKS-BB-033", user: "c.zwyssig", kind: "file", action: "FileCreated", process: "powershell.exe", path: "C:\\Users\\c.zwyssig\\AppData\\Roaming\\Helio\\vmsvc.dll", sha256: "da150313a35b56fd19727bac7a867f2eefb3e7f16ae3f37d267178a07e7d626a" },
        { time: "2026-12-08 08:23:54", host: "WKS-BB-033", user: "c.zwyssig", kind: "process", action: "ProcessCreated", process: "rundll32.exe", parent: "powershell.exe", commandLine: "rundll32.exe C:\\Users\\c.zwyssig\\AppData\\Roaming\\Helio\\vmsvc.dll,DllRegisterServer" },
        { time: "2026-12-08 08:23:55", host: "WKS-BB-033", user: "SYSTEM", kind: "file", action: "FileCreated", process: "svchost.exe", path: "C:\\Windows\\System32\\Tasks\\HelioMediaSync" },
        { spot: "e8", time: "2026-12-08 08:24:06", host: "WKS-BB-033", user: "c.zwyssig", kind: "network", action: "ConnectionSuccess", process: "rundll32.exe", remote: "203.0.113.117:443 (cdn-sync.helioport-media.com)" },
      ],
    },
  },
};
