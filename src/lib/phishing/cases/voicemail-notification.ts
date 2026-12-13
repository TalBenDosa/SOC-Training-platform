import type { PhishCase } from "../types";

const C2 = "https://cdn-sync.helioport-media.com/api/v2/check";
const PLAY = "https://msg.voxpath-relay.com/l/7Qk2Z?r=Yy56d3lzc2lnQGJydW5ubWF0dC1icm9rZXIuY2g";
const PLAY_RL = "https://msg.voxpath-relay.com/l/7Qk2Z?r=ci5sYXViZXJAYnJ1bm5tYXR0LWJyb2tlci5jaA";
const IOS_UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148";
const PLAY_PAGE = "https://media.helioport-media.com/vm/0812/play.html?mb=4127";
const EDGE_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0";
const DLL_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; Trident/7.0; rv:11.0) like Gecko";
const LURE_SUBJECT = "Voice message from +44 20 7946 0807 (0:47)";
const OUTLOOK_UA = "Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.20628; Pro)";
const REPLAY_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const S_CZ = "7d3f9a21-c84e-4b16-95a0-e2b61f0c4d87";
const CZ_OFFICE = { clientIp: "192.0.2.29", asn: "AS64533 (Rigiwell Fiber AG)", location: "Lucerne, CH" };
const CZ_REPLAY = { clientIp: "203.0.113.117", asn: "AS64532 (Kaskad Hosting Ltd)", location: "Sofia, BG" };
const CZ_DEVICE_ID = "fce409d1-9c76-4794-ba3c-3b3824af1dce";
const CZ_DEVICE = `Device: WKS-BB-033 (Microsoft Entra joined, compliant), device ID ${CZ_DEVICE_ID}`;

/** A genuine voicemail notice from the organisation's cloud telephony provider (Rufvera). */
/** "Mon, 16 Nov 2026" -> "16 Nov 2026" as Exchange writes it in the X-MS-Exchange time headers. */
const exo = (day: string) => day.replace(/^\w+, (\d) /, "0$1 ").replace(/^\w+, /, "");
function notice(o: { id: string; nmid: string; date: string; utc: string; utcDay: string; cet: string; t: number; qid: string; ca: string; caIp: string; msgId: string; subject: string; bh: string; b: string[]; caller: string; received: string; duration: string; file: string; size: string; link: string }) {
  return {
    id: o.id,
    from: "Brunnmatt Voice <voicemail@rufvera.ch>",
    to: "c.zwyssig@brunnmatt-broker.ch",
    date: o.date,
    subject: o.subject,
    rawHeaders: `Received: from GV0P278MB0384.CHEP278.PROD.OUTLOOK.COM (::1) by
 ZR0P278MB0712.CHEP278.PROD.OUTLOOK.COM with HTTPS; ${o.utcDay} ${o.utc}
 +0000
Received: from ${o.ca}.CHEP278.PROD.OUTLOOK.COM (${o.caIp})
 by GV0P278MB0384.CHEP278.PROD.OUTLOOK.COM (2603:10a6:710:3e::7) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10412.12; ${o.utcDay}
 ${o.utc} +0000
Received: from ZR1PEPF0000A2C1.CHEP278.PROD.OUTLOOK.COM
 (2603:10a6:910:22:cafe::4d) by ${o.ca}.outlook.office365.com
 (${o.caIp}) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10412.12 via Frontend Transport;
 ${o.utcDay} ${o.utc} +0000
Authentication-Results: spf=pass (sender IP is 198.51.100.224)
 smtp.mailfrom=rufvera.ch; dkim=pass (signature was verified)
 header.d=rufvera.ch;dmarc=pass action=none header.from=rufvera.ch;compauth=pass
 reason=100
Received-SPF: Pass (protection.outlook.com: domain of rufvera.ch designates
 198.51.100.224 as permitted sender) receiver=protection.outlook.com;
 client-ip=198.51.100.224; helo=mta1.rufvera.ch; pr=C
Received: from mta1.rufvera.ch (198.51.100.224) by
 ZR1PEPF0000A2C1.mail.protection.outlook.com (10.167.247.20) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.10412.12
 via Frontend Transport; ${o.utcDay} ${o.utc} +0000
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=rufvera.ch; s=rv2026;
	t=${o.t}; h=From:To:Subject:Date:Message-ID:MIME-Version:Content-Type;
	bh=${o.bh};
	b=${o.b.join("\n\t ")}
Received: from vmnotify-02.int.rufvera.ch (vmnotify-02.int.rufvera.ch [10.40.8.22])
	by mta1.rufvera.ch (Postfix) with ESMTP id ${o.qid}
	for <c.zwyssig@brunnmatt-broker.ch>; ${o.cet} +0100 (CET)
From: Brunnmatt Voice <voicemail@rufvera.ch>
To: c.zwyssig@brunnmatt-broker.ch
Subject: ${o.subject}
Date: ${o.date}
Message-ID: ${o.msgId}
X-Mailer: Rufvera Voice Notify 4.2
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="rvn-${o.msgId.slice(-20, -12)}-mixed"
Return-Path: <bounce-vm@rufvera.ch>
X-MS-Exchange-Organization-ExpirationStartTime: ${exo(o.utcDay)} ${o.utc}.${5000 + (o.t % 4999)}
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 ${o.nmid}
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: 3f8d6e57-9544-4bea-bb32-b2227869faaa:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 ZR1PEPF0000A2C1:EE_|GV0P278MB0384:EE_|ZR0P278MB0712:EE_
X-MS-Exchange-Organization-AuthSource:
 ZR1PEPF0000A2C1.CHEP278.PROD.OUTLOOK.COM
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: ${o.nmid}
X-MS-Exchange-AtpMessageProperties: SA|SL
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|376014|82310400026;
X-Forefront-Antispam-Report:
 CIP:198.51.100.224;CTRY:CH;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mta1.rufvera.ch;PTR:mta1.rufvera.ch;CAT:NONE;SFS:(13230040)(376014)(82310400026);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: ${exo(o.utcDay)} ${o.utc}.${1000 + (o.t % 3989)}
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: ${o.nmid}
X-MS-Exchange-CrossTenant-Id: 3f8d6e57-9544-4bea-bb32-b2227869faaa
X-MS-Exchange-CrossTenant-AuthSource:
 ZR1PEPF0000A2C1.CHEP278.PROD.OUTLOOK.COM
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: GV0P278MB0384
X-MS-Exchange-Processed-By-BccFoldering: 15.20.10412.012
X-Microsoft-Antispam-Mailbox-Delivery:
 ucf:0;jmr:0;auth:0;dest:I;ENG:(910001)(944506478)(944626604)(920097)(930097)(3100021)(140003);`,
    body:
      `You have a new voice message\n\nCaller: ${o.caller}\nReceived: ${o.received}\nDuration: ${o.duration}\nMailbox: Corina Zwyssig (ext. 4127)\n\n` +
      `The recording is attached to this notification. Press Play to listen to the message in your browser.\n[Play message] ${o.link}\n\n` +
      "Voice messages are kept for 30 days and then deleted automatically.\n\nBrunnmatt Broker AG | Unified Communications | Lucerne\nThis notification was generated automatically. Please do not reply.\n\n" +
      `Attachment: ${o.file} (${o.size})`,
  };
}

export const case_: PhishCase = {
  id: "voicemail-notification",
  title: "Voice message notification",
  channel: "email",
  level: "expert",
  org: { name: "Brunnmatt Broker", sector: "Insurance broker", country: "Switzerland", size: "about 260 staff", mailPlatform: "Exchange Online (Switzerland region); cloud telephony from an outside provider", domain: "brunnmatt-broker.ch" },
  brief:
    "c.zwyssig (Compliance Officer) reported a voice message notification at 08:31. She pressed Play and asks whether the notice is real. " +
    "Her workstation is WKS-BB-033. Attached: the web proxy log for the morning (her traffic, and every request from any company device to the message's link), the EDR timeline of the workstation and her Entra sign-in log. Work the report and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Brunnmatt Voice",
    fromAddress: "info@felsrain.ch",
    fromSpot: "s1",
    to: "c.zwyssig@brunnmatt-broker.ch",
    date: "Tue 08/12/2026 08:12",
    dateSpot: "s3",
    subject: LURE_SUBJECT,
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "EXTERNAL: This message comes from outside Brunnmatt Broker. Do not click links or open attachments unless you recognise the sender and know the content is safe." },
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
        { t: "spot", spot: "s12", text: "Press Play to listen to the message in your browser." },
      ] },
      { t: "button", spot: "s16", text: "Play message", href: PLAY, color: "#0e5a4f" },
      { t: "p", inl: [{ t: "spot", spot: "s13", text: "Voice messages are kept for 30 days and then deleted automatically." }] },
      { t: "hr" },
      { t: "small", inl: [{ t: "spot", spot: "s14", text: "Brunnmatt Broker AG | Unified Communications | Lucerne" }] },
      { t: "small", inl: [{ t: "spot", spot: "s15", text: "This notification was generated automatically. Please do not reply." }] },
    ],
    headerSpots: [
      { spot: "h10", header: "Authentication-Results", match: "spf=pass (sender IP is 192.0.2.21)" },
      { spot: "h1", header: "From", match: "Brunnmatt Voice <info@felsrain.ch>" },
      { spot: "h2", header: "X-MS-Exchange-Organization-AuthAs", match: "Anonymous" },
      { spot: "h3", header: "Received", match: "mx-out02.helvenmail.ch (192.0.2.21)" },
      { spot: "h4", header: "X-Forefront-Antispam-Report", match: "SFV:NSPM" },
      { spot: "h5", header: "User-Agent", match: "Roundcube Webmail/1.6.9" },
      { spot: "h6", header: "DKIM-Signature", match: "d=felsrain.ch" },
      { spot: "h7", header: "Received", match: "from [203.0.113.104]" },
      { spot: "h8", header: "Message-ID", match: "a81c0f2e9d4b7e3015cf6b2a9e7d4410@felsrain.ch" },
      { spot: "h9", header: "Received", match: "webmail.helvenmail.ch (webmail.helvenmail.ch [192.0.2.22])" },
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
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;
	d=felsrain.ch; s=hm2024; t=1796713921;
	bh=/MzYF+gkXUYkDKfRa86PWXXWmhuqn/bJCTedh6nzHD8=;
	h=Date:From:To:Subject:From;
	b=sLDK98C0bCARxk6zAH9jNHakMKoDPOhp5UNpEFe88juyf1c/HFRFmhIjxM3w
	 i/0A1HX7uwOdy4agshS7VrDoMxWE/adTHQ+Uadvq+u8B9COAi+DJ1F2PNb6Q9j5ffZ10kug9
	 PC4vb+9gOcaLoDp/3cibV/1B9c+npiEp0RZFw0sIqacOIayoeRmqa4Qgq7lgqclGJ2Stk0cI
	 JTlgLAtx+35nYa2OrIPQFv7WUB2mcn9Cyt9zaYR6v2futLR629SFVxpVZfBMxetRpjA3ZNN7
	 NIA1xE7hUY6lILy6YNPcYclibN2MFP+vlO5m74bJkRQiPZskHn8Cb4tBe0sZhvIcsg==
Received: from webmail.helvenmail.ch (webmail.helvenmail.ch [192.0.2.22])
	(Authenticated sender: info@felsrain.ch)
	by mx-out02.helvenmail.ch (Postfix) with ESMTPSA id 4jk9Bn573nz1xRq
	for <c.zwyssig@brunnmatt-broker.ch>; Tue,  8 Dec 2026 08:12:01 +0100 (CET)
Received: from [203.0.113.104]
	by webmail.helvenmail.ch with HTTP (HTTP/1.1 POST); Tue, 08 Dec 2026 08:11:58 +0100
From: Brunnmatt Voice <info@felsrain.ch>
To: c.zwyssig@brunnmatt-broker.ch
Subject: ${LURE_SUBJECT}
Date: Tue, 08 Dec 2026 08:11:58 +0100
Message-ID: <a81c0f2e9d4b7e3015cf6b2a9e7d4410@felsrain.ch>
X-Sender: info@felsrain.ch
User-Agent: Roundcube Webmail/1.6.9
MIME-Version: 1.0
Content-Type: multipart/alternative;
 boundary="=_9c4e0b7a1f3d52e8c6a0b1d4f7e29a35"
Return-Path: <info@felsrain.ch>
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 07:12:04.2216
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 c2e81f04-7a9b-4d61-1f3a-08df54fa8f24
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: 3f8d6e57-9544-4bea-bb32-b2227869faaa:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 ZR1PEPF0000A2C1:EE_|GV0P278MB0384:EE_|ZR0P278MB0712:EE_
X-MS-Exchange-Organization-AuthSource:
 ZR1PEPF0000A2C1.CHEP278.PROD.OUTLOOK.COM
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: c2e81f04-7a9b-4d61-1f3a-08df54fa8f24
X-MS-Exchange-AtpMessageProperties: SA|SL
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|376014|82310400026|1800799024;
X-Forefront-Antispam-Report:
 CIP:192.0.2.21;CTRY:CH;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mx-out02.helvenmail.ch;PTR:mx-out02.helvenmail.ch;CAT:NONE;SFS:(13230040)(376014)(82310400026)(1800799024);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 07:12:03.9921
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: c2e81f04-7a9b-4d61-1f3a-08df54fa8f24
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
 smtp.mailfrom=felsrain.ch; dkim=pass (signature was verified)
 header.d=felsrain.ch;dmarc=pass action=none
 header.from=felsrain.ch;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of felsrain.ch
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
          { method: "GET", url: PLAY, status: 302, note: "Repeated from the sandbox's residential egress in Switzerland and an Edge user agent: same 302 to https://www.brunnmatt-broker.ch/" },
        ],
        screenshotNote: "The Brunnmatt Broker public homepage on www.brunnmatt-broker.ch. Media players: 0. Files downloaded: 0. Forms: 0. Hosts requested after the redirect: www.brunnmatt-broker.ch only.",
      },
      {
        url: PLAY_PAGE,
        finalUrl: PLAY_PAGE,
        finalTitle: "Voice message",
        httpRequests: [
          { method: "GET", url: PLAY_PAGE, status: 200, note: "Address taken from the proxy log. From the sandbox's residential egress in Switzerland with an Edge user agent: text/html, 1,482,915 bytes" },
          { method: "GET", url: "https://media.helioport-media.com/vm/0812/player.css", status: 200, note: "text/css, 3,120 bytes" },
        ],
        screenshotNote:
          "A grey audio player with the text 'Loading message...' and a play button that does nothing. Network requests after the page loaded: 0. " +
          "Page source: one <script> block of 1,481,206 characters. It decodes a 1.38 MB base64 string with atob() into a Uint8Array, wraps it in a Blob of type application/zip, creates an <a download=\"VM_0812.zip\"> element, points it at URL.createObjectURL(blob) and clicks it. " +
          "File the browser saved: VM_0812.zip, 1.03 MB, SHA-256 ee232de5f9c96c1c28bbca3a0062a1380fe9d22ee712b988f03d218a530a8dd7, one entry VM_0812_play.lnk (2 KB, SHA-256 fdbbed6d9322a6d31c564b705bb2c0c30339de93a2eba9f98a481953ece1ae54), and 1,029,884 bytes of data after the end-of-central-directory record. " +
          "LNK target: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -w hidden -ep bypass -c (reads the newest VM_0812*.zip in Downloads, XOR-decodes the appended data, writes %APPDATA%\\Helio\\vmsvc.dll and runs rundll32 on it); show command minimised; IconLocation %SystemRoot%\\System32\\imageres.dll,125. " +
          "Hash lookup (ZIP): Arclight detected, Kestrel suspicious; Vigilo, Northwatch, Bastion unknown.",
      },
      {
        url: C2,
        finalUrl: C2,
        finalTitle: "404 Not Found",
        httpRequests: [
          { method: "GET", url: C2, status: 404, note: "text/html, 0 bytes, Server: nginx" },
        ],
        screenshotNote:
          "Address taken from the proxy log (it is not in the email body). A GET returns an empty 404 page.",
      },
    ],
    domains: [
      {
        domain: "felsrain.ch",
        registered: "2009-04-14",
        registrar: "Helvenmail GmbH",
        registrant: "Not disclosed (.ch registry policy)",
        nameServers: ["ns1.helvenmail.ch", "ns2.helvenmail.ch"],
        mx: ["10 mx-in01.helvenmail.ch", "20 mx-in02.helvenmail.ch"],
        spf: "v=spf1 include:spf.helvenmail.ch -all",
        dmarc: "v=DMARC1; p=none; rua=mailto:dmarc@felsrain.ch",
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
        firstSeen: "2009-05-02",
        cert: {
          issuer: "Let's Encrypt YR1",
          subject: "CN=felsrain.ch",
          san: ["felsrain.ch", "www.felsrain.ch"],
          notBefore: "2026-10-21",
          notAfter: "2027-01-19",
          ctFirstSeen: "2026-10-21",
        },
      },
      {
        domain: "rufvera.ch",
        registered: "2012-03-08",
        registrar: "Hostpoint AG",
        registrant: "Not disclosed (.ch registry policy)",
        nameServers: ["ns1.rufvera.ch", "ns2.rufvera.ch"],
        mx: ["10 mx1.rufvera.ch"],
        spf: "v=spf1 ip4:198.51.100.224/31 -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@rufvera.ch",
        dkim: [{ selector: "rv2026", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA00c6ZUWTYUWECxYvy8vhfOAlGfiSw8hB/Ts9yLgeW1zfmlV/CXcWlQYtHDiaXBVZfYuAswFPUStC8d8KztamiBz3zfLrxEItDnHo/J/crZf+Foj6GnKC27rZ+HAeOHqIMbEMqGuFN1tdVI8dyax42MyVFpZCr3Sefbp0uK7TD9Z0GbWzoU8qKyU18YEEiRJ7POT8VdLRXVuD3Z2EwKKvclX/oKM/mnbkHEwBYa11SiDgpKtRjrt03ueytwmoQhXQUcva+MQml10hredU7ILRW3R6vr6Ebx3CG3EJHdQBE/VJQeLLDkhz8PphN73GmRL7TZcVWd7/w91KHRe3pIIgfwIDAQAB" }],
        a: ["198.51.100.226"],
        asn: "AS64669 (Rufvera AG, CH)",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
        categories: ["Telecommunications", "Business software"],
        firstSeen: "2012-04-01",
      },
      {
        domain: "brunnmatt-broker.ch",
        registered: "2004-08-23",
        registrar: "Hostpoint AG",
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
          { engine: "Arclight", verdict: "malicious", note: "Communicating files: 3 (Win64 DLL), each POSTing to /api/v2/check; first seen 2026-11-30" },
          { engine: "Vigilo", verdict: "unrated" },
          { engine: "Northwatch", verdict: "suspicious", note: "Passive DNS: first resolution 2026-12-01, one A record (203.0.113.117)" },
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
        ip: "198.51.100.224",
        asn: "AS64669 (Rufvera AG)",
        country: "Switzerland",
        rdns: "mta1.rufvera.ch",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean", note: "Outbound notification relay of a cloud telephony provider" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
      {
        ip: "192.0.2.29",
        asn: "AS64533 (Rigiwell Fiber AG)",
        country: "Switzerland",
        rdns: "gw.brunnmatt-broker.ch",
        reputation: [
          { engine: "Arclight", verdict: "clean" },
          { engine: "Vigilo", verdict: "clean" },
          { engine: "Northwatch", verdict: "clean" },
          { engine: "Kestrel", verdict: "clean" },
          { engine: "Bastion", verdict: "clean" },
        ],
      },
      {
        ip: "203.0.113.104",
        asn: "AS64548 (Nordlicht Cloud B.V.)",
        country: "Netherlands",
        reputation: [
          { engine: "Arclight", verdict: "suspicious", note: "Hosting range; in abuse reports since 2026-12-01" },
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
      { spot: "e1", time: "2026-12-08 08:19:37", user: "c.zwyssig", host: "WKS-BB-033", method: "GET", url: PLAY, status: 302, bytes: 418, location: "https://media.helioport-media.com/vm/0812/play.html?mb=4127", action: "allowed", userAgent: EDGE_UA, category: "Newly Registered Domains" },
      { spot: "e2", time: "2026-12-08 08:19:38", user: "c.zwyssig", host: "WKS-BB-033", method: "GET", url: "https://media.helioport-media.com/vm/0812/play.html?mb=4127", status: 200, bytes: 1482915, action: "allowed", userAgent: EDGE_UA, category: "Newly Registered Domains" },
      { spot: "e9", time: "2026-12-08 08:19:39", user: "c.zwyssig", host: "WKS-BB-033", method: "GET", url: "https://media.helioport-media.com/vm/0812/player.css", status: 200, bytes: 3120, action: "allowed", userAgent: EDGE_UA, category: "Newly Registered Domains" },
      { spot: "e10", time: "2026-12-08 08:21:12", user: "c.zwyssig", host: "WKS-BB-033", method: "GET", url: "https://teams.microsoft.com/v2/", status: 200, bytes: 48211, action: "allowed", userAgent: EDGE_UA, category: "Web Conferencing" },
      { spot: "e37", time: "2026-12-08 08:22:47", user: "r.lauber", host: "IPH-BB-0310", method: "GET", url: PLAY_RL, status: 302, bytes: 0, location: "https://www.brunnmatt-broker.ch/", action: "allowed", userAgent: IOS_UA, category: "Newly Registered Domains" },
      { spot: "e38", time: "2026-12-08 08:22:48", user: "r.lauber", host: "IPH-BB-0310", method: "GET", url: "https://www.brunnmatt-broker.ch/", status: 200, bytes: 86114, action: "allowed", userAgent: IOS_UA, category: "Business and Economy" },
      { spot: "e3", time: "2026-12-08 08:24:06", user: "c.zwyssig", host: "WKS-BB-033", method: "POST", url: C2, status: 200, bytes: 391, requestBytes: 1184, action: "allowed", userAgent: DLL_UA, category: "Newly Registered Domains" },
      { spot: "e11", time: "2026-12-08 08:25:06", user: "c.zwyssig", host: "WKS-BB-033", method: "POST", url: C2, status: 200, bytes: 388, requestBytes: 236, action: "allowed", userAgent: DLL_UA, category: "Newly Registered Domains" },
      { spot: "e12", time: "2026-12-08 08:26:07", user: "c.zwyssig", host: "WKS-BB-033", method: "POST", url: C2, status: 200, bytes: 391, requestBytes: 236, action: "allowed", userAgent: DLL_UA, category: "Newly Registered Domains" },
      { spot: "e13", time: "2026-12-08 08:27:06", user: "c.zwyssig", host: "WKS-BB-033", method: "POST", url: C2, status: 200, bytes: 2604, requestBytes: 236, action: "allowed", userAgent: DLL_UA, category: "Newly Registered Domains" },
      { spot: "e27", time: "2026-12-08 08:28:06", user: "c.zwyssig", host: "WKS-BB-033", method: "POST", url: C2, status: 200, bytes: 388, requestBytes: 3418, action: "allowed", userAgent: DLL_UA, category: "Newly Registered Domains" },
      { spot: "e28", time: "2026-12-08 08:29:06", user: "c.zwyssig", host: "WKS-BB-033", method: "POST", url: C2, status: 200, bytes: 391, requestBytes: 236, action: "allowed", userAgent: DLL_UA, category: "Newly Registered Domains" },
      { spot: "e29", time: "2026-12-08 08:30:07", user: "c.zwyssig", host: "WKS-BB-033", method: "POST", url: C2, status: 200, bytes: 388, requestBytes: 236, action: "allowed", userAgent: DLL_UA, category: "Newly Registered Domains" },
    ],
    messageTrace: { recipients: 9, delivered: 9, clicked: 2 },
    mailboxSearch: {
      tz: "CET (UTC+1)",
      rows: [
        { spot: "e4", time: "2026-12-08 08:12:03", recipient: "c.zwyssig@brunnmatt-broker.ch", sender: "info@felsrain.ch", subject: LURE_SUBJECT, status: "Delivered (Inbox)", messageId: "<a81c0f2e9d4b7e3015cf6b2a9e7d4410@felsrain.ch>" },
        { spot: "e16", time: "2026-12-08 08:12:03", recipient: "compliance@brunnmatt-broker.ch", sender: "info@felsrain.ch", subject: LURE_SUBJECT, status: "Delivered (Inbox)", messageId: "<36b3216fdaeeb975729fae923d5a4fd1@felsrain.ch>" },
        { spot: "e17", time: "2026-12-08 08:12:04", recipient: "r.lauber@brunnmatt-broker.ch", sender: "info@felsrain.ch", subject: LURE_SUBJECT, status: "Delivered (Inbox)", messageId: "<2aabfe228f219e9cb0eb53f16947ccf2@felsrain.ch>" },
        { spot: "e18", time: "2026-12-08 08:12:04", recipient: "p.egli@brunnmatt-broker.ch", sender: "info@felsrain.ch", subject: LURE_SUBJECT, status: "Delivered (Inbox)", messageId: "<5ec84d8dbc74254770f58904dba41ecc@felsrain.ch>" },
        { spot: "e19", time: "2026-12-08 08:12:04", recipient: "d.frei@brunnmatt-broker.ch", sender: "info@felsrain.ch", subject: LURE_SUBJECT, status: "Delivered (Inbox)", messageId: "<cc3fc1626e53a13043b026c48bbf33fe@felsrain.ch>" },
        { spot: "e20", time: "2026-12-08 08:12:05", recipient: "risk@brunnmatt-broker.ch", sender: "info@felsrain.ch", subject: LURE_SUBJECT, status: "Delivered (Inbox)", messageId: "<ff9243a8f506b40928b5b7a767c76fb0@felsrain.ch>" },
        { spot: "e21", time: "2026-12-08 08:12:05", recipient: "a.bachmann@brunnmatt-broker.ch", sender: "info@felsrain.ch", subject: LURE_SUBJECT, status: "Delivered (Inbox)", messageId: "<08f86bebb2737f6a6f0fb23c6f5da2ce@felsrain.ch>" },
        { spot: "e22", time: "2026-12-08 08:12:06", recipient: "n.kaelin@brunnmatt-broker.ch", sender: "info@felsrain.ch", subject: LURE_SUBJECT, status: "Delivered (Inbox)", messageId: "<c255404e4fb440034d6608697a8d41be@felsrain.ch>" },
        { spot: "e23", time: "2026-12-08 08:12:06", recipient: "j.schnyder@brunnmatt-broker.ch", sender: "info@felsrain.ch", subject: LURE_SUBJECT, status: "Delivered (Inbox)", messageId: "<d440e50454f31af3176813e02ea68ef7@felsrain.ch>" },
        { spot: "e39", time: "2026-12-08 07:46:12", recipient: "s.ammann@brunnmatt-broker.ch", sender: "voicemail@rufvera.ch", subject: "Voice message from ext. 4219 (0:21)", status: "Delivered (Inbox)", messageId: "<vm.20261208064609.4388.9c1e57d2@rufvera.ch>" },
        { spot: "e24", time: "2026-12-02 16:03:30", recipient: "c.zwyssig@brunnmatt-broker.ch", sender: "voicemail@rufvera.ch", subject: "Voice message from +44 20 7946 0233 (1:14)", status: "Delivered (Inbox)", messageId: "<vm.20261202150326.4127.052387c6@rufvera.ch>", open: "m3" },
        { spot: "e25", time: "2026-11-24 08:15:48", recipient: "c.zwyssig@brunnmatt-broker.ch", sender: "voicemail@rufvera.ch", subject: "Voice message from ext. 4310 (0:32)", status: "Delivered (Inbox)", messageId: "<vm.20261124071544.4127.4ef9faa1@rufvera.ch>", open: "m2" },
        { spot: "e26", time: "2026-11-16 14:42:12", recipient: "c.zwyssig@brunnmatt-broker.ch", sender: "voicemail@rufvera.ch", subject: "Voice message from +44 20 7946 0512 (0:58)", status: "Delivered (Inbox)", messageId: "<vm.20261116134208.4127.5cff335b@rufvera.ch>", open: "m1" },
      ],
      messages: [
        notice({
          id: "m1", nmid: "7b14c9e2-3a60-4f8d-6c21-08df43e76a7d", date: "Mon, 16 Nov 2026 14:42:08 +0100", utcDay: "Mon, 16 Nov 2026", utc: "13:42:11", cet: "Mon, 16 Nov 2026 14:42:10", t: 1794836529,
          qid: "4jSpv63tkdz3wVn", ca: "ZR0P278CA0117", caIp: "2603:10a6:910:22::2a", msgId: "<vm.20261116134208.4127.5cff335b@rufvera.ch>",
          subject: "Voice message from +44 20 7946 0512 (0:58)",
          bh: "KVPZnp03MzvxNQImXm7g7HaUgdYsQO7NrObgKeo81UI=",
          b: ["x0AY3+kSSxv8VYmct4BWU/jQbQQBi7trHl2liOFuROjPz/QQDOq5xoLJ4BTd", "jQ20goJ1W9xDPIiWjLY2mY45HKCeNsJaN6W85M01f4Mgvq0aLRYE4HEcE61XhmFWAQFvYS/J", "ePp+Bz50sQDE8iLzsvierd19rFo8wBVKQuHn5nR+oUcUX29+7kzGOWFCYvvtFhRdNO1scsZp", "bCaz4sLI02SqcpOu/7zM/qmuO/1w+ylTKu0lzJw3uJYhKHYfPXxrw/AFpI9ypKYvNz/mxKzJ", "x5ZS/C9cn3ebdWHjA6tDFYDAMf7ZJuTgYXTWHOPUIeIyNe7yiw+HJumid3SetsIZ2g=="],
          caller: "+44 20 7946 0512", received: "Mon 16.11.2026 14:41", duration: "0:58", file: "VM_+442079460512_1441.wav", size: "465 KB", link: "https://voice.rufvera.ch/p/5cff335b",
        }),
        notice({
          id: "m2", nmid: "e3059a7d-c1b8-4e26-9f04-08df49fac31c", date: "Tue, 24 Nov 2026 08:15:44 +0100", utcDay: "Tue, 24 Nov 2026", utc: "07:15:47", cet: "Tue, 24 Nov 2026 08:15:46", t: 1795504545,
          qid: "4jYYxZ14ypz3wVb", ca: "ZR0P278CA0064", caIp: "2603:10a6:910:22::11", msgId: "<vm.20261124071544.4127.4ef9faa1@rufvera.ch>",
          subject: "Voice message from ext. 4310 (0:32)",
          bh: "OL3FBNCCa1j0vGx1OobClEZH4CW3GrJoiVY+Zfj2IEM=",
          b: ["g242fO+gcvLqT9uqU6JcZimX6Xr5uaAUb2gRF0/b8LZWyBn9l9/s0idXL8hL", "3mb6pDfNHso4gPmpzeACFEyYdyckres6W8GdSVNzMC7ohXaM5pKZGhWeU+LbcSA6OLol1dJC", "gZWmD5bT8QLbRONfbCSmEMxuCrXa2CQ+S/3qdtftQIoPbLCwdJVUgg6aC/cckE/1JIc/GgL2", "dG6BFISCvklUk/yzyPZoKUI9rkUVt4m4JIcGcmTCa3HTQD3CKdaO8gON73d9BUtCLePfcYal", "CVnQFkJaivglKkCt8g2cz3i1d3du4eNWkO+TX4S0CRBf6ajD3J4rx6llafuJ5JVVnQ=="],
          caller: "ext. 4310 (Reto Lauber)", received: "Tue 24.11.2026 08:15", duration: "0:32", file: "VM_4310_0815.wav", size: "256 KB", link: "https://voice.rufvera.ch/p/4ef9faa1",
        }),
        notice({
          id: "m3", nmid: "41d8b6f3-07ae-4c95-d2e7-08df50856c8d", date: "Wed, 2 Dec 2026 16:03:26 +0100", utcDay: "Wed, 2 Dec 2026", utc: "15:03:29", cet: "Wed,  2 Dec 2026 16:03:28", t: 1796223807,
          qid: "4jfgxX3BnPz3wVd", ca: "ZR0P278CA0091", caIp: "2603:10a6:910:22::18", msgId: "<vm.20261202150326.4127.052387c6@rufvera.ch>",
          subject: "Voice message from +44 20 7946 0233 (1:14)",
          bh: "c/09rwNF7WAlFY6MTUubn7TExMX0Pmnun3/iqT9ln4A=",
          b: ["Tmss1eIJHcTLKmK2E1RMfi1h70LzSDrgkL6FmoFVMmctCaAeUxNdQhQRrQyV", "F1kIFieot/97Rtu4WAdq3QbuNhOCLrUsym//sdCDJC3I4fXdnx3WgcPQvy0fQJ6Dsrn+/XvI", "Y5yoIj0B0i9UI6nf67UP9PGk19Pa2jxkuLB0le8oq8l3dcm/rbRv3bCEWngnlKT+OhapBYMa", "eGhFmooeteFXnY7R3MZPATHJrNAyyeX1WwapNVsm0DrEIDqZcCT3RbipGRkWNtvZ5zrYXJpJ", "jmXf5m+VnU2288ed8ngfm8HF/sErYKrcgW1Myv31vyOX/YS9H01u6UentyNVZ6/cvQ=="],
          caller: "+44 20 7946 0233", received: "Wed 02.12.2026 16:02", duration: "1:14", file: "VM_+442079460233_1602.wav", size: "590 KB", link: "https://voice.rufvera.ch/p/052387c6",
        }),
      ],
    },
    endpointEvents: {
      source: `EDR device timeline, WKS-BB-033 (Entra device ID ${CZ_DEVICE_ID})`,
      tz: "CET (UTC+1)",
      rows: [
        { spot: "e5", time: "2026-12-08 08:19:40", host: "WKS-BB-033", user: "c.zwyssig", kind: "file", action: "FileCreated", process: "msedge.exe", path: "C:\\Users\\c.zwyssig\\Downloads\\VM_0812.zip", sha256: "ee232de5f9c96c1c28bbca3a0062a1380fe9d22ee712b988f03d218a530a8dd7" },
        { spot: "e40", time: "2026-12-08 08:23:48", host: "WKS-BB-033", user: "c.zwyssig", kind: "file", action: "FileCreated", process: "explorer.exe", path: "C:\\Users\\c.zwyssig\\AppData\\Local\\Temp\\Temp1_VM_0812.zip\\VM_0812_play.lnk", sha256: "fdbbed6d9322a6d31c564b705bb2c0c30339de93a2eba9f98a481953ece1ae54" },
        { spot: "e6", time: "2026-12-08 08:23:51", host: "WKS-BB-033", user: "c.zwyssig", kind: "process", action: "ProcessCreated", process: "powershell.exe", parent: "explorer.exe", commandLine: "powershell.exe -w hidden -ep bypass -c \"$z=gci $env:USERPROFILE\\Downloads\\VM_0812*.zip|sort LastWriteTime|select -l 1;...\"" },
        { spot: "e7", time: "2026-12-08 08:23:53", host: "WKS-BB-033", user: "c.zwyssig", kind: "file", action: "FileCreated", process: "powershell.exe", path: "C:\\Users\\c.zwyssig\\AppData\\Roaming\\Helio\\vmsvc.dll", sha256: "da150313a35b56fd19727bac7a867f2eefb3e7f16ae3f37d267178a07e7d626a" },
        { spot: "e14", time: "2026-12-08 08:23:54", host: "WKS-BB-033", user: "c.zwyssig", kind: "process", action: "ProcessCreated", process: "rundll32.exe", parent: "powershell.exe", commandLine: "rundll32.exe C:\\Users\\c.zwyssig\\AppData\\Roaming\\Helio\\vmsvc.dll,DllRegisterServer" },
        { spot: "e15", time: "2026-12-08 08:23:55", host: "WKS-BB-033", user: "SYSTEM", kind: "file", action: "FileCreated", process: "svchost.exe", path: "C:\\Windows\\System32\\Tasks\\HelioMediaSync" },
        { spot: "e8", time: "2026-12-08 08:24:06", host: "WKS-BB-033", user: "c.zwyssig", kind: "network", action: "ConnectionSuccess", process: "rundll32.exe", remote: "203.0.113.117:443 (cdn-sync.helioport-media.com)" },
        { spot: "e30", time: "2026-12-08 08:27:09", host: "WKS-BB-033", user: "c.zwyssig", kind: "process", action: "ProcessCreated", process: "BrowserCore.exe", parent: "rundll32.exe", commandLine: "\"C:\\Windows\\BrowserCore\\BrowserCore.exe\"" },
      ],
    },
    signInLog: {
      source: "Microsoft Entra ID sign-in logs (interactive and non-interactive), c.zwyssig@brunnmatt-broker.ch, 07:00 to 08:35",
      tz: "CET (UTC+1)",
      rows: [
        { spot: "e31", time: "2026-12-08 07:51:18", user: "c.zwyssig@brunnmatt-broker.ch", app: "Windows Sign In", resource: "Windows Azure Active Directory", eventType: "Interactive user sign-in", outcome: "Success; MFA completed (Windows Hello for Business)", ...CZ_OFFICE, userAgent: "Windows-AzureAD-Authentication-Provider/1.0", sessionId: S_CZ, details: `${CZ_DEVICE}; Correlation ID: 2b84e0f1-6c3a-4d97-a815-f09d2c7b6e43` },
        { spot: "e32", time: "2026-12-08 07:52:03", user: "c.zwyssig@brunnmatt-broker.ch", app: "Microsoft Office", resource: "Office 365 Exchange Online", eventType: "Non-interactive user sign-in", outcome: "Success; MFA requirement satisfied by claim in the token", ...CZ_OFFICE, userAgent: OUTLOOK_UA, sessionId: S_CZ, details: `${CZ_DEVICE}; Incoming token type: primaryRefreshToken; Correlation ID: 8f1d6a39-04be-4c72-9e5d-3a7c18b0f264` },
        { spot: "e33", time: "2026-12-08 08:21:11", user: "c.zwyssig@brunnmatt-broker.ch", app: "Microsoft Teams Web Client", resource: "Microsoft Teams Services", eventType: "Interactive user sign-in", outcome: "Success; MFA requirement satisfied by claim in the token", ...CZ_OFFICE, userAgent: EDGE_UA, sessionId: S_CZ, details: `${CZ_DEVICE}; Incoming token type: primaryRefreshToken; Correlation ID: c06e2b57-913f-4a8d-b4e1-75d0a9f3c218` },
        { spot: "e34", time: "2026-12-08 08:29:41", user: "c.zwyssig@brunnmatt-broker.ch", app: "OfficeHome", resource: "OfficeHome", eventType: "Interactive user sign-in", outcome: "Success; MFA requirement satisfied by claim in the token", ...CZ_REPLAY, userAgent: REPLAY_UA, sessionId: S_CZ, details: `${CZ_DEVICE}; Incoming token type: primaryRefreshToken; Correlation ID: 5a9c3e7d-28f1-4b06-a3d4-e1b07f6c952a` },
        { spot: "e35", time: "2026-12-08 08:30:04", user: "c.zwyssig@brunnmatt-broker.ch", app: "One Outlook Web", resource: "Office 365 Exchange Online", eventType: "Non-interactive user sign-in", outcome: "Success", ...CZ_REPLAY, userAgent: REPLAY_UA, sessionId: S_CZ, details: `${CZ_DEVICE}; Correlation ID: 5a9c3e7d-28f1-4b06-a3d4-e1b07f6c952a` },
        { spot: "e36", time: "2026-12-08 08:33:40", user: "c.zwyssig@brunnmatt-broker.ch", app: "Microsoft Office", resource: "Office 365 Exchange Online", eventType: "Non-interactive user sign-in", outcome: "Success; MFA requirement satisfied by claim in the token", ...CZ_OFFICE, userAgent: OUTLOOK_UA, sessionId: S_CZ, details: `${CZ_DEVICE}; Incoming token type: primaryRefreshToken; Correlation ID: e47b0c92-5d18-4f3a-86c1-0b9f2e7d5a36` },
      ],
    },
    businessRecords: [
      {
        spot: "e41",
        system: "Microsoft Defender XDR (alert queue)",
        title: "Suspicious PowerShell command line, WKS-BB-033",
        fields: [
          { k: "Alert ID", v: "da638703218317402958_1093647215" },
          { k: "Severity", v: "Medium" },
          { k: "Category", v: "Execution" },
          { k: "Detection source", v: "EDR" },
          { k: "Status", v: "New (unassigned)" },
          { k: "First activity", v: "2026-12-08 08:23:51 (CET)" },
          { k: "Generated", v: "2026-12-08 08:24:39 (CET)" },
          { k: "Device", v: "WKS-BB-033 (Windows 11, risk level Medium)" },
          { k: "User", v: "c.zwyssig@brunnmatt-broker.ch" },
          { k: "Process", v: "powershell.exe -w hidden -ep bypass -c ..., parent explorer.exe" },
          { k: "MITRE ATT&CK", v: "T1059.001 PowerShell; T1027 Obfuscated Files or Information" },
          { k: "Automated investigation", v: "Pending approval (device group: semi-automated)" },
        ],
      },
      {
        spot: "e42",
        system: "Microsoft Entra ID Protection",
        title: "Risk detection: Possible attempt to access Primary Refresh Token (PRT)",
        fields: [
          { k: "Detection type", v: "Possible attempt to access Primary Refresh Token (PRT) (attemptedPrtAccess)" },
          { k: "Source", v: "Microsoft Defender for Endpoint" },
          { k: "Detection timing", v: "Offline" },
          { k: "Risk level", v: "High" },
          { k: "User", v: "c.zwyssig@brunnmatt-broker.ch" },
          { k: "Activity time", v: "2026-12-08 08:27:09 (CET)" },
          { k: "Detected", v: "2026-12-08 08:32:47 (CET)" },
          { k: "Device", v: `WKS-BB-033 (${CZ_DEVICE_ID})` },
          { k: "User risk level", v: "High" },
          { k: "Risk state", v: "At risk" },
        ],
      },
    ],
  },
};
