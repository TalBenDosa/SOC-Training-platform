import type { PhishCase } from "../types";

const TENANT = "4b79d7b3-8d0c-4d26-bdd6-b81ae3f5a836";
/** Wave S (R12 tier3): the tenant wraps links with Safe Links, so her click first reached the wrapper, which redirects. */
const SAFE_PLAY = "https://gbr01.safelinks.protection.outlook.com/?url=" + encodeURIComponent("https://link.dunwray-alerts.com/c/Zk3q8RwT2pYv?m=7f3a91c2") +
  "&data=05%7C02%7Cr.ashgrove%40brackwater-homes.org.uk%7C3a6c91e258d44b7f2c1908df550b5498%7C" + TENANT.replace(/-/g, "") +
  "%7C0%7C0%7C639008250999312874%7CUnknown%7CTWFpbGZsb3d8eyJFbXB0eU1hcGkiOnRydWV9%7C0%7C%7C%7C&sdata=Rk2Vb8Xn4Lq7Tw1Pc9Hy3Mz6Jd0Gs5Fa2Ue8Ki4No7Y%3D&reserved=0";
const SUBJECT = "Voicemail from +44 113 496 0388 (0:38)";
const MSG_ID = "<vm2.20261208091204.2217.7f3a91c2@notify.dunwray-alerts.com>";
const PLAY = "https://link.dunwray-alerts.com/c/Zk3q8RwT2pYv?m=7f3a91c2";
const PORTAL_PLAY = "https://portal.dunwray.co.uk/vm/play/7f3a91c2?src=email";
const SSO_START = "https://portal.dunwray.co.uk/sso/start?org=brackwater&next=%2Fvm%2Fplay%2F7f3a91c2";
const SSO_LOGIN = "https://portal.dunwray.co.uk/sso/saml/login?org=brackwater&next=%2Fvm%2Fplay%2F7f3a91c2";
const IDP =
  `https://login.microsoftonline.com/${TENANT}/saml2?SAMLRequest=jZJNb9swDIb%2FiqB7YsdpG8SIU2TJgAXo1iDJdthNsdlYgCx6IuVm%2B%2FWTkg7oLsVu%2BuD7ku9DzkkPXZsvA7d2Cz8DEItT11rK00MlgrM5ajKUW90Bxa7y3fLrQ15OirxmZC8LhUW0BvVN9Vy6jvPstNbtZYN9H8Q9VEh0Qki7rAyBh7UdnEdoRlbXYHuM2p1eKKXQuHKWmY%3D&RelayState=vm-7f3a91c2`;
const ACS = "https://portal.dunwray.co.uk/sso/saml/acs";
const AUDIO = "https://portal.dunwray.co.uk/media/vm/7f3a91c2.mp3";
const HELP = "https://www.dunwray.co.uk/help/voicemail";
const USER = "r.ashgrove";
const UPN = "r.ashgrove@brackwater-homes.org.uk";
const LT = "BWH-LT-0217";
const LT_IP = "10.20.4.117";
const EDGE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0";
const EDGE_NOV = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0";
const OUTLOOK = "Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.20628; Pro)";
const OFFICE = { clientIp: "192.0.2.41", asn: "AS64751 (Calvarth Fibre Ltd)", location: "Halifax, GB" };
const SESSION = "c51323a2-c864-400e-9e8f-54954ea6b056";
const DEVICE = "Device: BWH-LT-0217 (Microsoft Entra joined, compliant), device ID 2e18bc36-94c6-4651-8abd-a18a57052c8e";
const PORTAL_APP_ID = "f4e1667e-c0ac-4e54-8061-8aff2d888048";
const NS = ["ns1.dunwray.co.uk", "ns2.dunwray.co.uk"];
const CLEAN = [
  { engine: "Arclight" },
  { engine: "Vigilo" },
  { engine: "Northwatch" },
  { engine: "Kestrel" },
  { engine: "Bastion" },
];

/** A notice from the provider's first notification platform (voicemail@dunwray.co.uk, WAV attached). */
function notice(o: { id: string; date: string; utcDay: string; utc: string; gmt: string; t: number; qid: string; ca: string; caIp: string; msgId: string; subject: string; bh: string; b: string[]; caller: string; received: string; duration: string; file: string; size: string; link: string }) {
  return {
    id: o.id,
    from: "Brackwater Voicemail <voicemail@dunwray.co.uk>",
    to: UPN,
    date: o.date,
    subject: o.subject,
    rawHeaders: `Received: from CWLP265MB6274.GBRP265.PROD.OUTLOOK.COM (::1) by
 LO0P265MB3871.GBRP265.PROD.OUTLOOK.COM with HTTPS; ${o.utcDay} ${o.utc}
 +0000
Received: from ${o.ca}.GBRP265.PROD.OUTLOOK.COM (${o.caIp})
 by CWLP265MB6274.GBRP265.PROD.OUTLOOK.COM (2603:10a6:400:1b2::8) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10411.16; ${o.utcDay}
 ${o.utc} +0000
Received: from LO3PEPF00002E1B.GBRP265.PROD.OUTLOOK.COM
 (2603:10a6:600:1f4:cafe::6a) by ${o.ca}.outlook.office365.com
 (${o.caIp}) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10411.16 via Frontend Transport;
 ${o.utcDay} ${o.utc} +0000
Authentication-Results: spf=pass (sender IP is 198.51.100.51)
 smtp.mailfrom=dunwray.co.uk; dkim=pass (signature was verified)
 header.d=dunwray.co.uk;dmarc=pass action=none
 header.from=dunwray.co.uk;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of dunwray.co.uk designates
 198.51.100.51 as permitted sender) receiver=protection.outlook.com;
 client-ip=198.51.100.51; helo=mta2.dunwray.co.uk; pr=C
Received: from mta2.dunwray.co.uk (198.51.100.51) by
 LO3PEPF00002E1B.mail.protection.outlook.com (10.167.242.88) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.10411.16
 via Frontend Transport; ${o.utcDay} ${o.utc} +0000
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=dunwray.co.uk; s=dn2024;
	t=${o.t}; h=From:To:Subject:Date:Message-ID:MIME-Version:Content-Type;
	bh=${o.bh};
	b=${o.b.join("\n\t ")}
Received: from notify-p1-02.int.dunwray.co.uk (notify-p1-02.int.dunwray.co.uk [10.52.4.12])
	by mta2.dunwray.co.uk (Postfix) with ESMTP id ${o.qid}
	for <${UPN}>; ${o.gmt} +0000 (GMT)
From: Brackwater Voicemail <voicemail@dunwray.co.uk>
To: ${UPN}
Subject: ${o.subject}
Date: ${o.date}
Message-ID: ${o.msgId}
X-Mailer: Dunwray Voice Notify 4.8
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="dvn-${o.msgId.slice(-23, -15)}-mixed"
Return-Path: <bounce-vm@dunwray.co.uk>
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Exchange-AtpMessageProperties: SA|SL
X-Microsoft-Antispam: BCL:0;ARA:13230040|376014|82310400026;
X-Forefront-Antispam-Report:
 CIP:198.51.100.51;CTRY:GB;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mta2.dunwray.co.uk;PTR:mta2.dunwray.co.uk;CAT:NONE;SFS:(13230040)(376014)(82310400026);DIR:INB;
X-MS-Exchange-CrossTenant-Id: ${TENANT}`,
    body:
      `New voice message\n\nFrom: ${o.caller}\nReceived: ${o.received}\nLength: ${o.duration}\nMailbox: Rosalind Ashgrove (ext. 2217)\n\n` +
      `The recording is attached to this email. You can also play it in the Dunwray Voice portal:\n[Play message] ${o.link}\n\n` +
      "Messages are kept for 30 days.\n\nBrackwater Homes | Voicemail provided by Dunwray Voice\nThis is an automatic message. Please do not reply.\n\n" +
      `Attachment: ${o.file} (${o.size})`,
  };
}

export const case_: PhishCase = {
  id: "voice-message-link",
  title: "Voicemail notification with a Play link",
  channel: "email",
  level: "expert",
  org: { name: "Brackwater Homes", sector: "Housing association (social landlord, about 7,000 homes)", country: "United Kingdom", size: "about 520 staff", mailPlatform: "Exchange Online (UK region) with Microsoft Entra ID single sign-on; hosted telephony from an outside provider", domain: "brackwater-homes.org.uk" },
  brief:
    "r.ashgrove (Income Officer, rent arrears team) reported the voicemail notification below at 09:36 with the Report button. Her note: " +
    "'I pressed Play and a page asked me to sign in with my work account, so I did. Then I stopped: a voicemail with no recording, from an address I have never seen. Do I need to change my password?' " +
    "Her laptop is BWH-LT-0217. Attached: the web proxy log for her laptop this morning, her Entra sign-in log for the last 30 days, a mail search, and the ICT and telephony records. Work the report and choose the response.",
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Brackwater Voicemail",
    fromAddress: "voicemail@dunwray-alerts.com",
    fromSpot: "s1",
    to: UPN,
    date: "Tue 08/12/2026 09:12",
    dateSpot: "s3",
    subject: SUBJECT,
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "External email: this message came from outside Brackwater Homes. Be careful with links and attachments, even from senders you recognise." },
    ],
    theme: { page: "#eef2f4", card: "#ffffff", text: "#1e2a30", muted: "#5f6b72", link: "#1f5f7a", font: "sans", width: 560, border: true, headerBar: "#1f5f7a" },
    body: [
      { t: "logo", spot: "s5", brand: "Brackwater Homes", color: "#1f5f7a", sub: "Voicemail" },
      { t: "h", inl: [{ t: "spot", spot: "s6", text: "New voicemail for Rosalind Ashgrove" }] },
      { t: "table", rows: [
        [["From"], [{ t: "spot", spot: "s7", text: "+44 113 496 0388" }]],
        [["Received"], [{ t: "spot", spot: "s8", text: "Tue 08/12/2026 09:11" }]],
        [["Length"], [{ t: "spot", spot: "s9", text: "0:38" }]],
        [["Mailbox"], [{ t: "spot", spot: "s10", text: "Rosalind Ashgrove (ext. 2217)" }]],
      ] },
      { t: "p", inl: [{ t: "spot", spot: "s11", text: "The recording is not attached to this email. Press Play to listen in your browser." }] },
      { t: "button", spot: "s12", text: "Play voicemail", href: PLAY, color: "#1f5f7a", shape: "rect" },
      { t: "p", inl: [{ t: "spot", spot: "s13", text: "For your security this link works for 14 days. After that, listen from your desk phone by dialling *98." }] },
      { t: "hr" },
      { t: "small", inl: [{ t: "spot", spot: "s14", text: "Brackwater Homes | Voicemail provided by Dunwray Voice" }] },
      { t: "small", inl: [{ t: "spot", spot: "s15", text: "This is an automatic message. Replies to this address are not read." }, " ", { t: "link", spot: "s16", text: "Help", href: HELP }] },
    ],
    headerSpots: [
      { spot: "h1", header: "Authentication-Results", match: "spf=pass (sender IP is 198.51.100.51)" },
      { spot: "h2", header: "DKIM-Signature", match: "d=dunwray-alerts.com" },
      { spot: "h3", header: "Received", match: "mta2.dunwray.co.uk (198.51.100.51)" },
      { spot: "h4", header: "Return-Path", match: "bounces+vm2.7f3a91c2@dunwray-alerts.com" },
      { spot: "h5", header: "Message-ID", match: "vm2.20261208091204.2217.7f3a91c2@notify.dunwray-alerts.com" },
      { spot: "h6", header: "X-Mailer", match: "Dunwray Notify 5.1" },
      { spot: "h7", header: "From", match: "Brackwater Voicemail <voicemail@dunwray-alerts.com>" },
      { spot: "h8", header: "X-MS-Exchange-Organization-AuthAs", match: "Anonymous" },
      { spot: "h9", header: "X-Forefront-Antispam-Report", match: "SFV:NSPM" },
      { spot: "h10", header: "Received", match: "notify-p2-04.int.dunwray.co.uk [10.52.6.14]" },
      { spot: "h11", header: "X-MS-Exchange-CrossTenant-Id", match: TENANT },
    ],
    reportedBy: `${UPN} via the Report button in the mail client, Tue 08/12/2026 09:36`,
    rawHeaders: `Received: from CWLP265MB6274.GBRP265.PROD.OUTLOOK.COM (::1) by
 LO0P265MB3871.GBRP265.PROD.OUTLOOK.COM with HTTPS; Tue, 8 Dec 2026 09:12:07
 +0000
Received: from LO2P265CA0218.GBRP265.PROD.OUTLOOK.COM (2603:10a6:600:1f4::11)
 by CWLP265MB6274.GBRP265.PROD.OUTLOOK.COM (2603:10a6:400:1b2::8) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10411.16; Tue, 8 Dec
 2026 09:12:07 +0000
Received: from LO3PEPF00002E1B.GBRP265.PROD.OUTLOOK.COM
 (2603:10a6:600:1f4:cafe::6a) by LO2P265CA0218.outlook.office365.com
 (2603:10a6:600:1f4::11) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10411.16 via Frontend Transport; Tue,
 8 Dec 2026 09:12:06 +0000
Received: from mta2.dunwray.co.uk (198.51.100.51) by
 LO3PEPF00002E1B.mail.protection.outlook.com (10.167.242.88) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.10411.16
 via Frontend Transport; Tue, 8 Dec 2026 09:12:06 +0000
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=dunwray-alerts.com;
	s=dn2611; t=1796721124; h=From:To:Subject:Date:Message-ID:MIME-Version:Content-Type;
	bh=85dzDNbjgmp6nXtmw8d0/3pTEZTYUE2ApRl0K00Tte0=;
	b=1Va6/4Bb2guQG7gX0r8zURuzGubwT6zIWFH/JlBnuctRey4y+MRcXA6HlsDD
	 We9NDzspPsjXBwnC+qpB7VwMIi82Pl3ft0tuM+2pAvSRwadJ9CNAkd6HAoEVLlAZtccurdZ4
	 aImLpDUwI+GdkVK0pkYFlSGri3ktOGxqyQNb7rpvP47AqAiHR66kD7UrSOHFs5J0+T9GSsHp
	 bXn/nfWlHqayNGLhXn7mzcGCH8iFcVK97qg5IuRDDUWoWWUyf2g2Pgjn9zfBIvlgb6+E19s9
	 Ga1ZP/NiWgJTbIxXohIST4FP4lubp+gmAPrC+gZlexSQkpEak52sP0Le/hx2Ht0naQ==
Received: from notify-p2-04.int.dunwray.co.uk (notify-p2-04.int.dunwray.co.uk [10.52.6.14])
	by mta2.dunwray.co.uk (Postfix) with ESMTP id 4jkCsK4KhDzKFZ7
	for <${UPN}>; Tue,  8 Dec 2026 09:12:05 +0000 (GMT)
From: Brackwater Voicemail <voicemail@dunwray-alerts.com>
To: ${UPN}
Subject: ${SUBJECT}
Date: Tue, 08 Dec 2026 09:12:04 +0000
Message-ID: ${MSG_ID}
X-Mailer: Dunwray Notify 5.1
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="dn5-7f3a91c2-alt"
Return-Path: <bounces+vm2.7f3a91c2@dunwray-alerts.com>
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 09:12:06.4410
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 3a6c91e2-58d4-4b7f-2c19-08df550b5498
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: ${TENANT}:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 LO3PEPF00002E1B:EE_|CWLP265MB6274:EE_|LO0P265MB3871:EE_
X-MS-Exchange-Organization-AuthSource:
 LO3PEPF00002E1B.GBRP265.PROD.OUTLOOK.COM
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: 3a6c91e2-58d4-4b7f-2c19-08df550b5498
X-MS-Exchange-AtpMessageProperties: SA|SL
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|376014|82310400026|1800799024;
X-Forefront-Antispam-Report:
 CIP:198.51.100.51;CTRY:GB;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mta2.dunwray.co.uk;PTR:mta2.dunwray.co.uk;CAT:NONE;SFS:(13230040)(376014)(82310400026)(1800799024);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 09:12:06.2178
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: 3a6c91e2-58d4-4b7f-2c19-08df550b5498
X-MS-Exchange-CrossTenant-Id: ${TENANT}
X-MS-Exchange-CrossTenant-AuthSource:
 LO3PEPF00002E1B.GBRP265.PROD.OUTLOOK.COM
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: CWLP265MB6274
X-MS-Exchange-Transport-EndToEndLatency: 00:00:02.9104417
X-MS-Exchange-Processed-By-BccFoldering: 15.20.10411.016
X-Microsoft-Antispam-Mailbox-Delivery:
 ucf:0;jmr:0;auth:0;dest:I;ENG:(910001)(944506478)(944626604)(920097)(930097)(3100021)(140003);`,
    gateway: {
      mxHop: "LO3PEPF00002E1B.mail.protection.outlook.com",
      stamp: `Authentication-Results: spf=pass (sender IP is 198.51.100.51)
 smtp.mailfrom=dunwray-alerts.com; dkim=pass (signature was verified)
 header.d=dunwray-alerts.com;dmarc=pass action=none
 header.from=dunwray-alerts.com;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of dunwray-alerts.com
 designates 198.51.100.51 as permitted sender)
 receiver=protection.outlook.com; client-ip=198.51.100.51;
 helo=mta2.dunwray.co.uk; pr=C`,
    },
  },
  tools: {
    people: [
      { user: "r.ashgrove", role: "Income officer, rent arrears team (reported the notification)" },
      { user: "j.thornbury", role: "Housing officer" },
      { user: "s.blackwood", role: "Income officer" },
      { user: "e.tolliver", role: "Customer contact centre lead" },
    ],
    urls: [
      {
        url: PLAY,
        redirects: [
          { url: PLAY, status: 302 },
          { url: PORTAL_PLAY, status: 302 },
          { url: SSO_START, status: 200 },
        ],
        finalUrl: SSO_START,
        finalTitle: "Sign in | Dunwray Voice",
        httpRequests: [
          { method: "GET", url: PLAY, status: 302, note: "From the sandbox egress (hosting provider ASN). text/html, 0 bytes; Location: https://portal.dunwray.co.uk/vm/play/7f3a91c2?src=email" },
          { method: "GET", url: PORTAL_PLAY, status: 302, note: "text/html, 0 bytes; Location: /sso/start?org=brackwater&next=%2Fvm%2Fplay%2F7f3a91c2" },
          { method: "GET", url: SSO_START, status: 200, note: "text/html, 14,208 bytes; Server: nginx" },
          { method: "GET", url: "https://portal.dunwray.co.uk/static/portal.css", status: 200, note: "text/css, 18,410 bytes" },
          { method: "GET", url: SSO_LOGIN, status: 302, note: `Target of the page's only button, requested by the sandbox. Location: https://login.microsoftonline.com/${TENANT}/saml2?SAMLRequest=jZJNb9swDIb%2FiqB7YsdpG8SIU2TJgAXo1iDJdthNsdlYgCx6IuVm...&RelayState=vm-7f3a91c2` },
          { method: "GET", url: IDP, status: 200, note: "text/html, 61,877 bytes; a sign-in page that asks for an account name. The sandbox stopped here." },
        ],
        screenshotNote:
          "A white page with a teal bar 'Brackwater Homes | Voicemail' and the text 'Sign in to listen to this message. Brackwater Homes uses single sign-on for voicemail.' " +
          "One button 'Continue with your Brackwater Homes account' (link to /sso/saml/login?org=brackwater). Footer: 'Dunwray Voice portal', 'Help', 'Privacy'. Forms: 0. Password fields: 0. Media players: 0. Files downloaded: 0.",
      },
      {
        url: HELP,
        finalUrl: HELP,
        finalTitle: "Voicemail | Dunwray Voice help",
        httpRequests: [
          { method: "GET", url: HELP, status: 200, note: "text/html, 31,604 bytes; Server: nginx" },
        ],
        screenshotNote:
          "A help page on www.dunwray.co.uk titled 'Voicemail'. Sections: 'Listen from your desk phone (dial *98)', 'Listen in the Dunwray app', 'Listen in the portal'. One line reads 'Email notification settings (audio attached or link only, which address) are chosen by your organisation's administrator.' Forms: 0.",
      },
    ],
    domains: [
      {
        domain: "dunwray-alerts.com",
        registered: "2026-11-12",
        a: ["198.51.100.54"],
        asn: "AS64750 (Dunwray Communications Ltd, GB)",
        registrar: "MarkMonitor Inc.",
        registrant: "Dunwray Communications Ltd (other registrant fields redacted for privacy)",
        nameServers: NS,
        mx: ["10 mx1.dunwray.co.uk"],
        spf: "v=spf1 include:_spf.dunwray.co.uk -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc-reports@dunwray.co.uk",
        dkim: [{ selector: "dn2611", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtHikjDMqnrs3Ab874UdM67nuQAJrjInMW+zmC6EH2jLqrkJwxR3hpxEuPdf25a3jIHBgqjq+5uskMXl7B8NCz9IcyWW7bn6erHPpaW/XEx+2mR8ZJgUTTi2J+ZakE3JKH6Y2e0dVOciSFfJgOH1sNi6DQPbEuoADC6v17f70mCaLdHe//X95DuoOw/ODWS6hvFdjc+sb9Sra4nb/3Oo118OHqMT9KFGRjFA4IfmM7dlgEun39cLntUdEj30g5qRg5KA/7BTEpKwBWcXEvlC9EGt/1kB2wjBWsJbglW5bokdM0m8+qcUFY6QTbxfP8TEkghR6t54oC3lZK4l90aQE5QIDAQAB" }],
        lastSeen: "2026-12-08", reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel", note: "Registered 2026-11-12" },
          { engine: "Bastion" },
        ],
        categories: ["Telecommunications"],
        firstSeen: "2026-11-16",
      },
      {
        domain: "dunwray.co.uk",
        registered: "2009-06-22",
        registrar: "MarkMonitor Inc.",
        registrant: "Dunwray Communications Ltd",
        nameServers: NS,
        mx: ["10 mx1.dunwray.co.uk"],
        spf: "v=spf1 include:_spf.dunwray.co.uk -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc-reports@dunwray.co.uk",
        dkim: [{ selector: "dn2024", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA1U6ho+YzWitz6QhhjsxzurmXkdeKNf0kS63LPdYLYl7MlkJP321i9B86bCQDsDB7UclFQUHS1lNIyrF/YVPKfR8oY7wcV3lTjRC66L51tqpcW6llByRl+mSTvVuVF03WxBzVWMxAZ8+wZM0dUVgERvoe9JEIdmdtKAy2iIQoxVnYnNI3jEvd/4lnlEGxYROVkLJJoEM+pJRLGwH6/RxyZORhDJTtCkrGy1+XjobMYqw2FPvlmJpSgz27rVLCT+dbd7jKuddRBWJuuTmCIU8vJjFDlZBiv1WLwsUDAk+Q1vETbTC/6pYEuMjE6900N7yHH6NRsy3dFUlzaPn/khRUbwIDAQAB" }],
        a: ["198.51.100.52"],
        asn: "AS64750 (Dunwray Communications Ltd, GB)",
        lastSeen: "2026-12-08", reputation: CLEAN,
        categories: ["Telecommunications", "Business software"],
        firstSeen: "2009-07-01",
        cert: {
          issuer: "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
          subject: "CN=dunwray.co.uk, O=Dunwray Communications Ltd, L=Manchester, C=GB",
          san: ["dunwray.co.uk", "www.dunwray.co.uk", "portal.dunwray.co.uk"],
          notBefore: "2026-08-20",
          notAfter: "2027-03-07",
          ctFirstSeen: "2026-08-20",
        },
      },
      {
        domain: "_spf.dunwray.co.uk",
        spf: "v=spf1 ip4:198.51.100.50/31 -all",
        firstSeen: "2009-07-01", lastSeen: "2026-12-08", reputation: CLEAN,
        categories: ["Email infrastructure"],
      },
      {
        domain: "link.dunwray-alerts.com",
        a: ["198.51.100.54"],
        asn: "AS64750 (Dunwray Communications Ltd, GB)",
        firstSeen: "2026-11-16", lastSeen: "2026-12-08", cert: {
          issuer: "Sectigo Public Server Authentication CA OV R36",
          subject: "CN=link.dunwray-alerts.com, O=Dunwray Communications Ltd, L=Manchester, C=GB",
          san: ["link.dunwray-alerts.com", "notify.dunwray-alerts.com"],
          notBefore: "2026-11-16",
          notAfter: "2027-06-03",
          ctFirstSeen: "2026-11-16",
        },
        reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion", note: "Crawled 2026-12-08: 302 to portal.dunwray.co.uk" },
        ],
        categories: ["Telecommunications", "Newly Registered Domains"],
      },
      {
        domain: "portal.dunwray.co.uk",
        a: ["198.51.100.53"],
        asn: "AS64750 (Dunwray Communications Ltd, GB)",
        firstSeen: "2009-07-01", lastSeen: "2026-12-08", reputation: CLEAN,
        categories: ["Telecommunications", "Business software"],
      },
      {
        domain: "brackwater-homes.org.uk",
        registered: "2003-04-14",
        registrar: "Safenames Ltd.",
        registrant: "Brackwater Homes",
        nameServers: ["ns1.brackwater-homes.org.uk", "ns2.brackwater-homes.org.uk"],
        mx: ["0 brackwaterhomes-org-uk.mail.protection.outlook.com"],
        spf: "v=spf1 include:spf.protection.outlook.com -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@brackwater-homes.org.uk",
        firstSeen: "2003-04-17", lastSeen: "2026-12-08", reputation: CLEAN,
        categories: ["Real estate", "Non-profit"],
      },
    ],
    ips: [
      {
        ip: "198.51.100.51",
        asn: "AS64750 (Dunwray Communications Ltd)",
        country: "United Kingdom",
        rdns: "mta2.dunwray.co.uk",
        category: "Email (transactional)", sharedDomains: 0, reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch", note: "Outbound mail relay of a hosted telephony provider" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
      },
      { ip: "198.51.100.53", asn: "AS64750 (Dunwray Communications Ltd)", country: "United Kingdom", rdns: "portal-lb1.dunwray.co.uk", category: "Business network", sharedDomains: 1, reputation: CLEAN },
      { ip: "198.51.100.54", asn: "AS64750 (Dunwray Communications Ltd)", country: "United Kingdom", rdns: "link-lb1.dunwray.co.uk", category: "Business network", sharedDomains: 1, reputation: CLEAN },
      { ip: "192.0.2.41", asn: "AS64751 (Calvarth Fibre Ltd)", country: "United Kingdom", rdns: "gw1.brackwater-homes.org.uk", category: "Business network", sharedDomains: 0, reputation: CLEAN },
    ],
    proxyTz: "GMT (UTC+0)",
    proxyLogs: [
      { spot: "e16", time: "2026-12-08 08:40:12", user: USER, host: LT, clientIp: LT_IP, method: "GET", url: "https://teams.microsoft.com/v2/", status: 200, bytes: 48211, action: "allowed", userAgent: EDGE, category: "Web Conferencing" },
      { spot: "e27", time: "2026-12-08 09:31:39", user: USER, host: LT, clientIp: LT_IP, method: "GET", url: SAFE_PLAY, status: 302, bytes: 604, location: PLAY, action: "allowed", userAgent: EDGE, category: "Web-based Email" },
      { spot: "e8", time: "2026-12-08 09:31:40", user: USER, host: LT, clientIp: LT_IP, method: "GET", url: PLAY, status: 302, bytes: 277, location: PORTAL_PLAY, action: "allowed", userAgent: EDGE, category: "Newly Registered Domains" },
      { spot: "e9", time: "2026-12-08 09:31:40", user: USER, host: LT, clientIp: LT_IP, method: "GET", url: PORTAL_PLAY, status: 302, bytes: 277, location: SSO_START, action: "allowed", userAgent: EDGE, category: "Telecommunications" },
      { spot: "e10", time: "2026-12-08 09:31:41", user: USER, host: LT, clientIp: LT_IP, method: "GET", url: SSO_START, status: 200, bytes: 14473, action: "allowed", userAgent: EDGE, category: "Telecommunications" },
      { spot: "e11", time: "2026-12-08 09:31:50", user: USER, host: LT, clientIp: LT_IP, method: "GET", url: SSO_LOGIN, status: 302, bytes: 347, location: IDP, referer: SSO_START, action: "allowed", userAgent: EDGE, category: "Telecommunications" },
      { spot: "e12", time: "2026-12-08 09:31:50", user: USER, host: LT, clientIp: LT_IP, method: "GET", url: IDP, status: 200, bytes: 9812, referer: "https://portal.dunwray.co.uk/", action: "allowed", userAgent: EDGE, category: "Information Technology" },
      { spot: "e13", time: "2026-12-08 09:31:52", user: USER, host: LT, clientIp: LT_IP, method: "POST", url: ACS, status: 302, bytes: 338, requestBytes: 12406, location: PORTAL_PLAY, referer: "https://login.microsoftonline.com/", action: "allowed", userAgent: EDGE, category: "Telecommunications" },
      { spot: "e14", time: "2026-12-08 09:31:52", user: USER, host: LT, clientIp: LT_IP, method: "GET", url: PORTAL_PLAY, status: 200, bytes: 22931, action: "allowed", userAgent: EDGE, category: "Telecommunications" },
      { spot: "e15", time: "2026-12-08 09:31:55", user: USER, host: LT, clientIp: LT_IP, method: "GET", url: AUDIO, status: 200, bytes: 304640, referer: PORTAL_PLAY, action: "allowed", userAgent: EDGE, category: "Telecommunications" },
    ],
    signInLog: {
      source: `Microsoft Entra ID sign-in logs (interactive and non-interactive), ${UPN}, 2026-11-09 to 2026-12-08 09:40, filtered to Windows Sign In, Microsoft Office, Microsoft Teams and Dunwray Voice Portal`,
      tz: "GMT (UTC+0)",
      rows: [
        { spot: "e17", time: "2026-11-24 10:05:12", user: UPN, app: "Dunwray Voice Portal", resource: "Dunwray Voice Portal", eventType: "Interactive user sign-in", outcome: "Success; MFA requirement satisfied by claim in the token", ...OFFICE, userAgent: EDGE_NOV, sessionId: "161c6ab5-02b9-4ce2-9d5e-8ab33782c2cb", details: `${DEVICE}; Incoming token type: primaryRefreshToken; Authentication protocol: SAML 2.0; Application ID: ${PORTAL_APP_ID}; Correlation ID: 88720500-d0f0-42f6-bf37-55f9206aa8a0` },
        { spot: "e18", time: "2026-12-08 08:02:41", user: UPN, app: "Windows Sign In", resource: "Windows Azure Active Directory", eventType: "Interactive user sign-in", outcome: "Success; MFA completed (Windows Hello for Business)", ...OFFICE, userAgent: "Windows-AzureAD-Authentication-Provider/1.0", sessionId: SESSION, details: `${DEVICE}; Correlation ID: b3921456-e663-4531-8f86-b7355d82acab` },
        { spot: "e19", time: "2026-12-08 08:03:20", user: UPN, app: "Microsoft Office", resource: "Office 365 Exchange Online", eventType: "Non-interactive user sign-in", outcome: "Success; MFA requirement satisfied by claim in the token", ...OFFICE, userAgent: OUTLOOK, sessionId: SESSION, details: `${DEVICE}; Incoming token type: primaryRefreshToken; Correlation ID: 7c0d2e94-3b51-4f8a-9e26-d41a85f0c3b7` },
        { spot: "e20", time: "2026-12-08 08:40:11", user: UPN, app: "Microsoft Teams Web Client", resource: "Microsoft Teams Services", eventType: "Interactive user sign-in", outcome: "Success; MFA requirement satisfied by claim in the token", ...OFFICE, userAgent: EDGE, sessionId: SESSION, details: `${DEVICE}; Incoming token type: primaryRefreshToken; Correlation ID: 0e6b3f81-92ad-4c57-b1e8-6f2d94a0c715` },
        { spot: "e21", time: "2026-12-08 09:31:51", user: UPN, app: "Dunwray Voice Portal", resource: "Dunwray Voice Portal", eventType: "Interactive user sign-in", outcome: "Success; MFA requirement satisfied by claim in the token", ...OFFICE, userAgent: EDGE, sessionId: SESSION, details: `${DEVICE}; Incoming token type: primaryRefreshToken; Authentication protocol: SAML 2.0; Application ID: ${PORTAL_APP_ID}; Correlation ID: 94af630a-d8f9-4bcc-ba8e-242cded9b388` },
        { spot: "e22", time: "2026-12-08 09:34:05", user: UPN, app: "Microsoft Office", resource: "Office 365 Exchange Online", eventType: "Non-interactive user sign-in", outcome: "Success; MFA requirement satisfied by claim in the token", ...OFFICE, userAgent: OUTLOOK, sessionId: SESSION, details: `${DEVICE}; Incoming token type: primaryRefreshToken; Correlation ID: 5d27a0c8-e14f-4b93-8a6d-c3f09b1e7254` },
      ],
    },
    mailboxSearch: {
      tz: "GMT (UTC+0)",
      rows: [
        { spot: "e1", time: "2026-12-08 09:12:06", recipient: UPN, sender: "voicemail@dunwray-alerts.com", subject: SUBJECT, status: "Delivered (Inbox)", messageId: MSG_ID },
        { spot: "e2", time: "2026-12-08 08:47:13", recipient: "j.thornbury@brackwater-homes.org.uk", sender: "voicemail@dunwray-alerts.com", subject: "Voicemail from ext. 2140 (0:12)", status: "Delivered (Inbox)", messageId: "<vm2.20261208084711.2318.c2d8e4a1@notify.dunwray-alerts.com>" },
        { spot: "e3", time: "2026-12-08 08:15:39", recipient: "s.blackwood@brackwater-homes.org.uk", sender: "voicemail@dunwray-alerts.com", subject: "Voicemail from +44 7700 900614 (1:05)", status: "Delivered (Inbox)", messageId: "<vm2.20261208081537.2264.5e07b9f3@notify.dunwray-alerts.com>" },
        { spot: "e4", time: "2026-12-08 07:58:22", recipient: "repairs@brackwater-homes.org.uk", sender: "voicemail@dunwray-alerts.com", subject: "Voicemail from +44 113 496 0907 (0:51)", status: "Delivered (Inbox)", messageId: "<vm2.20261208075820.2000.91f4c6d2@notify.dunwray-alerts.com>" },
        { spot: "e5", time: "2026-12-07 16:20:11", recipient: UPN, sender: "voicemail@dunwray.co.uk", subject: "Voice message from +44 113 496 0154 (0:44)", status: "Delivered (Inbox)", messageId: "<vm.20261207162009.2217.3b81e0d4@dunwray.co.uk>", open: "m1" },
        { spot: "e6", time: "2026-11-24 10:04:33", recipient: UPN, sender: "voicemail@dunwray.co.uk", subject: "Voice message from ext. 2301 (0:19)", status: "Delivered (Inbox)", messageId: "<vm.20261124100431.2217.d06a5b18@dunwray.co.uk>", open: "m2" },
        { spot: "e7", time: "2026-11-18 14:30:11", recipient: "e.tolliver@brackwater-homes.org.uk", sender: "service-updates@dunwray.co.uk", subject: "Voicemail notifications move to a new sender on 7 December", status: "Delivered (Inbox)", messageId: "<cc.20261118143008.a20e94c1@dunwray.co.uk>", open: "m3" },
      ],
      messages: [
        notice({
          id: "m1", date: "Mon, 07 Dec 2026 16:20:09 +0000", utcDay: "Mon, 7 Dec 2026", utc: "16:20:11", gmt: "Mon,  7 Dec 2026 16:20:10", t: 1796660409,
          qid: "4jjnPk0qvKzKDX5", ca: "LO2P265CA0144", caIp: "2603:10a6:600:1f4::2c", msgId: "<vm.20261207162009.2217.3b81e0d4@dunwray.co.uk>",
          subject: "Voice message from +44 113 496 0154 (0:44)",
          bh: "NwUiuGe2Lr0jp/Wyx6i2cWICqFQZ5kyJyvCdO1gEAaI=",
          b: ["HP5oeO80FxvFlAuoxN8TX/h/asL9l6fMs8iwPcxN+pdkt0AX92ZfCPGor/u8", "7sSOasKhqjdvituJsgHEtKl+IgT7NagKB7pBGk95EUSHsbqlyMr5S5DRqICkXmjB3aE/zv/b", "xYDdVNBflsSCUaYc8wuhrj1F9VWi/kMYyX7lr5ULc+R2yMMyOZ5OIcXFx4GXdf5yy1wIGbmq", "mdhT4GhTqc86wREutkxO1C/tpFDoeQ2bZUCUDvMeKo46J1b7weviKFdAujgB8JlraJxUDKYu", "kgHBGn+Qs+TKoSTMrNj8/VRo4s5BTiPEc0xW3fn1ZwACuHsMFulCcbMwWb//YQHdYA=="],
          caller: "+44 113 496 0154", received: "Mon 07/12/2026 16:19", duration: "0:44", file: "VM_441134960154_1619.wav", size: "352 KB", link: "https://portal.dunwray.co.uk/vm/play/3b81e0d4",
        }),
        notice({
          id: "m2", date: "Tue, 24 Nov 2026 10:04:31 +0000", utcDay: "Tue, 24 Nov 2026", utc: "10:04:33", gmt: "Tue, 24 Nov 2026 10:04:32", t: 1795514671,
          qid: "4jYdhJ3vr7zK4VK", ca: "LO2P265CA0061", caIp: "2603:10a6:600:1f4::7", msgId: "<vm.20261124100431.2217.d06a5b18@dunwray.co.uk>",
          subject: "Voice message from ext. 2301 (0:19)",
          bh: "l23KTfyWj58dPUR0mX3NUr0uWjzMfYQp21WxWRhEnU0=",
          b: ["3TnuLDhevI1VJkJjMCxDh5bva3MaUnsYOkaxK3s6B/OELPdWchPpi5mbKmQg", "2QzuWdqhBTtPaIz3haJFI7twWA5JITlurf5WK8gfPI2kQkx6Qdyr0Ko9H60G76hdI0i9C5pR", "u/HEy/UUFhjav+G+Xx0pUihgbjWgbbBnQ3jYHNW3UdpNw64fJjeQiMqZR7bvYHANcYjREBsv", "4QzuJicA5cloFJcdRE0/u8JeL84aXANe0hK6+vaw0J4VTprOZeWlZylsyosmHE+Dj3x4h0tv", "vRuOjFEAdJvshqycUiaxQmuaYOZjwWNKHgQuW93IRewLzI4q8MQYyUH17fpwyVs0pA=="],
          caller: "ext. 2301 (Lettings team)", received: "Tue 24/11/2026 10:04", duration: "0:19", file: "VM_2301_1004.wav", size: "152 KB", link: "https://portal.dunwray.co.uk/vm/play/d06a5b18",
        }),
        {
          id: "m3",
          from: "Dunwray Voice <service-updates@dunwray.co.uk>",
          to: "e.tolliver@brackwater-homes.org.uk",
          date: "Wed, 18 Nov 2026 14:30:08 +0000",
          subject: "Voicemail notifications move to a new sender on 7 December",
          rawHeaders: `Received: from CWLP265MB5517.GBRP265.PROD.OUTLOOK.COM (::1) by
 LO0P265MB2208.GBRP265.PROD.OUTLOOK.COM with HTTPS; Wed, 18 Nov 2026 14:30:12
 +0000
Received: from LO2P265CA0077.GBRP265.PROD.OUTLOOK.COM (2603:10a6:600:1f4::30)
 by CWLP265MB5517.GBRP265.PROD.OUTLOOK.COM (2603:10a6:400:1b2::14) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10411.16; Wed, 18 Nov
 2026 14:30:12 +0000
Received: from LO3PEPF00002E1B.GBRP265.PROD.OUTLOOK.COM
 (2603:10a6:600:1f4:cafe::6a) by LO2P265CA0077.outlook.office365.com
 (2603:10a6:600:1f4::30) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10411.16 via Frontend Transport; Wed,
 18 Nov 2026 14:30:11 +0000
Authentication-Results: spf=pass (sender IP is 198.51.100.50)
 smtp.mailfrom=dunwray.co.uk; dkim=pass (signature was verified)
 header.d=dunwray.co.uk;dmarc=pass action=none
 header.from=dunwray.co.uk;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of dunwray.co.uk designates
 198.51.100.50 as permitted sender) receiver=protection.outlook.com;
 client-ip=198.51.100.50; helo=mta1.dunwray.co.uk; pr=C
Received: from mta1.dunwray.co.uk (198.51.100.50) by
 LO3PEPF00002E1B.mail.protection.outlook.com (10.167.242.88) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.10411.16
 via Frontend Transport; Wed, 18 Nov 2026 14:30:11 +0000
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=dunwray.co.uk; s=dn2024;
	t=1795012208; h=From:To:Subject:Date:Message-ID:MIME-Version:Content-Type;
	bh=hMQO1Q+ejzUPWq1BFJj2mQOqIYViFMLEVA+MeZm5hiw=;
	b=knrwvF7MrCNbiGuUBTNJOF94vrAdutnSekNy8bMScoV+tdE0bXrfvVwWdlr8
	 rp1rEpyrUV2xMq5qW7J/suvjM79nsevBMoWiEPu7LHgWjBSW5Vq7MmG+062yi3dVaNMLM5yW
	 CqEMWVxCmtIwga7OH/4cfKjIq6pFHzYnVRmTBGDBfNJRVhrEHsuiSTPesKR9kKBfTZsIIBjQ
	 n6JT9l27vIAP6Uqz7gnPmyoyiQoS+O6pQ5WgQrYPXkzC8+r35TCHzOoCuAB4CV3idKwNVQy0
	 f5hEI3LGOfFq7EXaHipPInBexqLngyLblf9pGZiKsCW1tPylYATwsfuat57osCJiAg==
Received: from comms-01.int.dunwray.co.uk (comms-01.int.dunwray.co.uk [10.52.2.30])
	by mta1.dunwray.co.uk (Postfix) with ESMTP id 4jV3sY2gQPzGYrM
	for <e.tolliver@brackwater-homes.org.uk>; Wed, 18 Nov 2026 14:30:09 +0000 (GMT)
From: Dunwray Voice <service-updates@dunwray.co.uk>
To: e.tolliver@brackwater-homes.org.uk
Subject: Voicemail notifications move to a new sender on 7 December
Date: Wed, 18 Nov 2026 14:30:08 +0000
Message-ID: <cc.20261118143008.a20e94c1@dunwray.co.uk>
X-Mailer: Dunwray Customer Comms 2.3
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="dcc-a20e94c1-alt"
Return-Path: <bounce-cc@dunwray.co.uk>
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Exchange-AtpMessageProperties: SA|SL
X-Microsoft-Antispam: BCL:0;ARA:13230040|376014|82310400026;
X-Forefront-Antispam-Report:
 CIP:198.51.100.50;CTRY:GB;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mta1.dunwray.co.uk;PTR:mta1.dunwray.co.uk;CAT:NONE;SFS:(13230040)(376014)(82310400026);DIR:INB;
X-MS-Exchange-CrossTenant-Id: ${TENANT}`,
          body:
            "Hello Ewan,\n\n" +
            "You are listed as a telephony administrator for Brackwater Homes (tenant brackwater). On Monday 7 December at 18:00 we move your tenant to our second notification platform. What changes for your users:\n\n" +
            "- Voicemail and missed-call emails come from voicemail@dunwray-alerts.com. Dunwray Communications Ltd registered this domain for notifications only, so that they are kept apart from our company mail. It is signed with DKIM (selector dn2611) and covered by our SPF record (_spf.dunwray.co.uk).\n" +
            "- The Play button goes through link.dunwray-alerts.com, which marks the message as heard, and then to the portal at portal.dunwray.co.uk as before.\n" +
            "- The subject line reads 'Voicemail from <caller> (<length>)'.\n\n" +
            "New option for administrators: Voicemail > Notification delivery > 'Email with link only'. The email then carries no audio file; your users sign in to the portal through your single sign-on to listen. Several housing customers asked for this after data protection reviews.\n\n" +
            "What you may need to do: tell your staff to expect the new sender, and if your mail system has an allow list entry for voicemail@dunwray.co.uk, add the new address next to it.\n\n" +
            "Your account manager is listed in the admin portal under Account > Contacts.\n\nDunwray Voice\nDunwray Communications Ltd, Manchester",
        },
      ],
    },
    businessRecords: [
      {
        spot: "e23",
        system: "ICT service management (change record)",
        title: "CHG0007731 Voicemail to email: link only, and the provider's new notification sender",
        fields: [
          { k: "Requested by", v: "e.tolliver@brackwater-homes.org.uk (ICT Infrastructure, telephony)" },
          { k: "Approved", v: "Change Advisory Board, 2026-12-01" },
          { k: "Reason", v: "DPIA DP-2026-031: tenants' voicemails (rent, repairs, support needs) were copied into staff mailboxes as WAV files; with link only the recordings stay in the provider's portal behind single sign-on and are deleted after 30 days" },
          { k: "Step 1", v: "Provider moves the tenant to its second notification platform on 2026-12-07 18:00 (sender voicemail@dunwray-alerts.com; provider notice of 2026-11-18)" },
          { k: "Step 2", v: "Dunwray admin portal: Voicemail > Notification delivery set to 'Email with link only'" },
          { k: "Step 3", v: "Test voicemail to ext. 2001 played through the enterprise application 'Dunwray Voice Portal' (single sign-on)" },
          { k: "Step 4", v: "Staff item in the ICT bulletin of 2026-12-04: 'Voicemail emails are changing on 7 December'" },
          { k: "Status", v: "Implemented 2026-12-07 18:25 GMT" },
        ],
      },
      {
        spot: "e24",
        system: "Dunwray Voice admin portal (tenant brackwater): settings audit",
        title: "Changes to voicemail settings, 2026-12-01 to 2026-12-08",
        fields: [
          { k: "2026-12-07 18:00:03 GMT", v: "system (Dunwray): tenant moved to notification platform 2; notification sender voicemail@dunwray-alerts.com; Play links through link.dunwray-alerts.com" },
          { k: "2026-12-07 18:12:41 GMT", v: "e.tolliver@brackwater-homes.org.uk (single sign-on, 192.0.2.41): Notification delivery changed from 'Email with audio attachment (WAV)' to 'Email with link only'" },
          { k: "2026-12-07 18:19:57 GMT", v: "e.tolliver@brackwater-homes.org.uk: test voicemail left for ext. 2001" },
        ],
      },
      {
        spot: "e25",
        system: "Dunwray Voice admin portal (tenant brackwater): voicemail log",
        title: "Ext. 2217 (Rosalind Ashgrove), 2026-12-07 and 2026-12-08",
        fields: [
          { k: "2026-12-07 16:19:58 GMT", v: "Caller +44 113 496 0154; length 0:44; message 3b81e0d4; notification 16:20:09 from voicemail@dunwray.co.uk with VM_441134960154_1619.wav; heard 16:31:12 on the desk phone" },
          { k: "2026-12-08 09:11:22 GMT", v: "Caller +44 113 496 0388; length 0:38; message 7f3a91c2; notification 09:12:04 from voicemail@dunwray-alerts.com, link only; link opened 09:31:40; playback started 09:31:55 in the portal player and stopped at 0:06, single sign-on user r.ashgrove@brackwater-homes.org.uk" },
        ],
      },
      {
        spot: "e26",
        system: "Microsoft Entra admin center (Enterprise applications)",
        title: "Dunwray Voice Portal",
        fields: [
          { k: "Application ID", v: PORTAL_APP_ID },
          { k: "Single sign-on", v: "SAML; Identifier (Entity ID) https://portal.dunwray.co.uk/saml/brackwater" },
          { k: "Reply URL (Assertion Consumer Service URL)", v: ACS },
          { k: "Sign on URL", v: "https://portal.dunwray.co.uk/sso/start?org=brackwater" },
          { k: "Assignment required", v: "Yes; group GRP-Telephony-Users (412 members)" },
          { k: "Created", v: "2024-02-19 by e.tolliver@brackwater-homes.org.uk" },
          { k: "Sign-ins on 2026-12-08 to 09:40", v: "37 users" },
        ],
      },
    ],
  },
};
