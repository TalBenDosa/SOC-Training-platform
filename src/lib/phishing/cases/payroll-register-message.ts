import type { PhishCase } from "../types";

const TENANT = "2caff5bf-7bfb-4964-af6e-05e6d04fafee";
const SUBJECT = "[Secure] Payroll register December 2026 and Christmas bonus";
const MSG_ID = "<csm3.20261208071544.7q4m2kd9xr31@env.cloisend.net>";
const ENV_ID = "CSM-7Q4M-2KD9-XR31";
const FILE = "CSM_Envelope_20261208T071544.html";
const HELP = "https://www.cloisend.com/help/open-envelope";
const OPEN = "https://open.cloisend.net/envelope/v3/open";
const OTP = "https://open.cloisend.net/envelope/v3/otp";
const CSS = "https://open.cloisend.net/static/env3.css";
const JS = "https://open.cloisend.net/static/env3.js";
const FILE_URL = `https://open.cloisend.net/envelope/v3/file/${ENV_ID}/1`;
const USER = "f.karavela";
const UPN = "f.karavela@kranoria.gr";
const HR = "s.lianidis@kranoria.gr";
const NB = "KRD-NB-0231";
const NB_IP = "10.31.6.44";
const EDGE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0";
const DKIM_KEY = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArTJNhQH0zcO09BgGws0G5oN+AAvL+jFsAaPrOp7/Jc5Fe6JgQ0TGlWH1ehCfzW2XLJNCLXV3Ed/mJ1G/SEeDq68G1NjLwDnuTUJeqIH1NAnP63Xdo/rg20ZbeK+DiFRPgYqbsQ0vn1/RAAycD/IYsqv2zoSxDqaK9pKEtzFi/OdM6eDJubVfzwzb2kiBYnEqZR7+59h76qI0vp9l9Vucw5ueq8BRXsSoUYRr2xwdZQeGfxIyzNooYoDSdk86NqVP5Sk/03WMr/m6PypXMAa8ifF23shIyu5wCji1VdubI40+OYmENLoD1C911ykpBFdIx3XBwDuwt2ZP69xua8XocwIDAQAB";
const CLEAN = [
  { engine: "Arclight" },
  { engine: "Vigilo" },
  { engine: "Northwatch" },
  { engine: "Kestrel" },
  { engine: "Bastion" },
];
const CLOISEND_NS = ["ns1.cloisend.net", "ns2.cloisend.net"];

/** An earlier payroll register from the processor to the HR manager, sent the same way (Cloisend Secure Mail). */
function earlier(o: { id: string; month: string; date: string; utcDay: string; utc: string; pf: string; t: number; qid: string; relay: string; relayIp: string; ca: string; caIp: string; stamp: string; envId: string; mailer: string; bh: string; b: string[]; sent: string; until: string }) {
  const msgId = `<csm3.${o.stamp}.${o.envId.replace(/^CSM-/, "").replace(/-/g, "").toLowerCase()}@env.cloisend.net>`;
  const subject = `[Secure] Payroll register ${o.month}`;
  return {
    id: o.id,
    from: "Eleni Papadrosou <e.papadrosou@misthoria.gr>",
    to: "Stavros Lianidis <s.lianidis@kranoria.gr>",
    date: o.date,
    subject,
    rawHeaders: `Received: from VI1PR04MB5926.eurprd04.prod.outlook.com (::1) by
 AS8PR04MB7719.eurprd04.prod.outlook.com with HTTPS; ${o.utcDay} ${o.utc}
 +0000
Received: from ${o.ca}.EURP190.PROD.OUTLOOK.COM (${o.caIp})
 by VI1PR04MB5926.eurprd04.prod.outlook.com (2603:10a6:803:e2::11) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10402.19; ${o.utcDay}
 ${o.utc} +0000
Received: from AMS0EPF000001B4.eurprd04.prod.outlook.com
 (2603:10a6:802:2b:cafe::4d) by ${o.ca}.outlook.office365.com
 (${o.caIp}) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10402.19 via Frontend Transport;
 ${o.utcDay} ${o.utc} +0000
Authentication-Results: spf=pass (sender IP is ${o.relayIp})
 smtp.mailfrom=cloisend.net; dkim=pass (signature was verified)
 header.d=misthoria.gr;dmarc=pass action=none
 header.from=misthoria.gr;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of cloisend.net designates
 ${o.relayIp} as permitted sender) receiver=protection.outlook.com;
 client-ip=${o.relayIp}; helo=${o.relay}; pr=C
Received: from ${o.relay} (${o.relayIp}) by
 AMS0EPF000001B4.mail.protection.outlook.com (10.167.16.211) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.10402.19
 via Frontend Transport; ${o.utcDay} ${o.utc} +0000
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=misthoria.gr; s=csm1;
	t=${o.t}; h=From:To:Subject:Date:Message-ID:MIME-Version:Content-Type;
	bh=${o.bh};
	b=${o.b.join("\n\t ")}
Received: from env-p3-04.int.cloisend.net (env-p3-04.int.cloisend.net [10.61.8.24])
	by ${o.relay} (Postfix) with ESMTP id ${o.qid}
	for <${HR}>; ${o.pf} +0000 (UTC)
From: Eleni Papadrosou <e.papadrosou@misthoria.gr>
To: Stavros Lianidis <${HR}>
Subject: ${subject}
Date: ${o.date}
Message-ID: ${msgId}
X-Mailer: ${o.mailer}
X-Cloisend-Envelope: ${o.envId}
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="csm3-${o.envId.slice(4, 8).toLowerCase()}-mx"
Return-Path: <bounce+${o.envId.replace(/^CSM-/, "").replace(/-/g, "").toLowerCase()}@cloisend.net>
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Exchange-AtpMessageProperties: SA|SL
X-Microsoft-Antispam: BCL:0;ARA:13230040|376014|82310400026;
X-Forefront-Antispam-Report:
 CIP:${o.relayIp};CTRY:NL;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:${o.relay};PTR:${o.relay};CAT:NONE;SFS:(13230040)(376014)(82310400026);DIR:INB;
X-MS-Exchange-CrossTenant-Id: ${TENANT}`,
    body:
      "Misthoria Payroll Services | Secure message\n\n" +
      "Eleni Papadrosou has sent you a secure message\n\n" +
      `From: Eleni Papadrosou <e.papadrosou@misthoria.gr>\nSubject: Payroll register ${o.month}\nSent: ${o.sent}\nOpens until: ${o.until}\n\n` +
      `The message and its files are in the attached envelope, CSM_Envelope_${o.stamp.slice(0, 8)}T${o.stamp.slice(8)}.html. Save it and open it in your web browser.\n` +
      "First time? In the envelope choose 'Email me a one-time code', or sign in with your Cloisend account if you have one.\n" +
      "If you were not expecting this message, check with the sender by the usual means before you open it.\n\n" +
      `Help with opening a secure message: ${HELP}\n\n` +
      `Sent by Misthoria Payroll Services with Cloisend Secure Mail. Cloisend B.V., Utrecht, the Netherlands.\nMessage ID ${o.envId}\n\n` +
      `Attachment: CSM_Envelope_${o.stamp.slice(0, 8)}T${o.stamp.slice(8)}.html`,
  };
}

export const case_: PhishCase = {
  id: "payroll-register-message",
  title: "Encrypted message with an envelope attachment",
  channel: "email",
  level: "advanced",
  org: { name: "Kranoria Dairy", sector: "Dairy producer (feta, yoghurt and milk, one plant and a cheese store)", country: "Greece", size: "about 380 staff", mailPlatform: "Exchange Online (EU region)", domain: "kranoria.gr" },
  brief:
    "f.karavela (Payroll Officer since November) reported the message below at 09:47 with the Report button. Her note: " +
    "'This is from our payroll bureau, but there is no text from Eleni in it, only an HTML file. I opened the file, it asked for a code, I asked for one, it came by email, I typed it in and the payroll register opened. " +
    "Afterwards I noticed the page was not on Misthoria's website. Is this how they send it, and was it safe to type the code?' " +
    `Her laptop is ${NB}. Attached: the web proxy log for her laptop this morning, a mail search for mail from Misthoria and from Cloisend since October, and the HR and processor records. Work the report and choose the response.`,
  artifact: {
    kind: "email",
    folder: "Reported",
    fromName: "Eleni Papadrosou",
    fromAddress: "e.papadrosou@misthoria.gr",
    fromSpot: "s1",
    to: `Fotini Karavela <${UPN}>`,
    date: "Tue 08/12/2026 09:15",
    dateSpot: "s3",
    senderLocation: { place: "Athens, Greece", tz: "EET/EEST (Europe/Athens)" },
    subject: SUBJECT,
    subjectSpot: "s2",
    clientBanners: [
      { spot: "s4", text: "EXTERNAL: This email came from outside Kranoria Dairy. Do not open links or attachments unless you know the sender and expected the message." },
    ],
    theme: { page: "#eef1f4", card: "#ffffff", text: "#1f2a37", muted: "#5b6675", link: "#2f4b6e", font: "sans", width: 580, border: true, headerBar: "#2f4b6e" },
    body: [
      { t: "logo", spot: "s5", brand: "Misthoria Payroll Services", color: "#2f4b6e", sub: "Secure message" },
      { t: "h", inl: [{ t: "spot", spot: "s6", text: "Eleni Papadrosou has sent you a secure message" }] },
      { t: "table", rows: [
        [["From"], [{ t: "spot", spot: "s7", text: "Eleni Papadrosou <e.papadrosou@misthoria.gr>" }]],
        [["Subject"], [{ t: "spot", spot: "s8", text: "Payroll register December 2026 and Christmas bonus" }]],
        [["Sent"], [{ t: "spot", spot: "s9", text: "Tue 08/12/2026 09:15" }]],
        [["Opens until"], [{ t: "spot", spot: "s10", text: "Thu 07/01/2027" }]],
      ] },
      { t: "p", inl: [{ t: "spot", spot: "s11", text: `The message and its files are in the attached envelope, ${FILE}. Save it and open it in your web browser.` }] },
      { t: "p", inl: [{ t: "spot", spot: "s12", text: "First time? In the envelope choose 'Email me a one-time code', or sign in with your Cloisend account if you have one." }] },
      { t: "p", inl: [{ t: "spot", spot: "s13", text: "If you were not expecting this message, check with the sender by the usual means before you open it." }] },
      { t: "small", inl: [{ t: "link", spot: "s14", text: "Help with opening a secure message", href: HELP }] },
      { t: "hr" },
      { t: "small", inl: [{ t: "spot", spot: "s15", text: "Sent by Misthoria Payroll Services with Cloisend Secure Mail. Cloisend B.V., Utrecht, the Netherlands." }] },
      { t: "small", inl: [{ t: "spot", spot: "s16", text: `Message ID ${ENV_ID}` }] },
    ],
    attachments: [
      {
        spot: "a1",
        name: FILE,
        size: "201 KB",
        mime: "text/html",
        sha256: "ddbcd45e64e6aceb87ed289c9d30bc9bd2d851bbc568147febe5c41c2ef4e191",
        analysis: {
          magic: "HTML document, UTF-8 text, 206,318 bytes",
          details: [
            "Meta generator: Cloisend Envelope Service 3.4. Title: 'Secure message'.",
            "Element textarea#csm-payload (hidden): 187,904 base64 characters; after base64: 140,928 bytes, first four bytes 'CSM3', byte entropy 7.99 bits per byte.",
            `Form csm-otp: POST ${OTP}; fields env_id (hidden, ${ENV_ID}), rcpt (hidden, ${UPN}); button 'Email me a one-time code'.`,
            `Form csm-open: POST ${OPEN}; fields env_id (hidden), rcpt (hidden), payload (hidden, filled from #csm-payload on submit), otp (text, maxlength 6, label 'One-time code'); button 'Open message'.`,
            "Password input fields: 0.",
            `External references: ${CSS} and ${JS}, both with an integrity (sha384) attribute.`,
            "Inline script, 2.3 KB, not minified: functions showExpiry(), fillPayload(), helpLink(). Calls to eval, Function, atob, document.write or location: 0.",
            `Host names in the file: open.cloisend.net, www.cloisend.com (link 'Help' to ${HELP}).`,
            "Hash lookup: unknown to Arclight, Vigilo, Northwatch, Kestrel and Bastion.",
          ],
          sandbox: [
            `Opened with msedge.exe 159 on Windows 11 from C:\\Users\\sandbox\\Downloads\\${FILE}`,
            `GET ${CSS}: 200, text/css, 9,412 bytes`,
            `GET ${JS}: 200, application/javascript, 31,077 bytes`,
            "Rendered: grey band 'Secure message'; From Eleni Papadrosou <e.papadrosou@misthoria.gr>; To f.karavela@kranoria.gr; Subject 'Payroll register December 2026 and Christmas bonus'; 'Opens until 07/01/2027'; text box 'One-time code'; buttons 'Email me a one-time code' and 'Open message'; link 'Sign in with a Cloisend account'.",
            "Hosts contacted: open.cloisend.net (198.51.100.74).",
            "Files written outside the browser cache: none. Child processes of msedge.exe: none.",
            "Run ended at the code prompt (the sandbox has no code to enter).",
          ],
        },
      },
    ],
    headerSpots: [
      { spot: "h1", header: "Authentication-Results", match: "spf=pass (sender IP is 198.51.100.72)" },
      { spot: "h2", header: "DKIM-Signature", match: "d=misthoria.gr" },
      { spot: "h3", header: "Received", match: "mta2.cloisend.net (198.51.100.72)" },
      { spot: "h4", header: "Return-Path", match: "bounce+7q4m2kd9xr31@cloisend.net" },
      { spot: "h5", header: "Message-ID", match: "csm3.20261208071544.7q4m2kd9xr31@env.cloisend.net" },
      { spot: "h6", header: "X-Mailer", match: "Cloisend Envelope Service 3.4" },
      { spot: "h7", header: "From", match: "Eleni Papadrosou <e.papadrosou@misthoria.gr>" },
      { spot: "h8", header: "Received", match: "env-p3-07.int.cloisend.net [10.61.8.27]" },
      { spot: "h9", header: "X-MS-Exchange-Organization-AuthAs", match: "Anonymous" },
      { spot: "h10", header: "X-Forefront-Antispam-Report", match: "SFV:NSPM" },
    ],
    reportedBy: `${UPN} via the Report button in the mail client, Tue 08/12/2026 09:47`,
    rawHeaders: `Received: from VI1PR04MB6283.eurprd04.prod.outlook.com (::1) by
 AS8PR04MB7719.eurprd04.prod.outlook.com with HTTPS; Tue, 8 Dec 2026 07:15:48
 +0000
Received: from VI1P190CA0027.EURP190.PROD.OUTLOOK.COM (2603:10a6:802:2b::15)
 by VI1PR04MB6283.eurprd04.prod.outlook.com (2603:10a6:803:e2::7) with
 Microsoft SMTP Server (version=TLS1_2,
 cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.10402.19; Tue, 8 Dec
 2026 07:15:48 +0000
Received: from AMS0EPF000001B4.eurprd04.prod.outlook.com
 (2603:10a6:802:2b:cafe::4d) by VI1P190CA0027.outlook.office365.com
 (2603:10a6:802:2b::15) with Microsoft SMTP Server (version=TLS1_3,
 cipher=TLS_AES_256_GCM_SHA384) id 15.20.10402.19 via Frontend Transport; Tue,
 8 Dec 2026 07:15:47 +0000
Received: from mta2.cloisend.net (198.51.100.72) by
 AMS0EPF000001B4.mail.protection.outlook.com (10.167.16.211) with Microsoft
 SMTP Server (version=TLS1_3, cipher=TLS_AES_256_GCM_SHA384) id 15.20.10402.19
 via Frontend Transport; Tue, 8 Dec 2026 07:15:47 +0000
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=misthoria.gr; s=csm1;
	t=1796714144; h=From:To:Subject:Date:Message-ID:MIME-Version:Content-Type;
	bh=FNI4BFE/2J5L2cqIKEXEEQ1Hg71Y4Y6Jq06ybyGl8vI=;
	b=eZWBUydjZBDtO6n+yOHWwxWrHju3I8Nghq65XZIXgJJ4hJl8bOi2wN8HbSOlNaGi
	 /G81SAA1L4uiB5vUD2VKSU+XyNCb2GNxFDYxIW2MKyoP8oL2IaVeC4t4CUCndiF6wA9Lpen
	 FTtylZMeyasOB44N9cO2Juw/MAhHUY1aYJ8l+7xM4nl0jCHW8etCBLordTrZ9FmWA0UaYjfH
	 xvvyNDG1DfX/XrTdzkiBvgAjK/kKh4UvmgAIQ/iii3ZB625Zre1PFjWNNL/lpHYqZrKVv3cJ
	 MajU4fHuWDHALVq5Agm2WbYglNpuxRtnxKFtQX1s2n2MPhnft//2NCZBbZtuA4Q==
Received: from env-p3-07.int.cloisend.net (env-p3-07.int.cloisend.net [10.61.8.27])
	by mta2.cloisend.net (Postfix) with ESMTP id 4jk9H62FgJzkZnG
	for <${UPN}>; Tue,  8 Dec 2026 07:15:46 +0000 (UTC)
From: Eleni Papadrosou <e.papadrosou@misthoria.gr>
To: Fotini Karavela <${UPN}>
Subject: ${SUBJECT}
Date: Tue, 08 Dec 2026 07:15:44 +0000
Message-ID: ${MSG_ID}
X-Mailer: Cloisend Envelope Service 3.4
X-Cloisend-Envelope: ${ENV_ID}
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="csm3-7q4m-mx"
Return-Path: <bounce+7q4m2kd9xr31@cloisend.net>
X-MS-Exchange-Organization-ExpirationStartTime: 08 Dec 2026 07:15:47.6120
 (UTC)
X-MS-Exchange-Organization-ExpirationStartTimeReason: OriginalSubmit
X-MS-Exchange-Organization-ExpirationInterval: 1:00:00:00.0000000
X-MS-Exchange-Organization-ExpirationIntervalReason: OriginalSubmit
X-MS-Exchange-Organization-Network-Message-Id:
 bf368e59-045a-4edc-ab50-08df54fb14a8
X-EOPAttributedMessage: 0
X-EOPTenantAttributedMessage: ${TENANT}:0
X-MS-Exchange-Organization-MessageDirectionality: Incoming
X-MS-PublicTrafficType: Email
X-MS-TrafficTypeDiagnostic:
 AMS0EPF000001B4:EE_|VI1PR04MB6283:EE_|AS8PR04MB7719:EE_
X-MS-Exchange-Organization-AuthSource:
 AMS0EPF000001B4.eurprd04.prod.outlook.com
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Office365-Filtering-Correlation-Id: bf368e59-045a-4edc-ab50-08df54fb14a8
X-MS-Exchange-AtpMessageProperties: SA|SL
X-MS-Exchange-Organization-SCL: 1
X-Microsoft-Antispam: BCL:0;ARA:13230040|376014|82310400026|1800799024;
X-Forefront-Antispam-Report:
 CIP:198.51.100.72;CTRY:NL;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mta2.cloisend.net;PTR:mta2.cloisend.net;CAT:NONE;SFS:(13230040)(376014)(82310400026)(1800799024);DIR:INB;
X-MS-Exchange-CrossTenant-OriginalArrivalTime: 08 Dec 2026 07:15:47.4031
 (UTC)
X-MS-Exchange-CrossTenant-Network-Message-Id: bf368e59-045a-4edc-ab50-08df54fb14a8
X-MS-Exchange-CrossTenant-Id: ${TENANT}
X-MS-Exchange-CrossTenant-AuthSource:
 AMS0EPF000001B4.eurprd04.prod.outlook.com
X-MS-Exchange-CrossTenant-AuthAs: Anonymous
X-MS-Exchange-CrossTenant-FromEntityHeader: Internet
X-MS-Exchange-Transport-CrossTenantHeadersStamped: VI1PR04MB6283
X-MS-Exchange-Transport-EndToEndLatency: 00:00:01.8817342
X-MS-Exchange-Processed-By-BccFoldering: 15.20.10402.019
X-Microsoft-Antispam-Mailbox-Delivery:
 ucf:0;jmr:0;auth:0;dest:I;ENG:(910001)(944506478)(944626604)(920097)(930097)(3100021)(140003);`,
    gateway: {
      mxHop: "AMS0EPF000001B4.mail.protection.outlook.com",
      stamp: `Authentication-Results: spf=pass (sender IP is 198.51.100.72)
 smtp.mailfrom=cloisend.net; dkim=pass (signature was verified)
 header.d=misthoria.gr;dmarc=pass action=none
 header.from=misthoria.gr;compauth=pass reason=100
Received-SPF: Pass (protection.outlook.com: domain of cloisend.net designates
 198.51.100.72 as permitted sender) receiver=protection.outlook.com;
 client-ip=198.51.100.72; helo=mta2.cloisend.net; pr=C`,
    },
  },
  tools: {
    people: [
      { user: "f.karavela", role: "Payroll officer since November (reported the message)" },
      { user: "s.lianidis", role: "HR and payroll officer" },
    ],
    urls: [
      {
        url: HELP,
        finalUrl: HELP,
        finalTitle: "Opening a secure message | Cloisend Help",
        httpRequests: [
          { method: "GET", url: HELP, status: 200, note: "text/html, 27,516 bytes; Server: nginx" },
          { method: "GET", url: "https://www.cloisend.com/assets/site.css", status: 200, note: "text/css, 14,083 bytes" },
        ],
        screenshotNote:
          "A help page on www.cloisend.com titled 'Opening a secure message'. Sections: 'Open the envelope file in your browser', 'One-time code or Cloisend account', 'The envelope will not open (forward it to open@cloisend.net for a link)'. " +
          "One line reads 'When you open it, the envelope sends the code you type and the encrypted message to open.cloisend.net, which unlocks it. You get the code by email, or you sign in with your Cloisend account.' Forms: 0.",
      },
      {
        url: OPEN,
        finalUrl: OPEN,
        finalTitle: "Open a secure message | Cloisend",
        formAction: OPEN,
        httpRequests: [
          { method: "GET", url: OPEN, status: 200, note: "text/html, 6,904 bytes; Server: nginx" },
          { method: "GET", url: CSS, status: 200, note: "text/css, 9,412 bytes" },
        ],
        screenshotNote:
          "A page with the heading 'Open a secure message' and the text 'Choose the envelope file (.html) you received to open it here.' One file field and a button 'Upload and open'. " +
          "Footer: 'Cloisend B.V.', 'Help', 'Privacy'. Forms: 1 (POST to /envelope/v3/open). Password fields: 0.",
      },
      {
        url: OTP,
        finalUrl: OTP,
        finalTitle: "405 Not Allowed",
        httpRequests: [
          { method: "GET", url: OTP, status: 405, note: "text/html, 182 bytes; Allow: POST; Server: nginx" },
        ],
        screenshotNote: "A plain page with the text '405 Not Allowed' and 'nginx'. Forms: 0.",
      },
      {
        url: CSS,
        finalUrl: CSS,
        httpRequests: [
          { method: "GET", url: CSS, status: 200, note: "text/css, 9,412 bytes; Cache-Control: max-age=86400" },
        ],
        screenshotNote: "A stylesheet (text/css), 9,412 bytes. Rules for .csm-band, .csm-card, .csm-code and .csm-button.",
      },
      {
        url: JS,
        finalUrl: JS,
        httpRequests: [
          { method: "GET", url: JS, status: 200, note: "application/javascript, 31,077 bytes; Cache-Control: max-age=86400" },
        ],
        screenshotNote:
          "A script file (application/javascript), 31,077 bytes, not minified. Functions requestCode(), openEnvelope(), showMessage(), saveFile(). " +
          "Request targets in the file: /envelope/v3/otp, /envelope/v3/open and /envelope/v3/file/ on https://open.cloisend.net. Host names in the file: open.cloisend.net.",
      },
    ],
    domains: [
      {
        domain: "misthoria.gr",
        registered: "2016-03-09",
        registrar: "Papaki Ltd.",
        registrant: "Misthoria Payroll Services I.K.E.",
        nameServers: ["ns1.misthoria.gr", "ns2.misthoria.gr"],
        mx: ["0 misthoria-gr.mail.protection.outlook.com"],
        spf: "v=spf1 include:spf.protection.outlook.com include:_spf.cloisend.net -all",
        dmarc: "v=DMARC1; p=quarantine; rua=mailto:dmarc@misthoria.gr",
        dkim: [{ selector: "csm1", cname: "csm1.misthoria-gr._domainkey.cloisend.net", record: `v=DKIM1; k=rsa; p=${DKIM_KEY}` }],
        a: ["192.0.2.146"],
        asn: "AS64781 (Draxenet Telecom S.A., GR)",
        lastSeen: "2026-12-08", reputation: CLEAN,
        categories: ["Business and Economy", "Finance"],
        firstSeen: "2016-04-02",
        cert: {
          issuer: "Sectigo Public Server Authentication CA DV R36",
          subject: "CN=misthoria.gr",
          san: ["misthoria.gr", "www.misthoria.gr"],
          notBefore: "2026-08-03",
          notAfter: "2027-02-18",
          ctFirstSeen: "2026-08-03",
        },
      },
      {
        domain: "cloisend.net",
        registered: "2013-05-21",
        a: ["198.51.100.74"],
        asn: "AS64780 (Cloisend B.V., NL)",
        registrar: "Realtime Register B.V.",
        registrant: "Cloisend B.V.",
        nameServers: CLOISEND_NS,
        mx: ["10 mx1.cloisend.net", "20 mx2.cloisend.net"],
        spf: "v=spf1 include:_spf.cloisend.net -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc-reports@cloisend.net",
        lastSeen: "2026-12-08", reputation: CLEAN,
        categories: ["Information Technology", "Business and Economy"],
        firstSeen: "2013-06-02",
      },
      {
        domain: "_spf.cloisend.net",
        spf: "v=spf1 ip4:198.51.100.71 ip4:198.51.100.72 -all",
        firstSeen: "2013-06-02", lastSeen: "2026-12-08", reputation: CLEAN,
        categories: ["Email infrastructure"],
      },
      {
        domain: "open.cloisend.net",
        a: ["198.51.100.74"],
        asn: "AS64780 (Cloisend B.V., NL)",
        lastSeen: "2026-12-08", reputation: CLEAN,
        categories: ["Information Technology", "Business and Economy"],
        firstSeen: "2016-09-12",
        cert: {
          issuer: "Sectigo Public Server Authentication CA OV R36",
          subject: "CN=open.cloisend.net, O=Cloisend B.V., L=Utrecht, C=NL",
          san: ["open.cloisend.net"],
          notBefore: "2026-09-29",
          notAfter: "2027-04-16",
          ctFirstSeen: "2026-09-29",
        },
      },
      {
        domain: "cloisend.com",
        registered: "2011-10-04",
        registrar: "Realtime Register B.V.",
        registrant: "Cloisend B.V.",
        nameServers: CLOISEND_NS,
        mx: ["10 mx1.cloisend.net", "20 mx2.cloisend.net"],
        spf: "v=spf1 include:_spf.cloisend.net -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc-reports@cloisend.net",
        a: ["198.51.100.73"],
        asn: "AS64780 (Cloisend B.V., NL)",
        lastSeen: "2026-12-08", reputation: CLEAN,
        categories: ["Information Technology"],
        firstSeen: "2011-11-20",
        cert: {
          issuer: "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
          subject: "CN=www.cloisend.com, O=Cloisend B.V., L=Utrecht, C=NL",
          san: ["www.cloisend.com", "cloisend.com"],
          notBefore: "2026-07-14",
          notAfter: "2027-01-29",
          ctFirstSeen: "2026-07-14",
        },
      },
      {
        domain: "kranoria.gr",
        registered: "2004-06-17",
        registrar: "Papaki Ltd.",
        registrant: "Kranoria Dairy S.A.",
        nameServers: ["ns1.kranoria.gr", "ns2.kranoria.gr"],
        mx: ["0 kranoria-gr.mail.protection.outlook.com"],
        spf: "v=spf1 include:spf.protection.outlook.com -all",
        dmarc: "v=DMARC1; p=quarantine; rua=mailto:dmarc@kranoria.gr",
        firstSeen: "2004-06-20", lastSeen: "2026-12-08", reputation: CLEAN,
        categories: ["Food and Drink", "Business and Economy"],
      },
    ],
    ips: [
      {
        ip: "198.51.100.72",
        asn: "AS64780 (Cloisend B.V.)",
        country: "Netherlands",
        rdns: "mta2.cloisend.net",
        category: "Email (transactional)", sharedDomains: 0, reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch", note: "Outbound mail relay of an email encryption service" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
      },
      { ip: "198.51.100.71", asn: "AS64780 (Cloisend B.V.)", country: "Netherlands", rdns: "mta1.cloisend.net", category: "Email (transactional)", sharedDomains: 0, reputation: CLEAN },
      { ip: "198.51.100.74", asn: "AS64780 (Cloisend B.V.)", country: "Netherlands", rdns: "open-lb2.cloisend.net", category: "Business network", sharedDomains: 1, reputation: CLEAN },
      { ip: "192.0.2.146", asn: "AS64781 (Draxenet Telecom S.A.)", country: "Greece", rdns: "web146.hosting.draxenet.gr", category: "Hosting", sharedDomains: 96, reputation: CLEAN },
    ],
    proxyTz: "EET (UTC+2)",
    proxyLogs: [
      { spot: "e5", time: "2026-12-08 09:38:12", user: USER, host: NB, clientIp: NB_IP, method: "GET", url: CSS, status: 200, bytes: 9628, action: "allowed", userAgent: EDGE, category: "Information Technology" },
      { spot: "e6", time: "2026-12-08 09:38:12", user: USER, host: NB, clientIp: NB_IP, method: "GET", url: JS, status: 200, bytes: 31296, action: "allowed", userAgent: EDGE, category: "Information Technology" },
      { spot: "e7", time: "2026-12-08 09:38:31", user: USER, host: NB, clientIp: NB_IP, method: "POST", url: OTP, status: 200, bytes: 1204, requestBytes: 164, action: "allowed", userAgent: EDGE, category: "Information Technology" },
      { spot: "e8", time: "2026-12-08 09:39:02", user: USER, host: NB, clientIp: NB_IP, method: "POST", url: OPEN, status: 200, bytes: 23881, requestBytes: 201734, action: "allowed", userAgent: EDGE, category: "Information Technology" },
      { spot: "e9", time: "2026-12-08 09:39:40", user: USER, host: NB, clientIp: NB_IP, method: "GET", url: FILE_URL, status: 200, bytes: 74112, referer: OPEN, action: "allowed", userAgent: EDGE, category: "Information Technology" },
      { spot: "e10", time: "2026-12-08 09:44:20", user: USER, host: NB, clientIp: NB_IP, method: "GET", url: "https://www.misthoria.gr/", status: 200, bytes: 38205, action: "allowed", userAgent: EDGE, category: "Business and Economy" },
    ],
    mailboxSearch: {
      tz: "EET/EEST (Europe/Athens)",
      rows: [
        { spot: "e1", time: "2026-12-08 09:15:47", recipient: UPN, sender: "e.papadrosou@misthoria.gr", subject: SUBJECT, status: "Delivered (Inbox)", messageId: MSG_ID },
        { spot: "e2", time: "2026-12-08 09:38:33", recipient: UPN, sender: "no-reply@cloisend.net", subject: "Your one-time code for a secure message", status: "Delivered (Inbox)", messageId: "<otp.20261208073832.7q4m2kd9xr31@env.cloisend.net>" },
        { spot: "e3", time: "2026-11-06 10:12:21", recipient: HR, sender: "e.papadrosou@misthoria.gr", subject: "[Secure] Payroll register November 2026", status: "Delivered (Inbox)", messageId: "<csm3.20261106081218.3hjt8wq2lm64@env.cloisend.net>", open: "m1" },
        { spot: "e4", time: "2026-10-07 10:05:34", recipient: HR, sender: "e.papadrosou@misthoria.gr", subject: "[Secure] Payroll register October 2026", status: "Delivered (Inbox)", messageId: "<csm3.20261007070531.9fda1vkepn07@env.cloisend.net>", open: "m2" },
      ],
      messages: [
        earlier({
          id: "m1", month: "November 2026", date: "Fri, 06 Nov 2026 08:12:18 +0000", utcDay: "Fri, 6 Nov 2026", utc: "08:12:21", pf: "Fri,  6 Nov 2026 08:12:19", t: 1793952738,
          qid: "4jLX375VQSzjZRn", relay: "mta2.cloisend.net", relayIp: "198.51.100.72", ca: "VI1P190CA0013", caIp: "2603:10a6:802:2b::7",
          stamp: "20261106081218", envId: "CSM-3HJT-8WQ2-LM64", mailer: "Cloisend Envelope Service 3.4",
          bh: "h5czgyZdWqPt2HOsECT2Bgu56blSS95QHM9Vf6s3j/I=",
          b: ["cB46x4ZGyvRNdWk5000p341UU45ARizL8j4vtMtqNArSINhF3WFtSN2jTLkK", "qA6MSxR8lOwXeoIvlggKkbepjbS72/S8I9PNTNDD6kL3UIVdQgN3cWhwdUdiUn+U9MThRBHN", "A3AK7lfngEJTWTBEwKE18dDIo665sxtABC6tRv1/QB61po9k6qvRPobaUB8E+cdiqZq54swD", "/P+2QVnCImUHH/gDSbCVTCSRseEaDlct81o1jjKqHO2co4qJBkcy1jQ+2ARV2vB4sM7hlB42", "NU9SNoYjb/VXRuEM/osfQnUuWy7v/hU8In8R3wRqOw8MLtyRF/b6ZCtPu70aRGchOg=="],
          sent: "Fri 06/11/2026 10:12", until: "Sun 06/12/2026",
        }),
        earlier({
          id: "m2", month: "October 2026", date: "Wed, 07 Oct 2026 07:05:31 +0000", utcDay: "Wed, 7 Oct 2026", utc: "07:05:34", pf: "Wed,  7 Oct 2026 07:05:32", t: 1791356731,
          qid: "4j03zw0dQnzhhnq", relay: "mta1.cloisend.net", relayIp: "198.51.100.71", ca: "VI1P190CA0051", caIp: "2603:10a6:802:2b::29",
          stamp: "20261007070531", envId: "CSM-9FDA-1VKE-PN07", mailer: "Cloisend Envelope Service 3.3",
          bh: "rd2utY18BvJj8GCVR0a0StCVnkX/k4z+zMFSS9TiaYs=",
          b: ["PFniTnEfBRFOuWVKSc1MSEl9l1rsiBbCketmGSxZvD8ujntlsPULT08RgQfA", "SARj0/VAdxs9ml3lzT4Hew6K13eIeL1I/zTbipTiO0Splox9L9rJogU3f+WGzqL6dYVlkDvI", "eaOqpujBu/9jmCJXuEyHEYkM95txywv7DAFdjhK3W/lAvm7j7FPb+gX2F4vGlMktCuSc8/n7", "MrvuyXpmq2GvGfLwgRF+Obrv+fRzOP1xg2zqi71Evd/VvX1df7JHjyEe7cnQe5JyFv6I8aAh", "LYc91eM9VY/wPKHp7XbekwZHQbiBI8hjiV+Uv0xW5dQKdw6DFKcDOaPDBH9XD7TG7Q=="],
          sent: "Wed 07/10/2026 10:05", until: "Fri 06/11/2026",
        }),
      ],
    },
    businessRecords: [
      {
        spot: "e11",
        system: "Processor register (GDPR records of processing)",
        title: "Misthoria Payroll Services I.K.E., Athens: payroll processing",
        fields: [
          { k: "Service", v: "Monthly payroll, payslips, social insurance filings, Christmas and Easter bonus calculation for about 380 staff" },
          { k: "Agreement", v: "Payroll services agreement no. 2024/02 from 2024-02-01; data processing agreement no. 2024/03 (GDPR Article 28), signed 2024-01-22" },
          { k: "DPA Annex 2, transfer of payroll files", v: "'Payroll registers, payslips and bonus calculations are sent by the processor as Cloisend Secure Mail messages: an encrypted envelope file attached to the email, opened on open.cloisend.net with a one-time code or a Cloisend account. Files are not sent as plain email attachments.'" },
          { k: "Processor contact", v: "Eleni Papadrosou, Payroll Accountant, e.papadrosou@misthoria.gr" },
          { k: "Recipients at Kranoria Dairy", v: "s.lianidis@kranoria.gr (HR Manager) until 2026-11-30; f.karavela@kranoria.gr (Payroll Officer) from 2026-12-01, request REQ-2026-0412" },
          { k: "Monthly delivery", v: "Payroll register by the 8th of each month; December: register and Christmas bonus calculation by 2026-12-08" },
          { k: "Last review", v: "2026-03-10, Data Protection Officer" },
        ],
      },
      {
        spot: "e12",
        system: "HR service desk",
        title: "REQ-2026-0412 Payroll register recipient change",
        fields: [
          { k: "Requested by", v: "s.lianidis@kranoria.gr (HR Manager), 2026-11-25 11:02" },
          { k: "Request", v: "From the December 2026 payroll run, Misthoria sends the payroll register and the bonus files to f.karavela@kranoria.gr (Payroll Officer since 2026-11-02) instead of s.lianidis@kranoria.gr" },
          { k: "Work note 2026-11-26 09:40", v: "s.lianidis: called Eleni Papadrosou at Misthoria on the number in the agreement. She changed the recipient in their Cloisend address book for the December run. Fotini has no Cloisend account yet, so her first envelope opens with a one-time code sent by email unless she creates an account." },
          { k: "Status", v: "Closed 2026-11-26 09:44" },
        ],
      },
    ],
  },
};
