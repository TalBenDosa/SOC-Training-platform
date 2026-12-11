import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "voicemail-notification",
  verdict: "malicious",
  summary:
    "Malware delivery dressed as a voicemail notice. The mail looks like our own telephony, but it was sent from the hijacked webmail account of a small Swiss real-estate firm, " +
    "which is why SPF, DKIM and DMARC all pass: they pass for alpenrand-immobilien.ch, not for Brunnmatt Broker. The .svg attachment is not a picture: it carries a base64 ZIP that its JavaScript rebuilds " +
    "inside the browser and saves to Downloads (SVG smuggling, a form of HTML smuggling widely used in 2025 and 2026), so the proxy never sees a download. The Play button leads to the same page, but only for real victims: " +
    "msg.voxpath-relay.com sends the sandbox (hosting IP) to the genuine www.brunnmatt-broker.ch, while the reporter's browser was sent to media.helioport-media.com and received a 1.48 MB page " +
    "that dropped the same VM_0812.zip: the EDR timeline shows the ZIP written to Downloads at 08:19:40 with the hash of the archive decoded from the attachment. The ZIP holds one shortcut that starts a hidden PowerShell, which cuts a DLL out of data appended to the ZIP and runs it with rundll32; the DLL beacons to a domain registered nine days ago. " +
    "Mark-of-the-Web did its job and showed a security warning, but a warning is not a block: the reporter clicked Open, a scheduled task (HelioMediaSync) now restarts the DLL at every logon, and WKS-BB-033 has been beaconing since 08:24: this is an endpoint incident, not just a mail.",
  indicators: [
    {
      spots: ["a1"], type: "risky_attachment", weight: "required",
      explain: "A voicemail does not arrive as an image file. An .svg is XML that can carry JavaScript: opened in the browser it can run script and build any file locally.",
      proof: "Attachment tool: SVG with a 1.4 MB script; a base64 blob decoded to VM_0812.zip and saved through a scripted <a download> click.",
    },
    {
      spots: ["a1", "e5", "e7"], type: "malicious_hash", weight: "required",
      explain: "The SVG is already known as a smuggler, and the ZIP, LNK and DLL it drops are the hashes to block on every endpoint.",
      proof: "Attachment tool: hash lookup Arclight detected, Kestrel suspicious; EDR timeline: the same ZIP hash (ee232de5...) in Downloads and vmsvc.dll (da150313...) written by PowerShell; sandbox shows the LNK starting PowerShell, rundll32 on vmsvc.dll and C2 traffic.",
    },
    {
      spots: ["s1", "h1"], type: "display_name_spoof", weight: "required",
      explain: "The display name says Brunnmatt Voice, the address is info@ a real-estate firm. Mail clients show the name first; the address is what was really used.",
      proof: "Headers: From and DKIM d= are alpenrand-immobilien.ch; the first hop is a Roundcube webmail HTTP POST from 203.0.113.104, not a phone system.",
    },
    {
      spots: ["s4", "h2"], type: "external_origin", weight: "required",
      explain: "Our voicemail is delivered inside the tenant by our cloud phone system. This message came from the internet through a Swiss hosting relay.",
      proof: "Headers: X-MS-Exchange-Organization-AuthAs Anonymous, CrossTenant-FromEntityHeader Internet, first hop mx-out02.helvenmail.ch.",
    },
    {
      spots: ["s16", "e1"], type: "new_domain", weight: "required",
      explain: "The Play button points at msg.voxpath-relay.com, registered two days ago. Our sandbox was sent to the genuine www.brunnmatt-broker.ch and saw nothing, but the proxy log shows that c.zwyssig's browser was sent somewhere else: " +
        "media.helioport-media.com, which returned a 1,482,915-byte page that wrote VM_0812.zip to Downloads (same hash as the archive inside the attachment), and from 08:24 the same domain receives POSTs every minute. The link judges who is asking (hosting IP versus office user) and cloaks itself from scanners.",
      proof: "WHOIS voxpath-relay.com registered 2026-12-06; URL tool: sandbox 302 to www.brunnmatt-broker.ch; Proxy logs: 08:19:37 GET msg.voxpath-relay.com 302, 08:19:38 GET media.helioport-media.com/vm/0812/play.html 200 (1,482,915 bytes), 08:24:06 onwards POST cdn-sync.helioport-media.com/api/v2/check.",
    },
    {
      spots: ["s12", "s16"], type: "call_to_action", weight: "bonus",
      explain: "Everything in the mail leads to one action: open the attachment.",
    },
    {
      spots: ["s12"], type: "unusual_request", weight: "bonus",
      explain: "Real voicemail notifications let you play the message in the company phone app or by phone. 'Play it in your browser from an attachment' is not how our system works.",
    },
    {
      spots: ["h5"], type: "sending_software", accept: ["brand_inconsistency"], weight: "bonus",
      explain: "A broker's telephony system does not send through a hosting provider's Roundcube webmail: the mailer in the headers is a webmail client typed into by a person.",
      proof: "User-Agent: Roundcube Webmail/1.6.9; first Received hop is an HTTP POST from 203.0.113.104.",
    },
    {
      spots: ["e1", "e2"], type: "cloaking", weight: "bonus",
      explain: "The same Play link gave our sandbox the genuine homepage and gave c.zwyssig's office browser a 1.48 MB page on another domain. A link that answers differently depending on who asks is hiding its payload from scanners.",
      proof: "URL tool: 302 to www.brunnmatt-broker.ch from the sandbox; Proxy logs 08:19:37 and 08:19:38: the same link led WKS-BB-033 to media.helioport-media.com/vm/0812/play.html (1,482,915 bytes).",
    },
    {
      spots: ["e6", "e7", "e14", "e15", "e8", "e3", "e11", "e12", "e13"], type: "payload_ran", weight: "required",
      explain: "The payload ran: explorer.exe started a hidden PowerShell, which wrote a DLL and started rundll32; a scheduled task was created to start it again at logon, and the host connected out to the new domain and has POSTed to it every minute since. Every row of that chain proves it. This is an endpoint incident now.",
      proof: "EDR timeline 08:23:51 powershell.exe -w hidden (parent explorer.exe), 08:23:53 vmsvc.dll written, 08:23:54 rundll32.exe vmsvc.dll, 08:23:55 task HelioMediaSync, 08:24:06 ConnectionSuccess 203.0.113.117:443; Proxy logs: POST cdn-sync.helioport-media.com/api/v2/check at 08:24:06, 08:25:06, 08:26:07 and 08:27:06.",
    },
    {
      spots: ["h7"], type: "odd_timing", accept: ["sending_software"], weight: "bonus",
      explain: "Odd location: the webmail session that wrote this mail came from 203.0.113.104, a cloud server in the Netherlands, not from a Swiss real-estate office, and that address logs in to many unrelated small-business mailboxes. That is a stolen webmail password in use, not a phone system.",
      proof: "Received: from [203.0.113.104] by webmail.helvenmail.ch with HTTP (HTTP/1.1 POST); IP tool: 203.0.113.104 AS64548, Netherlands.",
    },
    {
      spots: ["e2", "e9", "e3", "e11", "e12", "e13", "e8"], type: "bad_reputation", weight: "bonus",
      explain: "helioport-media.com, the domain the cloaked link sent the browser to and the DLL now calls, is already listed by intel: one engine has seen DLLs from sandboxes POST to it, another sees connections every 60 seconds from several customer networks.",
      proof: "Domain lookup helioport-media.com: Arclight malicious, Northwatch suspicious; registered 2026-11-29.",
    },
  ],
  decoys: [
    { spot: "h3", explain: "192.0.2.21 is the Swiss relay inside spf.helvenmail.ch, which alpenrand-immobilien.ch includes, so SPF passes. It says nothing about whether the account was hijacked." },
    { spot: "h6", explain: "The DKIM signature is the firm's own (key at hm2024._domainkey.alpenrand-immobilien.ch) and verifies: the hosting provider signs every mail sent through its webmail, including a hijacked one." },
    { spot: "s8", explain: "A London number. Clients call from anywhere; caller numbers in a notification prove nothing either way." },
    { spot: "s6", explain: "Copying our name and colours is free. The logo is neither proof of trust nor a tell on its own." },
  ],
  auth: {
    sendingIp: "192.0.2.21",
    envelopeDomain: "alpenrand-immobilien.ch",
    fromDomain: "alpenrand-immobilien.ch",
    dkimDomain: "alpenrand-immobilien.ch",
    spfAuthorizes: true,
    dkimValid: true,
    spfAligned: true,
    dkimAligned: true,
    dmarcPolicy: "none",
    dmarcResult: "pass",
    explain:
      "Sending IP: 'Received: from mx-out02.helvenmail.ch (192.0.2.21)' is the hop into Microsoft. Below it, webmail.helvenmail.ch (192.0.2.22) handed the mail to the relay for an authenticated sender, and the lowest hop is the HTTP POST from 203.0.113.104 to Roundcube. " +
      "SPF: Return-Path info@alpenrand-immobilien.ch; TXT alpenrand-immobilien.ch is 'include:spf.helvenmail.ch', which lists 192.0.2.16/29 (holds .21): pass, aligned. " +
      "DKIM: d=alpenrand-immobilien.ch s=hm2024, key published, verifies, aligned. DMARC (RFC 9989): _dmarc.alpenrand-immobilien.ch p=none, both aligned: pass. " +
      "The checks prove the real-estate firm's mailbox sent it. Brunnmatt Broker (p=reject) is only in the display name, which no check looks at.",
  },
  actions: {
    required: [
      { action: "isolate_host", targets: ["WKS-BB-033"] },
      "block_hash",
      "purge_mailboxes",
      { action: "block_url", targets: ["helioport-media.com", "voxpath-relay.com"] },
      { action: "reset_credentials", targets: ["c.zwyssig"] },
      "check_clicks",
    ],
    wrong: ["release_message", "mark_spam"],
  },
  scope: {
    recipients: ["c.zwyssig@brunnmatt-broker.ch", "compliance@brunnmatt-broker.ch", "r.lauber@brunnmatt-broker.ch", "p.egli@brunnmatt-broker.ch", "d.frei@brunnmatt-broker.ch", "risk@brunnmatt-broker.ch", "a.bachmann@brunnmatt-broker.ch", "n.kaelin@brunnmatt-broker.ch", "j.schnyder@brunnmatt-broker.ch"],
    accounts: ["c.zwyssig"],
    hosts: ["WKS-BB-033"],
  },
  skills: ["SVG and HTML smuggling", "ZIP and LNK delivery chains", "Mark-of-the-Web is a warning, not a block", "Display name versus sending address", "Authentication passes on a compromised sender", "Links that show the sandbox a different page", "Scoping after a file was opened"],
  reference:
    "SVG smuggling with voicemail lures: INKY / Kaseya 'Fake voicemails, real malware: inside a 26,000-email SVG smuggling campaign' (2026); SVG attachments that write a ZIP: IBM X-Force 'Weaponized SVGs' (2025) and ESET on SVG-to-AsyncRAT (2025); " +
    "ZIP archives with LNK shortcuts that start PowerShell and rundll32: Check Point Research 'ZipLine' (Aug 2025), Blackpoint 'Paperwork to Payload' (2025); links that send scanners to the impersonated brand's real site through a traffic distribution system (Proofpoint reporting on TDS use, 2022 to 2024).",
};
