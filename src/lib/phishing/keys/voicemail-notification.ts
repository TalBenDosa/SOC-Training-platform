import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "voicemail-notification",
  verdict: "malicious",
  summary:
    "Malware delivery dressed as a voicemail notice. The mail looks like our own telephony, but it was sent from the hijacked webmail account of a small Swiss real-estate firm, " +
    "which is why SPF, DKIM and DMARC all pass: they pass for alpenrand-immobilien.ch, not for QuantumBank. The .html attachment carries a base64 ISO that JavaScript rebuilds " +
    "inside the browser and saves to Downloads (HTML smuggling), so the proxy never sees a download. The Play button leads to the same page, but only for real victims: " +
    "msg.voxpath-relay.com sends the sandbox (hosting IP) to the genuine www.quantumbank.ch, while the reporter's browser was sent to media.helioport-media.com and received a 1.48 MB page, " +
    "the size of the smuggling attachment. The ISO holds an LNK that runs rundll32 on a hidden DLL, which then beacons to a domain registered nine days ago. " +
    "The reporter double-clicked the downloaded file, and WKS-QB-033 has been beaconing since 08:24: this is an endpoint incident, not just a mail.",
  indicators: [
    {
      spots: ["a1"], type: "risky_attachment", weight: "required",
      explain: "A voicemail does not arrive as an .html file. An HTML attachment can run script in the browser and build any file locally.",
      proof: "Attachment tool: 1.4 MB script with a base64 blob decoded to VM_0812.iso and saved through a scripted <a download> click.",
    },
    {
      spots: ["a1"], type: "malicious_hash", weight: "required",
      explain: "The HTML is already known as a smuggler and the ISO, LNK and DLL it drops are the hashes to block on every endpoint.",
      proof: "Attachment tool: hash lookup Arclight malicious, Kestrel suspicious; sandbox shows the LNK running rundll32 on vm.dll and C2 traffic.",
    },
    {
      spots: ["s1", "h1"], type: "display_name_spoof", weight: "required",
      explain: "The display name says QuantumBank Voice, the address is info@ a real-estate firm. Mail clients show the name first; the address is what was really used.",
      proof: "Headers: From and DKIM d= are alpenrand-immobilien.ch; the first hop is a Roundcube webmail HTTP POST from 203.0.113.104, not a phone system.",
    },
    {
      spots: ["s4", "h2"], type: "external_origin", weight: "required",
      explain: "Our voicemail is delivered inside the tenant by our cloud phone system. This message came from the internet through a Swiss hosting relay.",
      proof: "Headers: X-MS-Exchange-Organization-AuthAs Anonymous, CrossTenant-FromEntityHeader Internet, first hop mx-out02.helvenmail.ch.",
    },
    {
      spots: ["s16"], type: "new_domain", weight: "required",
      explain: "The Play button points at msg.voxpath-relay.com, registered two days ago. Our sandbox was sent to the genuine www.quantumbank.ch and saw nothing, but the proxy log shows that m.huber's browser was sent somewhere else: " +
        "media.helioport-media.com, which returned a 1,482,915-byte page, the size of the smuggling attachment, and from 08:24 the same domain receives POSTs every minute. The link judges who is asking (hosting IP versus office user) and cloaks itself from scanners.",
      proof: "WHOIS voxpath-relay.com registered 2026-12-06; URL tool: sandbox 302 to www.quantumbank.ch; Proxy logs: 08:19:37 GET msg.voxpath-relay.com 302, 08:19:38 GET media.helioport-media.com/vm/0812/play.html 200 (1,482,915 bytes), 08:24:06 onwards POST cdn-sync.helioport-media.com/api/v2/check.",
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
      spots: ["h5"], type: "brand_inconsistency", weight: "bonus",
      explain: "A bank telephony system does not send through a hosting provider's Roundcube webmail.",
      proof: "User-Agent: Roundcube Webmail/1.6.9; first Received hop is an HTTP POST from 203.0.113.104.",
    },
  ],
  decoys: [
    { spot: "h3", explain: "192.0.2.21 is the Swiss relay inside spf.helvenmail.ch, which alpenrand-immobilien.ch includes, so SPF passes. It says nothing about whether the account was hijacked." },
    { spot: "h6", explain: "The DKIM signature is the firm's own (key at hm2024._domainkey.alpenrand-immobilien.ch) and verifies: the hosting provider signs every mail sent through its webmail, including a hijacked one." },
    { spot: "s8", explain: "A normal Zurich number. Caller numbers in a notification prove nothing either way." },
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
    dmarcPass: true,
    explain:
      "Sending IP: 'Received: from mx-out02.helvenmail.ch (192.0.2.21)' is the hop into Microsoft. Below it, webmail.helvenmail.ch (192.0.2.22) handed the mail to the relay for an authenticated sender, and the lowest hop is the HTTP POST from 203.0.113.104 to Roundcube. " +
      "SPF: Return-Path info@alpenrand-immobilien.ch; TXT alpenrand-immobilien.ch is 'include:spf.helvenmail.ch', which lists 192.0.2.16/29 (holds .21): pass, aligned. " +
      "DKIM: d=alpenrand-immobilien.ch s=hm2024, key published, verifies, aligned. DMARC: _dmarc.alpenrand-immobilien.ch p=none, both aligned: pass. " +
      "The checks prove the real-estate firm's mailbox sent it. QuantumBank (p=reject) is only in the display name, which no check looks at.",
  },
  actions: {
    required: ["isolate_host", "block_hash", "purge_mailboxes", "block_url", "check_clicks"],
    wrong: ["release_message", "mark_spam"],
  },
  reference:
    "HTML smuggling delivering ISO and LNK loaders: Microsoft Threat Intelligence 'HTML smuggling surges' (Nov 2021); Qakbot and IcedID voicemail and ISO/LNK campaigns (Proofpoint, 2022); links that send scanners to the impersonated brand's real site through a traffic distribution system (Proofpoint reporting on TDS use, 2022 to 2024).",
};
