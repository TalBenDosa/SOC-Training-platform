import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "voicemail-notification",
  verdict: "malicious",
  summary:
    "Malware delivery dressed as our own voicemail notice. Brunnmatt's real notices come from the cloud telephony provider: 'Brunnmatt Voice <voicemail@rufvera.ch>', sent by Rufvera's notification platform through mta1.rufvera.ch, with a WAV recording attached and a Play link to voice.rufvera.ch (three of them are in the mail search). " +
    "This one copies the display name, the layout and the wording, but it was typed into the hijacked webmail account of felsrain.ch, an old Swiss real-estate firm, from a cloud server in the Netherlands. SPF, DKIM and DMARC all pass, for felsrain.ch, and our stamp shows exactly that; nothing on the reading pane says which domain our voicemail really uses. " +
    "Put the message next to its genuine twins and it falls apart: another sender domain, a Roundcube webmail hop instead of Rufvera's relay, a Roundcube Message-ID instead of Rufvera's vm.<time>.<mailbox> form, no recording attached, a Play link to a domain registered two days ago instead of voice.rufvera.ch. " +
    "The Play link cloaks itself: msg.voxpath-relay.com sends our sandbox to the genuine www.brunnmatt-broker.ch, while the reporter's browser was sent to media.helioport-media.com and received a 1.48 MB page whose script rebuilds a base64 ZIP in the browser and saves it to Downloads (HTML smuggling: the file never crosses the proxy or the mail filter as a file). Opened directly from the proxy row, that page shows the whole chain: VM_0812.zip with one shortcut and data appended after the archive. " +
    "Her EDR timeline shows the rest: a hidden PowerShell from the shortcut, a DLL cut out of data appended to the ZIP, rundll32, a scheduled task (HelioMediaSync) and a beacon every minute since 08:24. Mark-of-the-Web showed a warning; a warning is not a block. WKS-BB-033 is an endpoint incident now. " +
    "And an identity incident: at 08:27:06 the beacon got a larger answer, three seconds later rundll32 started BrowserCore.exe (the Windows helper that hands a browser the sign-in cookie made from the device's Primary Refresh Token), and the next beacon sent 3,418 bytes out. " +
    "At 08:29:41 Entra logged an interactive sign-in for c.zwyssig from 203.0.113.117, the C2 server's own address in Sofia, with a Chrome 131 browser, in her own session id and carrying her workstation's device claim (WKS-BB-033, compliant, the same Entra device ID fce409d1-... as the EDR timeline), so MFA and the compliant-device rule were satisfied; it then opened Outlook on the web. Her own Outlook kept working from the office at the same time. " +
    "Isolate the host, reset her password and revoke her sessions (that also invalidates the stolen cookie), and block 203.0.113.117 in the sign-in policy as well as at the firewall. The device claim was stolen with the cookie: disable WKS-BB-033 in Entra so its device token stops working, and rebuild it before it goes back to her. r.lauber opened the link on his iPhone and was sent to our homepage: he needs to be told, not reset.",
  indicators: [
    {
      spots: ["e1", "e37", "e2"], type: "user_clicked", accept: ["html_smuggling"], weight: "bonus",
      explain: "Follow-up you can see at once: c.zwyssig's browser opened the link at 08:19:37 on WKS-BB-033, before the report, and r.lauber opened his copy on his company iPhone at 08:22:47. Opening alone gives nothing away; what ran next is the finding that counts.",
      proof: "Proxy: 2026-12-08 08:19:37, c.zwyssig, WKS-BB-033, GET msg.voxpath-relay.com, 302; 08:22:47, r.lauber, IPH-BB-0310, GET msg.voxpath-relay.com (his own r= token), 302.",
    },
    {
      spots: ["h5", "h8", "h9"], type: "sending_software", accept: ["brand_inconsistency"], weight: "required", decides: true,
      explain: "Our voicemail notices are written by the provider's notification platform: X-Mailer 'Rufvera Voice Notify 4.2', Message-ID <vm.<time>.4127.<id>@rufvera.ch>, handed from vmnotify-02 to mta1.rufvera.ch. This one was written in Roundcube webmail (User-Agent, a Roundcube Message-ID at felsrain.ch) and left through a hosting provider's webmail server. A phone system does not type its notices into webmail.",
      proof: "Headers: User-Agent: Roundcube Webmail/1.6.9; Message-ID <a81c0f2e9d4b7e3015cf6b2a9e7d4410@felsrain.ch>; Received from webmail.helvenmail.ch (Authenticated sender: info@felsrain.ch). Mail search m1 to m3: X-Mailer: Rufvera Voice Notify 4.2, Message-ID <vm.20261124071544.4127.4ef9faa1@rufvera.ch>, Received from vmnotify-02.int.rufvera.ch by mta1.rufvera.ch.",
    },
    {
      spots: ["h7"], type: "odd_timing", accept: ["sending_software", "account_misused"], weight: "required", decides: true,
      explain: "Odd location: the webmail session that wrote this notice came from 203.0.113.104, a cloud server in the Netherlands with abuse reports against it since 1 December. Genuine notices start inside the provider's own network. A stolen webmail password in use, not a phone system.",
      proof: "Headers: Received: from [203.0.113.104] by webmail.helvenmail.ch with HTTP (HTTP/1.1 POST). IP lookup: 203.0.113.104 AS64548, Netherlands. Mail search m1 to m3: first hop vmnotify-02.int.rufvera.ch [10.40.8.22].",
    },
    {
      spots: ["s1", "h1", "e4"], type: "impersonates_contact", accept: ["display_name_spoof", "compromised_sender"], weight: "required",
      explain: "The name is the one our voicemail always uses, Brunnmatt Voice, but the address behind it has never sent us a voicemail: every earlier notice comes from voicemail@rufvera.ch. felsrain.ch is a real-estate firm's domain, registered in 2009.",
      proof: "Mail search: the earlier Brunnmatt Voice notices to c.zwyssig (16 Nov, 24 Nov, 2 Dec) come from voicemail@rufvera.ch; Domain lookup felsrain.ch: category Real estate, registered 2009-04-14.",
    },
    {
      spots: ["e5", "e7"], type: "malicious_hash", weight: "required",
      explain: "The ZIP the page built in her browser and the DLL cut out of it are the hashes to block on every endpoint; the ZIP is already detected by intel.",
      proof: "URL tool, play.html opened directly: VM_0812.zip SHA-256 ee232de5..., hash lookup Arclight detected, Kestrel suspicious; EDR timeline: the same ZIP hash in Downloads (08:19:40) and vmsvc.dll (da150313...) written by PowerShell (08:23:53).",
    },
    {
      spots: ["s16", "e1", "e37", "w6", "w4"], type: "new_domain", weight: "required",
      explain: "The Play button points at msg.voxpath-relay.com, registered two days ago; genuine notices link to voice.rufvera.ch. Our sandbox was sent to the genuine www.brunnmatt-broker.ch and saw nothing, but the proxy shows that c.zwyssig's browser went on to media.helioport-media.com.",
      proof: "WHOIS voxpath-relay.com registered 2026-12-06; URL tool: sandbox 302 to www.brunnmatt-broker.ch; Proxy: 08:19:37 GET msg.voxpath-relay.com 302, 08:19:38 GET media.helioport-media.com/vm/0812/play.html 200 (1482915 bytes).",
    },
    {
      spots: ["e5", "e6", "e7", "e14", "e15", "e8", "e3", "e11", "e12", "e13", "e27", "e28", "e29", "e30", "e40", "e41", "e42"], type: "payload_ran", accept: ["bad_reputation", "account_misused", "html_smuggling"], weight: "required", followUp: true,
      explain: "The payload ran: the ZIP landed in Downloads, explorer.exe started a hidden PowerShell from the shortcut, which wrote a DLL and started rundll32; a scheduled task was created to start it again at logon, and the host has POSTed to the new domain every minute since. Every row of that chain proves it.",
      proof: "EDR timeline 08:19:40 VM_0812.zip, 08:23:51 powershell.exe -w hidden (parent explorer.exe), 08:23:53 vmsvc.dll written, 08:23:54 rundll32.exe vmsvc.dll, 08:23:55 task HelioMediaSync, 08:24:06 ConnectionSuccess 203.0.113.117:443; Proxy: POST cdn-sync.helioport-media.com/api/v2/check at 08:24:06, 08:25:06, 08:26:07 and 08:27:06. Defender XDR raised 'Suspicious PowerShell command line' on WKS-BB-033 at 08:24, and Entra ID Protection turned the BrowserCore launch into an offline 'Possible attempt to access Primary Refresh Token (PRT)' detection at 08:32: user risk High.",
    },
    {
      spots: ["e1", "e2", "e37", "s16"], type: "cloaking", accept: ["html_smuggling"], weight: "bonus",
      explain: "The same Play link gave our sandbox and r.lauber's iPhone our own homepage and gave c.zwyssig's Windows browser a 1.48 MB page on another domain. A link that answers differently depending on who asks is hiding its payload from scanners and from devices it cannot infect.",
      proof: "URL tool: 302 to www.brunnmatt-broker.ch from the sandbox; Proxy 08:19:37 and 08:19:38: the same link led WKS-BB-033 to media.helioport-media.com/vm/0812/play.html (1482915 bytes).",
    },
    {
      spots: ["e2", "e9", "e3", "e11", "e12", "e13", "e8", "e27", "e28", "e29"], type: "bad_reputation", weight: "bonus",
      explain: "helioport-media.com, the domain the cloaked link sent the browser to and the DLL now calls, is already listed by intel: one engine has seen DLLs from sandboxes POST to it, another sees connections every 60 seconds from several customer networks.",
      proof: "Domain lookup helioport-media.com: Arclight malicious, Northwatch suspicious; registered 2026-11-29.",
    },
    {
      spots: ["s12", "s16"], type: "call_to_action", weight: "bonus",
      explain: "Everything in the mail leads to one action: press Play. The genuine notices say the same words; what changed is where the button leads, and that no recording is attached.",
    },
    {
      spots: ["e34", "e35"], type: "account_misused", weight: "required", followUp: true, accept: ["odd_timing"],
      explain:
        "Her account used from somewhere else. Two minutes after the loader started BrowserCore.exe (parent rundll32.exe: not a browser asking, the DLL asking) and sent 3,418 bytes to its server, Entra recorded an interactive sign-in for c.zwyssig from 203.0.113.117, the address that cdn-sync.helioport-media.com resolves to, in Bulgaria, with a Chrome 131 browser she does not use. " +
        "It carries her own session id 7d3f9a21 and the device claim of WKS-BB-033 with the token type primaryRefreshToken: a sign-in cookie made on her workstation from its Primary Refresh Token and replayed elsewhere, so MFA and the compliant-device rule passed. Then Outlook on the web for her mailbox. Her real Outlook stayed on the office address throughout. " +
        "A password reset with session revocation ends it; isolating the host alone does not, the cookie is already out.",
      proof:
        "Sign-ins: 08:29:41 OfficeHome, Interactive user sign-in, 'MFA requirement satisfied by claim in the token', 203.0.113.117 (AS64532 Kaskad Hosting, Sofia, BG), Chrome/131 on Windows, session 7d3f9a21-c84e-4b16-95a0-e2b61f0c4d87, Device: WKS-BB-033 (Microsoft Entra joined, compliant), device ID fce409d1-9c76-4794-ba3c-3b3824af1dce (the ID in the EDR timeline header), Incoming token type primaryRefreshToken; 08:30:04 One Outlook Web from the same IP and session. " +
        "Endpoint: 08:27:09 BrowserCore.exe, parent rundll32.exe. Proxy: 08:27:06 POST /api/v2/check response 2604 bytes; 08:28:06 POST request 3418 bytes. IP lookup and domain lookup: 203.0.113.117 hosts cdn-sync.helioport-media.com. Compare her own rows: 192.0.2.29, Outlook 16.0.20628 and Edge, same session.",
    },
    {
      spots: ["t1"], type: "mass_recipients", weight: "bonus",
      explain: "Message trace: the same notice reached 9 mailboxes within three seconds. One voicemail is for one person; nine identical notices are a mailing.",
    },
  ],
  decoys: [
    { spot: "h3", explain: "192.0.2.21 is the Swiss relay inside spf.helvenmail.ch, which felsrain.ch includes, so SPF passes. It says nothing about whether the account was hijacked." },
    { spot: "h6", explain: "The DKIM signature is the firm's own (key at hm2024._domainkey.felsrain.ch) and verifies: the hosting provider signs every mail sent through its webmail, including a hijacked one." },
    { spot: "s4", explain: "The external banner is correct, and the genuine notices carry it too: our voicemail comes from an outside provider." },
    { spot: "h2", explain: "AuthAs Anonymous marks every message from the internet, the genuine Rufvera notices included." },
    { spot: "s8", explain: "A London number. Clients call from anywhere; the genuine notices show outside numbers as well." },
    { spot: "e38", explain: "r.lauber's iPhone was sent on to our own public homepage, an ordinary 86 KB page. Nothing was saved and he typed nothing: he is a recipient who clicked, not an affected account, and his phone is not an affected host." },
    { spot: "s6", explain: "Copying our name and colours is free. The genuine notices show the same header, so it is neither proof of trust nor a tell." },
  ],
  clears: [
    { spots: ["h10", "h6"], reason: "aligned_auth",
      explain: "Our gateway's stamp shows SPF, DKIM and DMARC passing for felsrain.ch: the message really left the mail system of felsrain.ch, so the sender is not forged. That is worth checking and worth knowing, but it proves who sent it, not that it is safe: the question moves to who controls that account or domain." },
    {
      spots: ["e24", "e25", "e26", "e39", "w2"], reason: "real_infrastructure", accept: ["aligned_auth", "brand_owned_domain"],
      explain: "The genuine voicemail notices from the provider: voicemail@rufvera.ch, Rufvera's notification platform and relay, DKIM aligned to rufvera.ch and passed by our stamp, a WAV recording attached. They are the twin to compare against.",
    },
    {
      spots: ["e31", "e32", "e33", "e36"], reason: "usual_pattern",
      explain: "Her own sign-ins: Windows Hello on WKS-BB-033 at 07:51 (the start of her session and of the device's Primary Refresh Token), Outlook and the Teams web client from the office address 192.0.2.29, and Outlook again at 08:33. The baseline: same session, same device, same address, her own browsers.",
    },
    {
      spots: ["e10"], reason: "usual_pattern",
      explain: "c.zwyssig opening the meetings client at 08:21 is ordinary work, between the download and the moment she opened the shortcut.",
    },
  ],
  auth: {
    sendingIp: "192.0.2.21",
    envelopeDomain: "felsrain.ch",
    fromDomain: "felsrain.ch",
    dkimDomain: "felsrain.ch",
    spfAuthorizes: true,
    dkimValid: true,
    spfAligned: true,
    dkimAligned: true,
    dmarcPolicy: "none",
    dmarcResult: "pass",
    explain:
      "Sending IP: 'Received: from mx-out02.helvenmail.ch (192.0.2.21)' is the hop into Microsoft. Below it, webmail.helvenmail.ch (192.0.2.22) handed the mail to the relay for an authenticated sender, and the lowest hop is the HTTP POST from 203.0.113.104 to Roundcube. " +
      "SPF: Return-Path info@felsrain.ch; TXT felsrain.ch is 'include:spf.helvenmail.ch', which lists 192.0.2.16/29 (holds .21): pass, aligned. " +
      "DKIM: d=felsrain.ch s=hm2024, key published, verifies, aligned. DMARC (RFC 9989): _dmarc.felsrain.ch p=none, both aligned: pass. " +
      "The checks prove the real-estate firm's mailbox sent it. Our real voicemail domain, rufvera.ch, is not in this message at all.",
  },
  actions: {
    required: [
      { action: "isolate_host", targets: ["WKS-BB-033"], wrongTargets: ["IPH-BB-0310"] },
      { action: "reimage_device", targets: ["WKS-BB-033"], wrongTargets: ["IPH-BB-0310"] },
      "block_hash",
      "purge_mailboxes",
      { action: "block_url", targets: ["helioport-media.com", "voxpath-relay.com"] },
      { action: "reset_credentials", targets: ["c.zwyssig"], wrongTargets: ["r.lauber"] },
      { action: "block_ip", targets: ["203.0.113.117"], wrongTargets: ["192.0.2.29"] },
      "check_clicks",
      { action: "block_sender", targets: ["info@felsrain.ch"], wrongTargets: ["rufvera.ch", "voicemail@rufvera.ch"] },
      { action: "notify_partner", optional: true },
      { action: "preserve_evidence", targets: ["WKS-BB-033"], wrongTargets: ["IPH-BB-0310"] },
      { action: "confirm_with_user", optional: true },
      { action: "escalate_tier2", optional: true },
    ],
    wrong: ["release_message", "mark_spam"],
  },
  scope: {
    recipients: ["c.zwyssig@brunnmatt-broker.ch", "compliance@brunnmatt-broker.ch", "r.lauber@brunnmatt-broker.ch", "p.egli@brunnmatt-broker.ch", "d.frei@brunnmatt-broker.ch", "risk@brunnmatt-broker.ch", "a.bachmann@brunnmatt-broker.ch", "n.kaelin@brunnmatt-broker.ch", "j.schnyder@brunnmatt-broker.ch"],
    accounts: ["c.zwyssig"],
    hosts: ["WKS-BB-033"],
  },
  skills: ["Comparing a notice with its genuine twins", "Sending-software fingerprints (User-Agent, Message-ID, relay)", "Authentication passes on a compromised sender", "HTML smuggling (a page that builds the file in the browser)", "ZIP and LNK delivery chains", "Links that show the sandbox a different page", "Scoping after a file was opened", "Primary Refresh Token cookie theft: BrowserCore.exe started by malware, then a sign-in with the device claim from elsewhere"],
  reference:
    "Voicemail lures with HTML and SVG smuggling: INKY / Kaseya 'Fake voicemails, real malware: inside a 26,000-email SVG smuggling campaign' (2026); pages that write a ZIP in the browser: MITRE ATT&CK T1027.006 HTML Smuggling, IBM X-Force 'Weaponized SVGs' (2025) and ESET on SVG-to-AsyncRAT (2025); " +
    "ZIP archives with LNK shortcuts that start PowerShell and rundll32: Check Point Research 'ZipLine' (Aug 2025), Blackpoint 'Paperwork to Payload' (2025); lures sent from compromised small-business mailboxes so that SPF, DKIM and DMARC pass (Microsoft Threat Intelligence and Proofpoint reporting on compromised-account phishing, 2023 to 2025); " +
    "Primary Refresh Token cookie theft through BrowserCore.exe (Dirk-jan Mollema, 'Abusing Azure AD SSO with the Primary Refresh Token', 2020, and the ROADtoken tool; MITRE ATT&CK T1550.004 Web Session Cookie and T1528), with Microsoft's Entra sign-in log fields Session ID and incomingTokenType.",
};
