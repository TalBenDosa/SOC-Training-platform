import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "voicemail-notification",
  verdict: "malicious",
  summary:
    "Malware delivery dressed as our own voicemail notice. Brunnmatt's real notices come from the cloud telephony provider: 'Brunnmatt Voice <voicemail@rufvera.ch>', sent by Rufvera's notification platform through mta1.rufvera.ch, with a WAV recording attached and a Play link to voice.rufvera.ch (three of them are in the mail search, and another reached s.ammann this morning). " +
    "This one copies the display name, the layout and the wording, but it comes from rufvera-notify.com, a domain registered on 6 December behind a privacy service, with hosting name servers, mailed from a cloud server in the Netherlands. The attacker published SPF, DKIM and a DMARC record for it, so all three pass and our stamp shows exactly that. On the reading pane it looks like a provider's notification domain, which is what genuine providers use too (a voicemail provider can move to a new sending domain): only the lookups tell who owns it. " +
    "Put the message next to its genuine twins and it falls apart: another sender domain, a Postfix pickup on the attacker's server instead of Rufvera's vmnotify-02 and mta1 relay, a Postfix Message-Id instead of Rufvera's vm.<time>.<mailbox> form, no recording attached, a Play link to the same two-day-old domain instead of voice.rufvera.ch. " +
    "The Play link cloaks itself: play.rufvera-notify.com sends our sandbox (and the Safe Links check at the time of the click) to the genuine www.brunnmatt-broker.ch, while the reporter's browser was sent to media.helioport-media.com and received a 1.48 MB page whose script rebuilds a base64 ZIP in the browser and saves it to Downloads (HTML smuggling: the file never crosses the proxy or the mail filter as a file). Opened directly from the proxy row, that page shows the whole chain: VM_0812.zip with one shortcut and data appended after the archive. " +
    "Her EDR timeline shows the rest: a hidden PowerShell from the shortcut, a DLL cut out of data appended to the ZIP, rundll32 loading it, a scheduled task (HelioMediaSync, at logon) and a beacon every minute since 08:24. WKS-BB-033 is an endpoint incident now. " +
    "And an identity incident: at 08:27:06 the beacon got a larger answer, three seconds later rundll32 started BrowserCore.exe (the Windows helper that hands a browser the sign-in cookie made from the device's Primary Refresh Token), and the next beacon sent 3,418 bytes out. " +
    "At 08:29:41 Entra logged an interactive sign-in for c.zwyssig from 203.0.113.117, the C2 server's own address in Sofia, with a Chrome browser on Windows she does not use, in her own session id and carrying her workstation's device claim (WKS-BB-033, compliant, the same Entra device ID fce409d1-... as the EDR timeline), so MFA and the compliant-device rule were satisfied; it then opened Outlook on the web and, by the mailbox audit, read four messages in her Inbox (the lure among them), three in her Regulator folder and one sent item. Her own Outlook kept working from the office at the same time. " +
    "Isolate the host, disable WKS-BB-033 in Entra and revoke its tokens (the device claim and the cookie were stolen with it), reset her password and revoke her sessions (changing the passwords saved in her browser is a fair extra step: a beacon ran under her account for an hour, and the timeline cannot prove what it did not read), and block 203.0.113.117 in the sign-in policy as well as at the firewall; preserve evidence and rebuild the workstation before it goes back to her. r.lauber opened the link on his iPhone and was sent to our homepage: he needs to be told, not reset. " +
    "Proven or inferred: BrowserCore.exe started by rundll32 and the sign-in from the C2 address with her workstation's device claim are both in the records; that the cookie used at 08:29:41 is the one BrowserCore produced at 08:27 is inferred, because neither the EDR row nor the sign-in log carries the cookie itself. The device claim, the C2 address and the 2.5 minutes between them make the inference strong enough to treat the device as compromised. The inbox-rule and send search returned nothing, so no forwarding rule or sent mail is in scope; the two Bind reads are.",
  indicators: [
    {
      spots: ["e1", "e37", "e2", "e45", "e46", "e52", "e53"], type: "user_clicked", accept: ["html_smuggling"], weight: "bonus",
      explain: "Follow-up you can see at once: c.zwyssig's browser opened the link at 08:19:37 on WKS-BB-033, before the report, and r.lauber opened his copy on his company iPhone at 08:22:47. Safe Links logged both clicks as allowed, because its own check was shown our homepage. Opening alone gives nothing away; what ran next is the finding that counts.",
      proof: "Proxy: 2026-12-08 08:19:37, c.zwyssig, WKS-BB-033, GET play.rufvera-notify.com, 302; 08:22:47, r.lauber, IPH-BB-0310, GET play.rufvera-notify.com (his own r= token), 302. UrlClickEvents: ClickAllowed for both, UrlChain ending on www.brunnmatt-broker.ch.",
    },
    {
      spots: ["h5", "h8"], type: "sending_software", accept: ["brand_inconsistency"], weight: "required", decides: true,
      explain: "Our voicemail notices are written by the provider's notification platform: X-Mailer 'Rufvera Voice Notify 4.2', Message-ID <vm.<time>.4127.<id>@rufvera.ch>, handed from vmnotify-02 to mta1.rufvera.ch. This one was dropped into Postfix by a local user on mail.rufvera-notify.com (pickup, 'from userid 1001'), and Postfix wrote its own timestamp Message-Id. A provider's notification platform does not look like a script on a fresh server.",
      proof: "Headers: Received: by mail.rufvera-notify.com (Postfix, from userid 1001) id 836BE3BEF3A; Message-Id <20261208071158.836BE3BEF3A@mail.rufvera-notify.com>; no X-Mailer. Mail search m1 to m3: X-Mailer: Rufvera Voice Notify 4.2, Message-ID <vm.20261124071544.4127.4ef9faa1@rufvera.ch>, Received from vmnotify-02.int.rufvera.ch by mta1.rufvera.ch.",
    },
    {
      spots: ["h3", "h7"], type: "odd_timing", accept: ["sending_software"], weight: "required", decides: true,
      explain: "Odd location: the server that handed this notice to Microsoft is 203.0.113.104, a cloud server in a Dutch hosting range with abuse reports against it since 1 December. Genuine notices leave the provider's own network in Switzerland (mta1.rufvera.ch, AS64669 Rufvera AG).",
      proof: "Headers: Received: from mail.rufvera-notify.com (203.0.113.104); X-Forefront-Antispam-Report CIP:203.0.113.104;CTRY:NL. IP lookup: 203.0.113.104 AS64548 Nordlicht Cloud B.V., Netherlands. Mail search m1 to m3: CIP:198.51.100.224;CTRY:CH, mta1.rufvera.ch.",
    },
    {
      spots: ["s1", "h1", "h3", "h5", "h8", "h9", "e4", "e16", "e17", "e18", "e19", "e20", "e21", "e22", "e23", "s16", "e1", "e37", "e45", "e46", "e52", "e53"], type: "lookalike_domain", accept: ["display_name_spoof", "impersonates_contact"], weight: "bonus",
      explain: "The name is the one our voicemail always uses, Brunnmatt Voice, and the domain is built to be read as our provider's: rufvera-notify.com next to the real rufvera.ch. Every earlier notice comes from voicemail@rufvera.ch, and the provider never announced another sending domain. On the reading pane this is indistinguishable from a provider's real notification domain; the owner records are what separate them.",
      proof: "Mail search: the earlier Brunnmatt Voice notices to c.zwyssig (16 Nov, 24 Nov, 2 Dec) and s.ammann's notice this morning come from voicemail@rufvera.ch. Domain lookup: rufvera-notify.com registrant REDACTED FOR PRIVACY at NameSilo, name servers dnsowl.com; rufvera.ch on Rufvera's own name servers and AS64669 since 2012.",
    },
    {
      spots: ["e5", "e7", "e43"], type: "malicious_hash", weight: "required",
      explain: "The ZIP the page built in her browser and the DLL cut out of it are the hashes to block on every endpoint; two intel engines already hold earlier sandbox uploads of the same ZIP.",
      proof: "URL tool, play.html opened directly: VM_0812.zip SHA-256 ee232de5..., hash lookup first submitted 2026-12-07 16:48 UTC, 3 sandbox uploads (Arclight, Kestrel); EDR timeline: the same ZIP hash in Downloads (08:19:40) and vmsvc.dll (da150313...) written by PowerShell (08:23:53) and loaded by rundll32 (08:23:54).",
    },
    {
      spots: ["w1", "w4", "s1", "h1", "h3", "h5", "h8", "h9", "e4", "e16", "e17", "e18", "e19", "e20", "e21", "e22", "e23", "s16", "e1", "e37", "e45", "e46", "e52", "e53"], type: "new_domain", weight: "required", decides: true,
      explain: "rufvera-notify.com, the sending domain and the Play link, was registered two days ago behind a privacy service on a budget registrar's name servers, and its web host sits in Bulgarian hosting. A provider's real new notification domain carries the provider as registrant, its own name servers and its own network. Our sandbox was sent to the genuine www.brunnmatt-broker.ch and saw nothing, but the proxy shows that c.zwyssig's browser went on to media.helioport-media.com (registered 29 November).",
      proof: "WHOIS rufvera-notify.com registered 2026-12-06, NameSilo, REDACTED FOR PRIVACY, name servers ns1.dnsowl.com, ns2.dnsowl.com and ns3.dnsowl.com, AS64532 Kaskad Hosting; certificate first seen 2026-12-06. WHOIS rufvera.ch: 2012, ns1.rufvera.ch, AS64669 Rufvera AG. URL tool: sandbox 302 to www.brunnmatt-broker.ch; Proxy: 08:19:37 GET play.rufvera-notify.com 302, 08:19:38 GET media.helioport-media.com/vm/0812/play.html 200 (1483187 bytes received).",
    },
    {
      spots: ["e5", "e6", "e7", "e14", "e43", "e44", "e15", "e8", "e3", "e11", "e12", "e13", "e27", "e28", "e29", "e30", "e40", "e42"], type: "payload_ran", accept: ["bad_reputation", "account_misused", "html_smuggling"], weight: "required", followUp: true,
      explain: "The payload ran: the ZIP landed in Downloads, explorer.exe started a hidden PowerShell from the shortcut, which wrote a DLL and started rundll32 to load it; rundll32 registered a scheduled task to start it again at every logon, and the host has POSTed to the new domain every minute since. Every row of that chain proves it.",
      proof: "EDR timeline 08:19:40 VM_0812.zip, 08:23:51 powershell.exe -w hidden (parent explorer.exe), 08:23:53 vmsvc.dll written, 08:23:54 rundll32.exe vmsvc.dll and ImageLoaded vmsvc.dll, 08:23:55 ScheduledTaskCreated \\HelioMediaSync (LogonTrigger, rundll32 vmsvc.dll) and the task file in System32\\Tasks, 08:24:06 ConnectionSuccess 203.0.113.117:443; Proxy: POST cdn-sync.helioport-media.com/api/v2/check at 08:24:06, 08:25:06, 08:26:07 and 08:27:06. Entra ID Protection turned the BrowserCore launch into an offline 'Possible attempt to access Primary Refresh Token (PRT)' detection at 08:32: user risk High.",
    },
    {
      spots: ["e1", "e2", "e37", "s16", "e45", "e46"], type: "cloaking", accept: ["html_smuggling"], weight: "bonus",
      explain: "The same Play link gave our sandbox, the Safe Links check and r.lauber's iPhone our own homepage and gave c.zwyssig's Windows browser a 1.48 MB page on another domain. A link that answers differently depending on who asks is hiding its payload from scanners and from devices it cannot infect.",
      proof: "URL tool: 302 to www.brunnmatt-broker.ch from the sandbox; UrlClickEvents UrlChain ends on www.brunnmatt-broker.ch; Proxy 08:19:37 and 08:19:38: the same link led WKS-BB-033 to media.helioport-media.com/vm/0812/play.html (1483187 bytes received).",
    },
    {
      spots: ["e2", "e9", "e3", "e11", "e12", "e13", "e8", "e27", "e28", "e29"], type: "bad_reputation", weight: "bonus",
      explain: "helioport-media.com, the domain the cloaked link sent the browser to and the DLL now calls, already has intel notes: one engine has seen DLLs from sandboxes POST to it, another sees its single fresh A record. An intel note is a lead; what this domain did on the host is the proof.",
      proof: "Domain lookup helioport-media.com: Arclight and Northwatch notes (communicating files, passive DNS); registered 2026-11-29.",
    },
    {
      spots: ["s16"], type: "call_to_action", weight: "bonus",
      explain: "Everything in the mail leads to one action: press Play. The genuine notices say the same words; what changed is where the button leads, and that no recording is attached.",
    },
    {
      spots: ["e34", "e35"], type: "account_misused", weight: "required", followUp: true, accept: ["odd_timing"],
      explain:
        "Her account used from somewhere else. Two minutes after the loader started BrowserCore.exe (parent rundll32.exe: not a browser asking, the DLL asking) and sent 3,418 bytes to its server, Entra recorded an interactive sign-in for c.zwyssig from 203.0.113.117, the address that cdn-sync.helioport-media.com resolves to, in Bulgaria, with a Chrome browser on Windows that she does not use (her own browser is Edge). " +
        "It carries her own session id 7d3f9a21 and the device claim of WKS-BB-033 with the token type primaryRefreshToken: a sign-in cookie made on her workstation from its Primary Refresh Token and replayed elsewhere, so MFA and the compliant-device rule passed. Then Outlook on the web for her mailbox. Her real Outlook stayed on the office address throughout. " +
        "Revoking the device's tokens and her sessions ends it; isolating the host alone does not, the cookie is already out.",
      proof:
        "Sign-ins: 08:29:41 OfficeHome, Interactive user sign-in, 'MFA requirement satisfied by claim in the token', 203.0.113.117 (AS64532 Kaskad Hosting, Sofia, BG), Chrome/159 on Windows, session 7d3f9a21-c84e-4b16-95a0-e2b61f0c4d87, Device: WKS-BB-033 (Microsoft Entra joined, compliant), device ID fce409d1-9c76-4794-ba3c-3b3824af1dce (the ID in the EDR timeline header), Incoming token type primaryRefreshToken; 08:30:04 One Outlook Web from the same IP and session. " +
        "Endpoint: 08:27:09 BrowserCore.exe, parent rundll32.exe. Proxy: 08:27:06 POST /api/v2/check response 2604 bytes; 08:28:06 POST request 3418 bytes. IP lookup and domain lookup: 203.0.113.117 hosts cdn-sync.helioport-media.com. Compare her own rows: 192.0.2.29, Outlook 16.0.20712 and Edge 158, same session.",
    },
    {
      spots: ["e47", "e48"], type: "data_accessed", accept: ["account_misused"], weight: "required", followUp: true,
      explain: "What the replayed session read: the mailbox audit shows Bind access from 203.0.113.117 through Outlook on the web (ClientInfoString Client=OWA;Action=ViaProxy) in the stolen sign-in session (AADSessionId 7d3f9a21), but in a mailbox session of its own: four messages in her Inbox at 08:30, then three in her Regulator folder and one sent item at 08:32. Each is listed by its InternetMessageId, so compliance can open exactly those and judge what was exposed. Her own access is a desktop Outlook Sync from the office in another mailbox session.",
      proof: "Mailbox audit: MailItemsAccessed Bind 08:30:51 (OperationCount 4, \\Inbox) and 08:32:58 (OperationCount 4, \\Inbox\\Regulator and \\Sent Items), ClientIPAddress 203.0.113.117, SessionId 3104d6b2-..., AppAccessContext.AADSessionId 7d3f9a21-c84e-4b16-95a0-e2b61f0c4d87; her own Sync at 07:52:14 from 192.0.2.29, Client=MSExchangeRPC, SessionId 480724ba-....",
    },
    {
      spots: ["t1"], type: "mass_recipients", weight: "bonus",
      explain: "Message trace: the same notice reached 9 mailboxes within three seconds, each copy written for its recipient (its own Mailbox line and its own r= token in the link, so its own Message-Id). One voicemail is for one person; nine identical notices are a mailing.",
    },
  ],
  decoys: [
    { spot: "h6", explain: "The DKIM signature verifies against the key the attacker published at mail._domainkey.rufvera-notify.com. Anyone who registers a domain can sign for it; it proves the attacker's server sent the message unchanged, nothing about who owns the domain." },
    { spot: "s4", explain: "The external banner is correct, and the genuine notices carry it too: our voicemail comes from an outside provider." },
    { spot: "h2", explain: "AuthAs Anonymous marks every message from the internet, the genuine Rufvera notices included." },
    { spot: "s8", explain: "A London number. Clients call from anywhere; the genuine notices show outside numbers as well." },
    { spot: "e38", explain: "r.lauber's iPhone was sent on to our own public homepage, an ordinary 86 KB page. Nothing was saved and he typed nothing: he is a recipient who clicked, not an affected account, and his phone is not an affected host." },
    { spot: "s6", explain: "Copying our name and colours is free. The genuine notices show the same header, so it is neither proof of trust nor a tell." },
    { spot: "h4", explain: "SFV:NSPM and SCL 1: the filter let it through as not spam. A clean filter verdict on a two-day-old domain with valid authentication is normal and says nothing about the payload behind the link." },
  ],
  clears: [
    { spots: ["h10", "h6"], reason: "aligned_auth",
      explain: "Our gateway's stamp shows SPF, DKIM and DMARC passing for rufvera-notify.com: the message really left that domain's mail server, so the sender is not forged. That is worth checking, but it proves who sent it, not that it is safe: the question moves to who owns the domain, and the WHOIS answers it." },
    {
      spots: ["e24", "e25", "e26", "e39", "w2"], reason: "real_infrastructure", accept: ["aligned_auth", "brand_owned_domain"],
      explain: "The genuine voicemail notices from the provider: voicemail@rufvera.ch, Rufvera's notification platform and relay, DKIM aligned to rufvera.ch and passed by our stamp, a WAV recording attached. They are the twin to compare against.",
    },
    {
      spots: ["e31", "e32", "e33", "e36", "e49"], reason: "usual_pattern",
      explain: "Her own sign-ins and mailbox access: Windows Hello on WKS-BB-033 at 07:51 (the start of her session and of the device's Primary Refresh Token), desktop Outlook syncing her Inbox and the Teams web client from the office address 192.0.2.29, and Outlook again at 08:33. The baseline: same session, same device, same address, her own clients.",
    },
    {
      spots: ["e10"], reason: "usual_pattern",
      explain: "c.zwyssig opening the meetings client at 08:21 is ordinary work, between the download and the moment she opened the shortcut.",
    },
  ],
  auth: {
    sendingIp: "203.0.113.104",
    envelopeDomain: "rufvera-notify.com",
    fromDomain: "rufvera-notify.com",
    dkimDomain: "rufvera-notify.com",
    spfAuthorizes: true,
    dkimValid: true,
    spfAligned: true,
    dkimAligned: true,
    dmarcPolicy: "none",
    dmarcResult: "pass",
    explain:
      "Sending IP: 'Received: from mail.rufvera-notify.com (203.0.113.104)' is the hop into Microsoft (CIP:203.0.113.104). Below it there is only the Postfix pickup on the same server: the message was written on it. " +
      "SPF: Return-Path voicemail@rufvera-notify.com; TXT rufvera-notify.com is 'v=spf1 ip4:203.0.113.104 -all': pass, aligned. " +
      "DKIM: d=rufvera-notify.com s=mail, key published, verifies, aligned. DMARC (RFC 9989): _dmarc.rufvera-notify.com p=none, both aligned: pass. " +
      "The checks prove the message came from the owner of rufvera-notify.com. Our real voicemail domain, rufvera.ch, is not in this message at all.",
  },
  actions: {
    required: [
      { action: "harden_sign_in", optional: true },
      { action: "isolate_host", targets: ["WKS-BB-033"], wrongTargets: ["IPH-BB-0310"] },
      { action: "revoke_device_token", targets: ["WKS-BB-033"], wrongTargets: ["IPH-BB-0310"] },
      { action: "reimage_device", targets: ["WKS-BB-033"], wrongTargets: ["IPH-BB-0310"] },
      "block_hash",
      "purge_mailboxes",
      { action: "block_url", targets: ["helioport-media.com", "rufvera-notify.com"] },
      { action: "reset_credentials", targets: ["c.zwyssig"], wrongTargets: ["r.lauber"] },
      { action: "block_ip", targets: ["203.0.113.117"], wrongTargets: ["192.0.2.29"] },
      "check_clicks",
      { action: "block_sender", targets: ["rufvera-notify.com"], wrongTargets: ["rufvera.ch", "voicemail@rufvera.ch"] },
      { action: "report_brand", optional: true },
      { action: "escalate_legal", optional: true },
      // Wave O (R9 tier3): an implant ran under her for an hour; the EDR shows no read of the browser files, but it
      // cannot rule one out, so changing the browser-saved passwords is accepted as an extra step.
      { action: "rotate_browser_secrets", optional: true },
      { action: "preserve_evidence", targets: ["WKS-BB-033"], wrongTargets: ["IPH-BB-0310"] },
      { action: "confirm_with_user", optional: true },
      { action: "escalate_tier2", optional: true },
    ],
    wrong: ["close_tune_detection", "release_message", "mark_spam", "genuine_go_ahead"],
  },
  // R7 playtest (tier3): what comes first at expert.
  firstStep: {
    actions: ["isolate_host", "revoke_device_token", "reset_credentials"],
    explain: "The workstation is beaconing to the attacker every minute and has already handed over a sign-in cookie made from its Primary Refresh Token, which the attacker is using to read the mailbox. Isolating the workstation stops the beacon; disabling the device and revoking its tokens, or revoking her sessions with the reset, ends the stolen sign-in. Both happen in the same minute, so either counts as first; evidence collection, the password reset and the rebuild follow.",
  },
  scope: {
    recipients: ["c.zwyssig@brunnmatt-broker.ch", "compliance@brunnmatt-broker.ch", "r.lauber@brunnmatt-broker.ch", "p.egli@brunnmatt-broker.ch", "d.frei@brunnmatt-broker.ch", "risk@brunnmatt-broker.ch", "a.bachmann@brunnmatt-broker.ch", "n.kaelin@brunnmatt-broker.ch", "j.schnyder@brunnmatt-broker.ch"],
    accounts: ["c.zwyssig"],
    hosts: ["WKS-BB-033"],
  },
  keyTerms: ["BrowserCore.exe", "primaryRefreshToken"],
  skills: ["Comparing a notice with its genuine twins", "Who owns a look-alike provider domain (WHOIS, name servers, hosting)", "Sending-software fingerprints (Message-ID, relay, pickup)", "Authentication passes on an attacker's own domain", "HTML smuggling (a page that builds the file in the browser)", "ZIP and LNK delivery chains", "Links that show the sandbox and Safe Links a different page", "Scoping after a file was opened", "Primary Refresh Token cookie theft: BrowserCore.exe started by malware, then a sign-in with the device claim from elsewhere", "Mailbox audit: what a stolen session read (MailItemsAccessed Bind against Sync)"],
  reference:
    "Voicemail lures with HTML and SVG smuggling: INKY / Kaseya 'Fake voicemails, real malware: inside a 26,000-email SVG smuggling campaign' (2026); pages that write a ZIP in the browser: MITRE ATT&CK T1027.006 HTML Smuggling, IBM X-Force 'Weaponized SVGs' (2025) and ESET on SVG-to-AsyncRAT (2025); " +
    "ZIP archives with LNK shortcuts that start PowerShell and rundll32: Check Point Research 'ZipLine' (Aug 2025), Blackpoint 'Paperwork to Payload' (2025); lures sent from freshly registered look-alike domains with their own SPF, DKIM and DMARC so that every check passes (Microsoft Threat Intelligence and Proofpoint reporting on voicemail and notification lures, 2023 to 2025); Safe Links click data: Microsoft Learn, 'UrlClickEvents table in the advanced hunting schema'; mailbox audit: Microsoft Learn, 'Use MailItemsAccessed to investigate compromised accounts'; " +
    "Primary Refresh Token cookie theft through BrowserCore.exe (Dirk-jan Mollema, 'Abusing Azure AD SSO with the Primary Refresh Token', 2020, and the ROADtoken tool; MITRE ATT&CK T1550.004 Web Session Cookie and T1528), with Microsoft's Entra sign-in log fields Session ID and incomingTokenType.",
};
