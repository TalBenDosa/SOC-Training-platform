import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "payroll-register-message",
  verdict: "legitimate",
  summary:
    "A real encrypted message from Kranoria Dairy's payroll processor, Misthoria Payroll Services, sent through the encryption service it uses for payroll files, Cloisend Secure Mail. The surface is exactly what an HTML-attachment lure looks like: no text from the sender, an .html file to open in the browser, a page that asks for a code, the user's own address already inside the file, a form that posts to a domain other than the sender's, and a Return-Path on yet another domain. None of that decides anything; it is how envelope encryption works. " +
    "The tools decide. The Attachment tool shows what the file does: an encrypted blob (high entropy, header CSM3), two forms that post only to open.cloisend.net, a one-time code field and no password field, a short readable script without eval or redirects, and two resources from the same host; the sandbox run contacted open.cloisend.net only and wrote nothing outside the browser cache. " +
    "Domain lookup: cloisend.net (2013) and cloisend.com (2011) are registered to Cloisend B.V. on the same name servers, and the OV certificate of open.cloisend.net names Cloisend B.V.; the partner's own DNS delegates to the service (misthoria.gr publishes include:_spf.cloisend.net and a csm1 DKIM selector that is a CNAME into cloisend.net). " +
    "Authentication: SPF passes for cloisend.net (not aligned with From), the DKIM signature d=misthoria.gr verifies and aligns, so DMARC passes under the partner's p=quarantine. " +
    "History and records: the HR manager received the October and November registers in the same form, from the same Cloisend relays, signed with the same selector; the processor register names Cloisend Secure Mail as the agreed channel for payroll files and names the sender; REQ-2026-0412 moved the recipient to the reporter from December and records that her first envelope opens with a one-time code. " +
    "Her proxy rows show the envelope's two resources, the code request, the open (the 201 KB POST is the encrypted payload going back to the service with her code) and the file download, all on open.cloisend.net, then a visit to the bureau's own website. Tell her it is the bureau's normal secure channel and that typing the code was right; nothing to block, purge or reset.",
  indicators: [],
  decoys: [
    { spot: "a1", explain: "An .html attachment that asks for a code is the classic lure shape, and attackers copy secure-message envelopes for that reason. This one is the envelope of an encryption service: the static analysis shows an encrypted payload, forms that post only to the service's own long-registered host, no password field, a readable script with no eval or redirect, and a sandbox run that contacted that host only. The type of a file is a reason to analyse it, not a verdict." },
    { spot: "s11", explain: "'Save it and open it in your web browser' is the only instruction in the message, which looks like a push to one action. Envelope encryption has nothing else to offer: the content is inside the file and opens in a browser by design." },
    { spot: "s12", explain: "A one-time code sent by email is how envelope services let a first-time recipient open a message without creating an account. The code goes to the service that issued it, not to anyone asking for our credentials; no password of ours is involved." },
    { spot: "h4", explain: "The Return-Path is on cloisend.net, not misthoria.gr. The service sends the notification and takes the bounces, so SPF passes for cloisend.net only and does not align. DMARC still passes because the DKIM signature d=misthoria.gr verifies and aligns, with a key the partner itself delegated to the service by CNAME." },
    { spot: "e8", explain: "Her browser posted 201 KB to open.cloisend.net. That is the encrypted payload from the envelope plus her six-digit code, sent to the host the envelope itself names, which is how this kind of envelope is opened. Nothing went to any other host, and the code was for this one message." },
  ],
  auth: {
    sendingIp: "198.51.100.72",
    envelopeDomain: "cloisend.net",
    fromDomain: "misthoria.gr",
    dkimDomain: "misthoria.gr",
    spfAuthorizes: true,
    dkimValid: true,
    spfAligned: false,
    dkimAligned: true,
    dmarcPolicy: "quarantine",
    dmarcResult: "pass",
    explain:
      "Sending IP: 'Received: from mta2.cloisend.net (198.51.100.72)' is the hop into our Exchange Online (our stamp sits right above it; CIP:198.51.100.72 in X-Forefront-Antispam-Report). Below it, the service's own Postfix took the message from env-p3-07.int.cloisend.net on its internal network. " +
      "Envelope: Return-Path bounce+7q4m2kd9xr31@cloisend.net; the SPF record of cloisend.net is 'include:_spf.cloisend.net -all', which lists 198.51.100.72: SPF passes, but for cloisend.net, so it does not align with From (misthoria.gr) and does not count for DMARC. " +
      "DKIM: one DKIM-Signature, d=misthoria.gr s=csm1; csm1._domainkey.misthoria.gr is a CNAME to the service's key (csm1.misthoria-gr._domainkey.cloisend.net), the key is published and the signature verifies (our stamp: dkim=pass header.d=misthoria.gr); the domain is the From domain, so it aligns. " +
      "DMARC (RFC 9989): _dmarc.misthoria.gr publishes p=quarantine; DKIM passes aligned, so DMARC passes. The partner had to publish that CNAME itself: the signature proves the message went out through the partner's own Cloisend account.",
  },
  actions: {
    required: ["notify_user", { action: "verify_out_of_band", optional: true }],
    wrong: ["block_sender", "block_url", "block_ip", "block_hash", "purge_mailboxes", "reset_credentials", "report_brand", "isolate_host", "mark_spam"],
  },
  clears: [
    {
      spots: ["a1"], reason: "content_clean",
      explain: "Attachment tool: the file holds an encrypted payload (187,904 base64 characters, entropy 7.99 bits per byte, header CSM3), two forms that post only to open.cloisend.net (request a code, open the message), one six-digit code field and no password field; the inline script is short and readable with no eval, atob, document.write or location change; the two external resources come from the same host. The sandbox run loaded those two resources, contacted open.cloisend.net only and wrote nothing outside the browser cache.",
    },
    {
      spots: ["h1", "h2"], reason: "aligned_auth", accept: ["real_infrastructure"],
      explain: "Our stamp: SPF passes for cloisend.net from 198.51.100.72, DKIM d=misthoria.gr s=csm1 verifies and aligns with From, DMARC passes under the partner's p=quarantine. The key sits behind a CNAME the partner published into cloisend.net, so only the partner's account at the service can sign as misthoria.gr this way.",
    },
    {
      spots: ["w2", "w5"], reason: "brand_owned_domain", accept: ["real_infrastructure"],
      explain: "Domain lookup: cloisend.net (registered 2013-05-21) and cloisend.com (2011-10-04) both name Cloisend B.V. as registrant, at the same registrar and on the same name servers ns1 and ns2.cloisend.net; the OV certificate of open.cloisend.net and the certificate of www.cloisend.com name Cloisend B.V., Utrecht. The host the envelope posts to belongs to the service the message says it came from, and has for years.",
    },
    {
      spots: ["w1"], reason: "real_infrastructure", accept: ["brand_owned_domain", "aligned_auth"],
      explain: "The partner's own DNS ties it to the service: misthoria.gr (registered 2016 by Misthoria Payroll Services I.K.E.) publishes 'include:_spf.cloisend.net' in its SPF record and a DKIM selector csm1 that is a CNAME into cloisend.net. A partner does this only for a service it sends through.",
    },
    {
      spots: ["e3", "e4", "h3", "h5", "h6", "h8"], reason: "known_thread", accept: ["real_infrastructure", "aligned_auth"],
      explain: "The October and November registers to the HR manager came in the same form: Cloisend relays mta1 and mta2.cloisend.net from the service's internal env-p3 hosts, Message-ID csm3.<time>.<envelope>@env.cloisend.net, X-Mailer Cloisend Envelope Service, DKIM d=misthoria.gr s=csm1 passed by our stamp, and an envelope attachment named CSM_Envelope_<time>.html. Only the recipient changed this month.",
    },
    {
      spots: ["e11", "e12"], reason: "expected_by_user", accept: ["approved_change"],
      explain: "The processor register names Cloisend Secure Mail as the agreed channel for payroll files in DPA Annex 2, names Eleni Papadrosou as the processor contact and lists the reporter as recipient from 1 December; REQ-2026-0412 records the recipient change, confirmed by phone with the processor on the number in the agreement, and that her first envelope opens with a one-time code by email.",
    },
    {
      spots: ["e2", "e5", "e6", "e7", "e8", "e9", "e10"], reason: "real_infrastructure", accept: ["usual_pattern"],
      explain: "Her browser reached open.cloisend.net only: the two envelope resources at 09:38:12, the code request at 09:38:31 (the code mail from no-reply@cloisend.net arrived at 09:38:33), the open at 09:39:02 and the file download at 09:39:40, then the bureau's own website at 09:44. No other host appears between opening the file and the report.",
    },
  ],
  scope: {
    recipients: [], accounts: [], hosts: [],
    optional: { recipients: ["f.karavela@kranoria.gr"] },
  },
  keyTerms: ["Return-Path", "CNAME"],
  skills: [
    "Static analysis of an HTML attachment: where its forms post, what fields it asks for, what its script calls",
    "Reading a sandbox run of a local HTML file (hosts contacted, files written, processes)",
    "Envelope encryption: why an encrypted message arrives as an HTML file that posts to the service",
    "DMARC pass on aligned DKIM with an unaligned Return-Path (a sending service signing for the partner by CNAME)",
    "Tying a service domain to its owner (WHOIS registrant, name servers, OV certificate, the partner's SPF include and DKIM CNAME)",
    "Using earlier messages and the processor agreement to confirm the expected channel",
  ],
  reference:
    "Envelope encryption services deliver confidential mail as an HTML attachment that holds the encrypted content and opens in a browser by contacting the service, for example the Cisco Registered Envelope Service (now Cisco Secure Email Encryption Service), whose Recipient Guide describes the attachment securedoc_<date>T<time>.html as containing 'both the Registered Envelope and the encrypted content' that needs an Internet connection to decrypt, and Proofpoint Encryption, whose recipients open SecureMessageAtt.html. " +
    "The same shape is copied by credential lures: Cofense, 'Phishing in Disguise: How Email Security Brand Spoofing Erodes Trust' (December 2024), describes HTML attachments in the look of a secure email vendor that ask for credentials and send them to the attacker's server; Trustwave SpiderLabs, 'HTML File Attachments: Still A Threat' (October 2022), shows the pre-filled address and the form posting to the attacker's host; Armorblox research reported by KnowBe4 (October 2021) covers a campaign imitating Zix secure messages. " +
    "What tells them apart is where the form posts, what it asks for, who owns that host and whether the partner set the channel up. Organisation, partner, service and people are fictional.",
};
