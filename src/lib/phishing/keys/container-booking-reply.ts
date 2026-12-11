import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "container-booking-reply",
  verdict: "malicious",
  summary:
    "Reply-chain (thread hijacking) malware delivery. The attacker stole an October conversation between Torben Ahlgrimm and Nordhavn Shipping, probably from an infected mailbox, " +
    "and replied to it seven weeks later from a different compromised mailbox, office@brunvik-atelier.no, with Marta's name in the display field. SPF, DKIM and DMARC pass, " +
    "but for brunvik-atelier.no, a Norwegian craft studio with nothing to do with shipping, and the message was submitted from a residential proxy in Indonesia. " +
    "The short generic text does not sound like Marta, the attachment is an encrypted ZIP whose password is in the body so the gateway cannot scan it, and inside is " +
    "Booking_48817_docs.pdf.js, a JScript downloader that pulls a loader DLL and runs it with rundll32. Qakbot and Pikabot campaigns worked exactly this way. The stolen thread may have leaked from either side, including t.ahlgrimm's own mailbox, so check his mailbox for compromise too and warn Nordhavn Shipping through a known contact.",
  indicators: [
    {
      spots: ["s2", "h3", "s12"], type: "unexpected_thread", weight: "required",
      explain: "A real thread, quiet since 16 October, suddenly gets an answer that ignores Torben's last question (the MRN) and only pushes an archive. Stolen threads make a lure feel expected.",
      proof: "Headers: In-Reply-To and References point to Torben's October message, but the reply comes from a mailbox that was never in the thread.",
    },
    {
      spots: ["s1", "h1", "s5"], type: "display_name_spoof", weight: "required",
      explain: "The name is Marta Lindholm; the address is office@brunvik-atelier.no. Marta writes from nordhavn-shipping.dk, as the quoted text shows. The mail client even warns that this address is new to the recipient.",
      proof: "From header and DKIM d=: the address and the signature belong to brunvik-atelier.no, an unrelated small business (WHOIS registrant Brunvik Atelier AS); the thread partner is nordhavn-shipping.dk.",
    },
    {
      spots: ["a1", "s8"], type: "password_archive", weight: "required",
      explain: "Encrypting the ZIP and giving the password in the same mail has one purpose: stop the mail gateway from looking inside. Real partners send PDFs.",
      proof: "Attachment tool: ZipCrypto-encrypted, so the gateway could not open the entry. X-MS-Exchange-AtpMessageProperties SA|SL only records that Safe Attachments and Safe Links processed the message; it does not mean the content inside the archive was inspected.",
    },
    {
      spots: ["a1"], type: "double_extension", weight: "required",
      explain: "Booking_48817_docs.pdf.js shows as 'Booking_48817_docs.pdf' in Explorer because Windows does not show known file name extensions by default. Double-clicking runs a script, not a PDF reader.",
      proof: "Attachment tool: the only entry is a JScript file; the sandbox shows wscript.exe, a download and rundll32.",
    },
    {
      spots: ["a1"], type: "risky_attachment", weight: "bonus",
      explain: "JScript inside an archive runs with the user's rights through Windows Script Host; there is no business reason to receive one.",
    },
    {
      spots: ["a1"], type: "malicious_hash", weight: "bonus",
      explain: "The inner script hash was first seen this morning and is already tagged as a loader downloader; the dropped DLL talks to a known C2.",
      proof: "Attachment tool: inner SHA-256 2570e299...; sandbox DLL e8345de5...; C2 203.0.113.87:2222.",
    },
    {
      spots: ["s6", "s7", "s10"], type: "brand_inconsistency", weight: "bonus",
      explain: "Marta writes 'Dear Torben' and signs with her full signature; this reply is 'Hello', one generic line and a bare first name. Hijack replies are templated across thousands of threads.",
    },
    {
      spots: ["h7"], type: "sending_software", accept: ["odd_timing"], weight: "bonus",
      explain: "The message entered the studio's server through an authenticated login (ESMTPSA) from 203.0.113.93, not from the studio's office. Someone logged in with the studio's password from a residential proxy and sent it.",
      proof: "Received: from [203.0.113.93] (unknown [203.0.113.93]) by mx.brunvik-atelier.no (Postfix) with ESMTPSA; IP tool: 203.0.113.93 residential proxy.",
    },
  ],
  decoys: [
    { spot: "e4", explain: "Torben's own sign-ins: the office address, his Outlook client, nothing new. The stolen thread could have leaked from Nordhavn's side; nothing here says his mailbox was taken, but keep watching it." },
    { spot: "e3", explain: "Marta's genuine October message from nordhavn-shipping.dk. It is the yardstick for the reply: different domain, different tenant, a full signature." },
    { spot: "s4", explain: "The external banner is correct but says nothing new: Marta's genuine mails are external too." },
    { spot: "s17", explain: "Marta's quoted signature is genuine; it was copied from the stolen thread. Comparing it with the new message is useful, but the quoted text itself is not an indicator." },
    { spot: "h2", explain: "203.0.113.78 is the studio's own mail server and it is in the studio's SPF record, so SPF passes. The mailbox was compromised, so authentication cannot help here." },
    { spot: "h6", explain: "The DKIM signature is the studio's own (key at mail._domainkey.brunvik-atelier.no) and it verifies. A stolen mailbox signs with the real key." },
    { spot: "s15", explain: "The quoted From line of Marta's October mail is the genuine partner address." },
  ],
  auth: {
    sendingIp: "203.0.113.78",
    envelopeDomain: "brunvik-atelier.no",
    fromDomain: "brunvik-atelier.no",
    dkimDomain: "brunvik-atelier.no",
    spfAuthorizes: true,
    dkimValid: true,
    spfAligned: true,
    dkimAligned: true,
    dmarcPolicy: "none",
    dmarcResult: "pass",
    explain:
      "Sending IP: 'Received: from mx.brunvik-atelier.no (203.0.113.78)' is the hop into Microsoft; [203.0.113.93] below it is the client that logged in to the studio's server (ESMTPSA), a residential proxy in Indonesia. " +
      "SPF: Return-Path office@brunvik-atelier.no; TXT brunvik-atelier.no is 'v=spf1 a mx ip4:203.0.113.78 -all': authorised by the a and ip4 terms, aligned with From. " +
      "DKIM: d=brunvik-atelier.no s=mail, key published, signature verifies, aligned. DMARC (RFC 9989): _dmarc.brunvik-atelier.no p=none, both pass aligned: pass. " +
      "Authentication proves the studio's server sent it with the studio's key. It cannot tell that the studio's password was stolen, and it says nothing about Nordhavn Shipping.",
  },
  actions: {
    required: [
      "purge_mailboxes",
      "block_hash",
      { action: "block_url", targets: ["http://203.0.113.86/gate/q8.dat"] },
      { action: "block_ip", targets: ["203.0.113.87"] },
      "notify_partner",
      "check_clicks",
    ],
    wrong: ["release_message", "mark_spam", "isolate_host"],
  },
  scope: { recipients: ["t.ahlgrimm@elbquai-spedition.de"], accounts: [], hosts: [] },
  skills: ["Thread hijacking", "Display name versus address", "Password-protected archives", "Hidden double extensions", "Reading In-Reply-To and References"],
  reference:
    "Qakbot and Pikabot reply-chain (thread hijacking) campaigns with password-protected archives and script loaders (Proofpoint TA577 reporting 2022 to 2024; Sophos Qakbot research); password-protected archives as described in CISA AA20-280A (Emotet).",
};
