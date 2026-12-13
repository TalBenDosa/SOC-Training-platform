import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "ceo-quick-task",
  verdict: "malicious",
  summary:
    "Business email compromise of the gift-card kind. The display name is our CEO, but the address is a free Orbimail webmail account, and every reply is steered by " +
    "Reply-To to quillbarrow-ceo.com, a domain registered three days ago that the attacker reads. The text is classic pretexting: unreachable by phone, a secret, " +
    "gift-card codes as photos within the hour, 'I will reimburse you personally'. SPF, DKIM and DMARC all pass, but for orbimail.io: they prove the webmail provider " +
    "sent it, not that Gareth Pennock wrote it. Gift cards are never bought this way at Quillbarrow (the finance policy says so); check with the CEO on the number in the directory, and talk to the colleague who already replied.",
  indicators: [
    {
      spots: ["s1", "e5"], type: "freemail_sender", accept: ["impersonates_contact"], weight: "required",
      explain: "Our CEO writes from gareth.pennock@quillbarrow.co.uk (the directory lists no other address). A free webmail address with his name in the display field is the oldest executive impersonation trick.",
      proof: "From domain orbimail.io: free webmail provider (WHOIS registrant Orbimail GmbH, category Free webmail).",
    },
    {
      spots: ["s16", "h1"], type: "reply_to_mismatch", accept: ["lookalike_domain"], weight: "required",
      explain: "Press Reply: the reply draft is addressed to gareth.pennock@quillbarrow-ceo.com, not to the sender. The Reply-To header steers every answer there. The attacker splits sending (webmail) and receiving (their own domain) so the conversation stays with them.",
      proof: "Reply draft and the Reply-To header.",
    },
    {
      spots: ["s10"], type: "payment_request", accept: ["unusual_request"], weight: "required",
      explain: "Gift cards are cash that cannot be recalled once the codes are shared. No business process buys client gifts by sending photos of card codes.",
    },
    {
      spots: ["e3"], type: "user_replied", accept: ["unexpected_thread", "reply_to_mismatch"], weight: "bonus",
      explain: "Someone already answered: n.oduya's reply left at 08:11 for gareth.pennock@quillbarrow-ceo.com. The attacker now has a willing contact, so call her before the gift-card codes follow.",
      proof: "Mail search: 08:11:26, RE: Are you at your desk?, n.oduya@quillbarrow.co.uk to gareth.pennock@quillbarrow-ceo.com, Sent (outbound).",
    },
    {
      spots: ["s16", "h1", "w3"], type: "new_domain", weight: "bonus",
      explain: "The reply domain is three days old and only wears the company name. A real executive office does not live on a fresh look-alike domain.",
      proof: "WHOIS quillbarrow-ceo.com: registered 2026-12-05, privacy-masked, parking name servers; first seen 2026-12-06.",
    },
    {
      spots: ["s11", "s2"], type: "urgency", weight: "required",
      explain: "'Within the next hour' and 'Are you at your desk?' push the reader to act before checking.",
    },
    {
      spots: ["s8", "s12", "s9"], type: "unusual_request", weight: "bonus",
      explain: "Secrecy plus personal reimbursement takes the purchase outside every approval and expense process, and 'can't take calls' closes the one check that would end it: a call to the real person on a known number.",
    },
    {
      spots: ["s4", "h5"], type: "external_origin", weight: "bonus",
      explain: "A message from our CEO would come from inside the tenant; the banner and AuthAs Anonymous show it came from the internet.",
    },
    {
      spots: ["s1", "s5"], type: "display_name_spoof", weight: "bonus",
      explain: "The mail client's first-contact tip: you have never received mail from this address, although the name is someone you hear from every week.",
    },
    {
      spots: ["h3"], type: "odd_timing", weight: "bonus",
      explain: "The webmail session came from a commercial VPN exit in Romania while the 'CEO' claims to be at a client site in Manchester.",
      proof: "X-Originating-IP 203.0.113.74: AS64520 Kaleido Cloud, VPN exit.",
    },
  ],
  decoys: [
    { spot: "h2", explain: "The DKIM signature is Orbimail's own (d=orbimail.io, key at pm2024._domainkey.orbimail.io) and it verifies. Orbimail signs every user's mail; it says nothing about who typed the message." },
    { spot: "h6", explain: "198.51.100.211 is an Orbimail outbound server inside _spf.orbimail.io. SPF passes for the provider, as it does for every Orbimail user." },
    { spot: "s14", explain: "Name and title are correct; they are on the public website. A correct signature is not evidence either way." },
    { spot: "e4", explain: "A genuine mail from the CEO yesterday, from gareth.pennock@quillbarrow.co.uk inside our tenant. It shows his real address; it is not a tell." },
    { spot: "h4", explain: "Return-Path matches From. That is normal for webmail; the mismatch that matters is Reply-To." },
  ],
  clears: [
    { spots: ["h7", "h2"], reason: "aligned_auth",
      explain: "Our gateway's stamp shows SPF, DKIM and DMARC passing for orbimail.io: the message really left the mail system of orbimail.io, so the sender is not forged. That is worth checking and worth knowing, but it proves who sent it, not that it is safe: the question moves to who controls that account or domain." },
  ],
  auth: {
    sendingIp: "198.51.100.211",
    envelopeDomain: "orbimail.io",
    fromDomain: "orbimail.io",
    dkimDomain: "orbimail.io",
    spfAuthorizes: true,
    dkimValid: true,
    spfAligned: true,
    dkimAligned: true,
    dmarcPolicy: "reject",
    dmarcResult: "pass",
    explain:
      "Sending IP: 'Received: from out-04.smtp.orbimail.io (198.51.100.211)' is the hop into Microsoft; the hop below it is Orbimail's own webmail front-end handing the message to its outbound server; the address the user connected from, 203.0.113.74, is only recorded in X-Originating-IP. " +
      "SPF: Return-Path exec.garethpennock@orbimail.io; TXT orbimail.io is 'include:_spf.orbimail.io', and _spf.orbimail.io lists 198.51.100.208/29, which holds .211: pass, aligned with From. " +
      "DKIM: d=orbimail.io s=pm2024, key published, signature verifies, aligned. DMARC (RFC 9989): _dmarc.orbimail.io p=reject, and both mechanisms pass aligned: pass. " +
      "Everything authenticates the free webmail provider. Nothing in it ties the message to quillbarrow.co.uk, and the Reply-To domain is not part of any of these checks.",
  },
  actions: {
    required: ["verify_out_of_band", "contact_actor_user", "block_sender", "purge_mailboxes", { action: "confirm_with_user", optional: true }, { action: "escalate_tier2", optional: true }],
    wrong: ["close_tune_detection", "release_message", "isolate_host", "block_hash"],
  },
  skills: ["Reply-To versus From", "Free webmail posing as an executive", "Gift card requests", "WHOIS age of a reply domain", "Authentication pass on a webmail provider"],
  reference:
    "Executive gift-card BEC; FBI IC3 2025 Internet Crime Report (published April 2026) ranks BEC second by reported loss, about USD 3.04 billion.",
};
