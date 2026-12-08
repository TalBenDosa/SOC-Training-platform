import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "ceo-quick-task",
  verdict: "malicious",
  summary:
    "Business email compromise of the gift-card kind. The display name is our CEO, but the address is a free Postmeld webmail account, and every reply is steered by " +
    "Reply-To to nexacorp-ceo.com, a domain registered three days ago that the attacker reads. The text is classic pretexting: unreachable by phone, a secret, " +
    "gift-card codes as photos within the hour, 'I will reimburse you personally'. SPF, DKIM and DMARC all pass, but for postmeld.com: they prove the webmail provider " +
    "sent it, not that Richard Hale wrote it. Gift cards are never bought this way at NexaCorp; check with the CEO on a known number.",
  indicators: [
    {
      spots: ["s1"], type: "freemail_sender", weight: "required",
      explain: "Our CEO writes from @nexacorp.com. A free webmail address with his name in the display field is the oldest executive impersonation trick.",
      proof: "From domain postmeld.com: free webmail provider (WHOIS registrant Postmeld GmbH, category Free webmail).",
    },
    {
      spots: ["s16", "h1"], type: "reply_to_mismatch", weight: "required",
      explain: "Replies do not go back to the sender but to richard.hale@nexacorp-ceo.com. The attacker splits sending (webmail) and receiving (their own domain) so the conversation stays with them.",
      proof: "Headers: Reply-To differs from From and Return-Path; message trace shows a colleague's reply went to nexacorp-ceo.com.",
    },
    {
      spots: ["s10"], type: "payment_request", weight: "required",
      explain: "Gift cards are cash that cannot be recalled once the codes are shared. No business process buys client gifts by sending photos of card codes.",
    },
    {
      spots: ["s16", "h1"], type: "new_domain", weight: "required",
      explain: "The reply domain is three days old and only wears the company name. A real executive office does not live on a fresh look-alike domain.",
      proof: "WHOIS nexacorp-ceo.com: registered 2026-12-05, privacy-masked, parking name servers; first seen 2026-12-06.",
    },
    {
      spots: ["s11", "s2"], type: "urgency", weight: "bonus",
      explain: "'Within the next hour' and 'Are you at your desk?' push the reader to act before checking.",
    },
    {
      spots: ["s8", "s12"], type: "unusual_request", weight: "bonus",
      explain: "Secrecy plus personal reimbursement takes the purchase outside every approval and expense process.",
    },
    {
      spots: ["s4", "h5"], type: "external_origin", weight: "bonus",
      explain: "A message from our CEO would come from inside the tenant; the banner and AuthAs Anonymous show it came from the internet.",
    },
    {
      spots: ["s5"], type: "display_name_spoof", weight: "bonus",
      explain: "Outlook's first-contact tip: you have never received mail from this address, although the name is someone you hear from every week.",
    },
    {
      spots: ["h3"], type: "odd_timing", weight: "bonus",
      explain: "The webmail session came from a commercial VPN exit in Romania while the 'CEO' claims to be in meetings in Mayfair.",
      proof: "X-Originating-IP 203.0.113.74: AS64520 Kaleido Cloud, VPN exit.",
    },
  ],
  decoys: [
    { spot: "h2", explain: "The DKIM signature is Postmeld's own (d=postmeld.com, key at pm2024._domainkey.postmeld.com) and it verifies. Postmeld signs every user's mail; it says nothing about who typed the message." },
    { spot: "h6", explain: "198.51.100.211 is a Postmeld outbound server inside _spf.postmeld.com. SPF passes for the provider, as it does for every Postmeld user." },
    { spot: "s14", explain: "Name and title are correct; they are on the public website. A correct signature is not evidence either way." },
    { spot: "h4", explain: "Return-Path matches From. That is normal for webmail; the mismatch that matters is Reply-To." },
  ],
  auth: {
    sendingIp: "198.51.100.211",
    envelopeDomain: "postmeld.com",
    fromDomain: "postmeld.com",
    dkimDomain: "postmeld.com",
    spfAuthorizes: true,
    dkimValid: true,
    spfAligned: true,
    dkimAligned: true,
    dmarcPolicy: "reject",
    dmarcPass: true,
    explain:
      "Sending IP: 'Received: from out-04.smtp.postmeld.com (198.51.100.211)' is the hop into Microsoft; 203.0.113.74 below it is the webmail user's own connection (also in X-Originating-IP). " +
      "SPF: Return-Path exec.richardhale@postmeld.com; TXT postmeld.com is 'include:_spf.postmeld.com', and _spf.postmeld.com lists 198.51.100.208/29, which holds .211: pass, aligned with From. " +
      "DKIM: d=postmeld.com s=pm2024, key published, signature verifies, aligned. DMARC: _dmarc.postmeld.com p=reject, and both mechanisms pass aligned: pass. " +
      "Everything authenticates the free webmail provider. Nothing in it ties the message to nexacorp.com, and the Reply-To domain is not part of any of these checks.",
  },
  actions: {
    required: ["verify_out_of_band", "block_sender", "purge_mailboxes", "check_clicks"],
    wrong: ["release_message", "isolate_host", "block_hash"],
  },
  reference:
    "Executive gift-card BEC; FBI IC3 2025 Internet Crime Report (published April 2026) ranks BEC second by reported loss, about USD 3.04 billion.",
};
