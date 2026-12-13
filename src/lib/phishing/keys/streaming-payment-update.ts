import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "streaming-payment-update",
  verdict: "malicious",
  summary:
    "A 'payment declined' lure in the name of Flickwave, the streaming service. At a glance it is the real Flickwave mail: dark purple card, amber full-width button, Amsterdam footer. " +
    "But the wordmark and the display name both read 'Flikwave', and the sender domain flikwave-billing.com (missing the 'c', plus a word) was registered two days ago. " +
    "The text link shows flickwave.tv, the button and the link really go to a plain-HTTP page on flikwave-billing.com that asks for the account password and then the full card with CVV and date of birth. " +
    "Flickwave never asks for card details by mail link; billing is changed by signing in at flickwave.tv yourself. The same message went to 118 Traunfeld mailboxes.",
  indicators: [
    {
      spots: ["e3", "e4"], type: "user_clicked", weight: "bonus",
      explain: "Someone else clicked too: m.hofbauer's PC opened the same link (with his own address in it) at 07:22:18. He needs a call before he types anything.",
      proof: "Proxy: 2026-12-08 07:22:18, m.hofbauer, TU-GEO-PC114, GET flikwave-billing.com, 302.",
    },
    {
      spots: ["s5", "s1"], type: "brand_inconsistency", weight: "required",
      explain: "The logo and the display name say 'Flikwave'. The real brand is Flickwave; a brand never misspells its own name.",
    },
    {
      spots: ["s1", "h1", "s11", "s12", "e3", "e5", "e4", "e6", "e1", "e2", "e7", "e8"], type: "lookalike_domain", weight: "required",
      explain: "flikwave-billing.com drops one letter of the brand and adds a word. Flickwave mails from flickwave.tv.",
      proof: "WHOIS: registered 2026-12-06, privacy-masked; flickwave.tv belongs to Flickwave Media B.V. since 2013.",
    },
    {
      spots: ["s12", "s11"], type: "link_text_mismatch", weight: "required",
      explain: "The text reads flickwave.tv/account/billing; hovering shows http://flikwave-billing.com/... Only the real target counts.",
    },
    {
      spots: ["s11", "s12"], type: "no_https", weight: "required",
      explain: "The target is plain http://, and it asks for a password and a card. No real payment page is served without TLS.",
      proof: "URL tool: 'Not secure', no TLS on the final page.",
    },
    {
      spots: ["s9", "s10"], type: "urgency", weight: "required",
      explain: "48 hours and the loss of profiles and history: pressure to act before thinking.",
    },
    {
      spots: ["s10"], type: "threat_consequence", weight: "bonus",
      explain: "Threatening to delete profiles and watch history makes the reader fear a loss.",
    },
    {
      spots: ["s7"], type: "generic_greeting", weight: "bonus",
      explain: "'Dear Member' instead of the profile name: the sender does not know who the reader is.",
    },
    {
      spots: ["s11"], type: "payment_request", accept: ["credential_request"], weight: "bonus",
      explain: "The page wants the full card, CVV and date of birth: enough to use the card elsewhere.",
      proof: "URL tool: the form on card.php asks for card number, expiry, CVV and date of birth and posts to save.php.",
    },
    {
      spots: ["s1", "h1", "s11", "s12", "e3", "e5", "e4", "e6", "e1", "e2", "e7", "e8", "w1"], type: "new_domain", weight: "bonus",
      explain: "flikwave-billing.com is two days old and already sending to 118 mailboxes in one organisation.",
      proof: "WHOIS flikwave-billing.com: created 2026-12-06.",
    },
    {
      spots: ["h3"], type: "sending_software", accept: ["brand_inconsistency"], weight: "bonus",
      explain: "A streaming service sends billing mail from its own mail platform, not from a PHP script on a rented server.",
      proof: "X-Mailer: PHPMailer 6.9.1.",
    },
    {
      spots: ["e1", "e2", "e7", "e8", "t1"], type: "mass_recipients", accept: ["bulk_marketing"], weight: "bonus",
      explain: "The same message went to 118 mailboxes within minutes. The mail search shows it delivered to personal and shared mailboxes alike: a notice about one person's own account does not go to a whole organisation at once.",
      proof: "Message trace: 118 recipients, 118 delivered; Mail search delivery rows minutes apart.",
    },
    {
      spots: ["w1"], type: "bad_reputation", weight: "bonus",
      explain: "One intel engine already lists flikwave-billing.com two days after it was registered. Reputation on a fresh domain is usually thin; one hit is a bonus, never the whole case.",
    },
  ],
  decoys: [
    { spot: "h5", explain: "Our gateway's stamp: spf=pass for flikwave-billing.com, dkim=none, dmarc=none. The domain has no DMARC record, so DMARC is not applied rather than failed. The authentication is weak, but it does not fail; the giveaway is whose domain it is." },
    { spot: "s17", explain: "The Privacy link reaches the genuine flickwave.tv through an old path that still forwards (301 to /legal/privacy-statement). Kits copy an older genuine mail, footer included; the footer proves nothing either way." },
    { spot: "h4", explain: "Our gateway's spam score (++) is low: rspamd let it through to the inbox. A low score is not a clean verdict; the domain and the link decide." },
    { spot: "s19", explain: "Flickwave's real postal address, copied from a genuine mail. Public details prove nothing either way." },
    { spot: "s18", explain: "Real account mails also say which address they were sent to. Mass phishing fills it in from the recipient list." },
    { spot: "s4", explain: "Every outside mail gets the external banner, including the real Flickwave. It says 'outside', not 'bad'." },
    { spot: "h2", explain: "203.0.113.83 is listed in the SPF record of flikwave-billing.com, so SPF passes, for the attacker's own domain only." },
  ],
  auth: {
    sendingIp: "203.0.113.83",
    envelopeDomain: "flikwave-billing.com",
    fromDomain: "flikwave-billing.com",
    dkimDomain: "none",
    spfAuthorizes: true,
    dkimValid: false,
    spfAligned: true,
    dkimAligned: false,
    dmarcPolicy: "no record",
    dmarcResult: "none",
    explain:
      "Sending IP: our MX is mx1.traunfeld-uni.at (Postfix); its hop reads 'Received: from mail.flikwave-billing.com (mail.flikwave-billing.com [203.0.113.83])'. Our gateway's own Authentication-Results (authserv-id mx1.traunfeld-uni.at) sits right above it. " +
      "Envelope: Return-Path billing@flikwave-billing.com; TXT flikwave-billing.com 'v=spf1 ip4:203.0.113.83 -all' authorises it: SPF pass, aligned with From. " +
      "DKIM: no DKIM-Signature header (none). DMARC (RFC 9989): _dmarc.flikwave-billing.com has no record, so there is no DMARC result. " +
      "Nothing here says anything about flickwave.tv, whose own DMARC is p=reject: the attacker did not spoof the real domain, they registered a look-alike.",
  },
  actions: {
    required: ["purge_mailboxes", "block_sender", "block_url", "check_clicks", { action: "confirm_with_user", optional: true }, { action: "escalate_tier2", optional: true }],
    wrong: ["close_tune_detection", "release_message", "mark_spam", "isolate_host"],
  },
  skills: ["Misspelled brand names and wordmarks", "Look-alike sender domains", "Link text versus real target", "Plain HTTP payment pages"],
  reference:
    "Streaming-subscription 'payment declined' phishing is a long-running consumer lure (Check Point Research brand phishing reports list a streaming brand in the top ten in most quarters of 2024 and 2025; FTC consumer alerts on streaming billing phishing). Brand is fictional.",
};
