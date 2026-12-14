import type { PhishKey } from "../types";

const DOMAIN_SPOTS = ["s1", "h1", "s11", "e1", "e2", "e7", "e8", "e3", "e4", "e5", "e6"];

export const key: PhishKey = {
  id: "streaming-payment-update",
  verdict: "malicious",
  summary:
    "A 'payment problem' lure in the name of Flickwave, the streaming service. Reading the mail does not decide it: it is Flickwave's own layout and wording (dark purple card, amber full-width button, a first-name greeting and the account address line, the Amsterdam footer), " +
    "it threatens nothing worse than the hold Flickwave really applies after failed retries, and the sender domain flickwave-members.com is a name Flickwave could own, since brands register separate domains for member mail. " +
    "One look-up decides it. The domain lookup shows flickwave-members.com created on 6 December at NameSilo with the owner hidden, on the registrar's own name servers and a Let's Encrypt certificate from the same evening, hosted with its mail server on one rented address in Lithuania. " +
    "Her own genuine Flickwave receipt from November, in mail search, came from info@account.flickwave.tv, a name under Flickwave's real domain. That domain, flickwave.tv, belongs to Flickwave Media B.V. since 2013, at MarkMonitor, on its own name servers, with an organisation-validated certificate: none of those fingerprints is on flickwave-members.com. " +
    "The URLs tool shows what the button is for: a copy of the Flickwave sign-in that asks for the account password, then name, card number, expiry, CVV and date of birth, all posted to flickwave-members.com. " +
    "The message trace shows the rest: 118 Traunfeld mailboxes, shared office mailboxes among them, got the same 'personal' billing notice within minutes, and m.hofbauer opened the link. " +
    "Purge the copies, block the sender domain and the link host (never flickwave.tv), and find everyone who opened it.",
  indicators: [
    {
      spots: ["w1", ...DOMAIN_SPOTS], type: "new_domain", accept: ["lookalike_domain"], weight: "required", decides: true,
      explain:
        "The ownership record decides it. flickwave-members.com was registered two days before the mail, privacy-masked, at a retail registrar, on the registrar's name servers, with a free certificate from the same evening. " +
        "Flickwave's own domain flickwave.tv has been registered to Flickwave Media B.V. since 2013 at MarkMonitor, with its own name servers and an organisation-validated certificate, and her genuine November receipt came from info@account.flickwave.tv, under that domain. A brand's new mail domain would carry the same owner and the same fingerprints; this one carries none.",
      proof: "Domain lookup / WHOIS: flickwave-members.com created 2026-12-06, NameSilo, LLC, REDACTED FOR PRIVACY, ns1 to ns3.dnsowl.com, Let's Encrypt certificate and CT 2026-12-06; flickwave.tv created 2013-02-18, Flickwave Media B.V., MarkMonitor Inc., DigiCert OV certificate. Mail search: her receipt of 2026-11-08 from info@account.flickwave.tv.",
    },
    {
      spots: ["s11"], type: "credential_request", accept: ["payment_request"], weight: "required",
      explain: "The mail itself asks for nothing; the button does. Run in the sandbox, it opens a copy of the Flickwave sign-in that asks for the account password, then the full card with CVV and date of birth: enough to take the account and to use the card anywhere. Flickwave's own billing page sits behind the sign-in on flickwave.tv and never asks for a date of birth.",
      proof: "URLs tool: step 1 asks for the Flickwave email and password, step 2 for name on card, card number, expiry, CVV and date of birth; the form posts to https://flickwave-members.com/account/save.",
    },
    {
      spots: ["t1", "e1", "e2", "e7", "e8"], type: "mass_recipients", accept: ["bulk_marketing"], weight: "bonus",
      explain: "A billing notice is about one person's own account, yet the same message reached 118 Traunfeld mailboxes within minutes, including shared office mailboxes (geo-office@, studienservice@) that hold no streaming membership. That is a campaign against the university's address list, not Flickwave writing to its members.",
      proof: "Message trace: 118 recipients, 118 delivered; Mail search: delivery rows minutes apart, shared mailboxes among them.",
    },
    {
      spots: ["e3", "e4"], type: "user_clicked", weight: "bonus",
      explain: "Someone else clicked too: m.hofbauer's PC opened the same link (with his own address in it) at 07:22:18 and loaded the payment page. He needs a call before he types anything, and s.pichler opened it at 07:48 before she forwarded it.",
      proof: "Proxy: 2026-12-08 07:22:18, m.hofbauer, TU-GEO-PC114, GET flickwave-members.com, 302, then the payment page.",
    },
    {
      spots: DOMAIN_SPOTS, type: "lookalike_domain", accept: ["new_domain"], weight: "bonus",
      explain: "A weak signal on its own: flickwave-members.com is the brand name plus a word, which is how kit domains are built, but also how brands name real mail domains. Only the ownership record above turns it into a finding.",
    },
    {
      spots: ["h3"], type: "sending_software", accept: ["brand_inconsistency"], weight: "bonus",
      explain: "The headers show PHPMailer on a rented server that also hosts the web page. A streaming service sends billing mail from its own mail platform; on its own this is a hint, not proof.",
      proof: "Headers: X-Mailer: PHPMailer 6.9.1; the lowest Received line, mail.flickwave-members.com [203.0.113.83].",
    },
  ],
  decoys: [
    { spot: "e9", explain: "A genuine Flickwave receipt from November, from info@account.flickwave.tv, a name under flickwave.tv (Flickwave Media B.V. since 2013). It is the yardstick, not a finding." },
    { spot: "s5", explain: "The wordmark is Flickwave's own, correctly spelled. A copy of a genuine mail looks the same; the look proves nothing either way." },
    { spot: "s7", explain: "A first-name greeting is how Flickwave's own account mail opens. A mass mailing fills names in from a list just as easily; the greeting proves nothing either way." },
    { spot: "s9", explain: "Retrying a failed payment over a few days is what Flickwave really does, and the mail says so calmly. There is no deadline in it." },
    { spot: "s10", explain: "A membership put on hold after failed retries is Flickwave's real policy; it is information, not a threat of loss." },
    { spot: "s12", explain: "Pointing to the app is what the genuine mail says too. A copy keeps such lines so it looks complete." },
    { spot: "h5", explain: "Our gateway's stamp: spf=pass for flickwave-members.com, dkim=none, dmarc=none. The domain has no DMARC record, so DMARC is not applied rather than failed. A pass only says which domain sent it; whose domain it is decides." },
    { spot: "s17", explain: "The Privacy link reaches the genuine flickwave.tv through an old path that still forwards (301 to /legal/privacy-statement). Copied footers point to the real site; the footer proves nothing either way." },
    { spot: "h4", explain: "Our gateway's spam score (++) is low: rspamd let it through to the inbox. A low score is not a clean verdict." },
    { spot: "s19", explain: "Flickwave's real postal address, as in its genuine mail. Public details prove nothing either way." },
    { spot: "s18", explain: "Real account mails also say which address they were sent to. A mass mailing fills it in from the recipient list." },
    { spot: "s4", explain: "Every outside mail gets the external banner, including the real Flickwave. It says 'outside', not 'bad'." },
    { spot: "h2", explain: "203.0.113.83 is listed in the SPF record of flickwave-members.com, so SPF passes, for that domain only." },
  ],
  clears: [
    { spots: ["w2", "s15", "s16"], reason: "brand_owned_domain", accept: ["real_infrastructure"],
      explain: "flickwave.tv is Flickwave's real domain (Flickwave Media B.V. since 2013, MarkMonitor, its own name servers, OV certificate), and the footer links really go there. It is the yardstick flickwave-members.com fails, and it must stay unblocked." },
  ],
  auth: {
    sendingIp: "203.0.113.83",
    envelopeDomain: "flickwave-members.com",
    fromDomain: "flickwave-members.com",
    dkimDomain: "none",
    spfAuthorizes: true,
    dkimValid: false,
    spfAligned: true,
    dkimAligned: false,
    dmarcPolicy: "no record",
    dmarcResult: "none",
    explain:
      "Sending IP: our MX is mx1.traunfeld-uni.at (Postfix); its hop reads 'Received: from mail.flickwave-members.com (mail.flickwave-members.com [203.0.113.83])'. Our gateway's own Authentication-Results (authserv-id mx1.traunfeld-uni.at) sits right above it. " +
      "Envelope: Return-Path info@flickwave-members.com; TXT flickwave-members.com 'v=spf1 ip4:203.0.113.83 -all' authorises it: SPF pass, aligned with From. " +
      "DKIM: no DKIM-Signature header (none). DMARC (RFC 9989): _dmarc.flickwave-members.com has no record, so there is no DMARC result. " +
      "Nothing here says anything about flickwave.tv, whose own DMARC is p=reject: the sender did not forge the real domain, it registered a domain of its own.",
  },
  actions: {
    required: [
      "purge_mailboxes", "block_sender", "block_url", "check_clicks",
      { action: "contact_actor_user", optional: true }, { action: "notify_user", optional: true },
      { action: "confirm_with_user", optional: true }, { action: "escalate_tier2", optional: true },
    ],
    wrong: ["close_tune_detection", "release_message", "mark_spam", "isolate_host", "genuine_go_ahead"],
  },
  skills: ["Brand-plus-word sender domains", "Domain ownership against the brand's real domain", "Running a link in the sandbox", "Reading the message trace for a campaign"],
  reference:
    "Streaming-subscription 'payment declined' phishing is a long-running consumer lure (Check Point Research brand phishing reports list a streaming brand in the top ten in most quarters of 2024 and 2025; FTC consumer alerts on streaming billing phishing). Brand is fictional.",
};
