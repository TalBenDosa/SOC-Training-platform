import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "wallet-activity-review",
  verdict: "malicious",
  summary:
    "Account-limitation phishing in Paylio's name, built so that reading the message does not decide it. The mail is a clean copy of Paylio's own layout (green wordmark, pill button, Luxembourg footer), it greets the studio by name, " +
    "and it comes from paylio-alerts.com, a name that Paylio could own: brands do register separate domains for alerts and notices. SPF, DKIM and DMARC all pass, because whoever registered paylio-alerts.com set them up through an email service provider. " +
    "Two tool facts decide it. The domain lookup: paylio-alerts.com was created on 5 December at NameCheap with a privacy-masked registrant and the registrar's own name servers, while every Paylio domain is registered by Paylio Payments Europe S.A. at MarkMonitor on ns1 to ns3.paylio.money. " +
    "And the URLs tool: 'Review activity' opens a Paylio-style sign-in page whose form posts the wallet password, and then the full card with CVV, to a folder of brackwater-campsite.com, an unrelated camping site. Paylio's own sign-in is on www.paylio.money. " +
    "Nobody clicked; purge the three copies, block the sender domain and the landing and collection hosts, and report the domain.",
  indicators: [
    {
      spots: ["s1", "h1", "h2", "s11", "e1", "e2", "e3", "w1"], type: "new_domain", accept: ["lookalike_domain"], weight: "required", decides: true,
      explain:
        "The name alone proves nothing: Paylio could own a domain like paylio-alerts.com. Ownership does. The domain was created three days before the mail, at a retail registrar, with the registrant hidden and the registrar's default name servers. " +
        "Paylio's domains are registered by the company itself at MarkMonitor and use Paylio's own name servers. A new name with none of the owner's fingerprints is not Paylio's.",
      proof:
        "Domain lookup / WHOIS: paylio-alerts.com created 2026-12-05, registrar NameCheap, registrant REDACTED FOR PRIVACY, name servers dns1/dns2.registrar-servers.com, certificate Let's Encrypt with no organisation, CT first seen 2026-12-05. " +
        "paylio.money: created 2015-03-02, MarkMonitor, Paylio Payments Europe S.A., ns1 to ns3.paylio.money.",
    },
    {
      spots: ["s11"], type: "form_offsite", accept: ["credential_request"], weight: "required", decides: true,
      explain:
        "Follow the button instead of trusting its host. The sign-in page loads from paylio-alerts.com, but both forms (password, then card) post to a PHP file inside the uploads folder of brackwater-campsite.com, a camping site registered in 2014. " +
        "That is a collection script on a hacked site, not a payment company's sign-in.",
      proof: "URLs tool: paylio-alerts.com/account/review 302 to /signin; formAction and both POSTs go to brackwater-campsite.com/wp-content/uploads/2026/12/pl/next.php; the second page asks for card number, expiry, CVV and date of birth.",
    },
    {
      spots: ["s8"], type: "credential_request", weight: "required",
      explain: "'Sign in and confirm your identity and the card' means typing the wallet password and the full card into the page behind the button.",
      proof: "URLs tool: the sign-in form, then the card form with CVV and date of birth.",
    },
    {
      spots: ["h4"], type: "sending_software", accept: ["brand_inconsistency"], weight: "bonus",
      explain: "Paylio sends from its own servers (mta-2x.em.paylio.money, as on last week's statement). This came from a shared pool of an email service provider with a bounce domain under paylio-alerts.com.",
      proof: "Headers: Received from mta205.sendrift.net [198.51.100.205]; Mail search: the 30 November statement has a Message-ID from mta-22.em.paylio.money.",
    },
    {
      spots: ["s9"], type: "urgency", weight: "bonus",
      explain: "72 hours, or the payout goes through: pressure to act before checking.",
    },
    {
      spots: ["s10", "s5"], type: "threat_consequence", weight: "bonus",
      explain: "Losing EUR 749 and a limited wallet is the threat that makes a finance person click.",
    },
  ],
  decoys: [
    { spot: "e5", explain: "The studio really has a Paylio Business wallet. That explains why a Paylio message is plausible; it says nothing about who sent this one." },
    { spot: "h3", explain: "The DKIM signature is valid and aligned, for paylio-alerts.com. Anyone who registers a domain can sign for it; a passing signature only tells you which domain signed." },
    { spot: "s4", explain: "The wordmark and layout are right. Copying a brand's template takes minutes; it is not evidence either way." },
    { spot: "s6", explain: "The greeting uses the studio's name, which is on its public website and its invoices. A named greeting does not prove the sender knows the account." },
    { spot: "s17", explain: "The Security Centre link is the real www.paylio.money page. Copied footers point to the brand; follow the button, not the footer." },
    { spot: "s19", explain: "'Paylio will never ask for your password by email' is copied from Paylio's own footer." },
    { spot: "s20", explain: "Paylio's real company address, copied. Public details prove nothing." },
    { spot: "s12", explain: "A case reference looks official, but anyone can invent one." },
  ],
  clears: [
    { spots: ["h5", "h3"], reason: "aligned_auth",
      explain: "Our gateway's stamp shows SPF, DKIM and DMARC passing for paylio-alerts.com: the message really left the mail system of paylio-alerts.com, so the sender is not forged. That is worth checking and worth knowing, but it proves who sent it, not that it is safe: the question moves to who controls that account or domain." },
    { spots: ["e4"], reason: "real_infrastructure", accept: ["brand_owned_domain", "aligned_auth"],
      explain: "The 30 November statement is Paylio's own mail: service@paylio.money, written by mta-22.em.paylio.money. It is the yardstick for what Paylio's mail looks like in the headers." },
  ],
  auth: {
    sendingIp: "198.51.100.205",
    envelopeDomain: "bounce.paylio-alerts.com",
    fromDomain: "paylio-alerts.com",
    dkimDomain: "paylio-alerts.com",
    spfAuthorizes: true,
    dkimValid: true,
    spfAligned: true,
    dkimAligned: true,
    dmarcPolicy: "none",
    dmarcResult: "pass",
    explain:
      "Sending IP: the hop into Google (our gateway; its stamp with authserv-id mx.google.com sits right below it) is 'Received: from mta205.sendrift.net (mta205.sendrift.net. [198.51.100.205]) by mx.google.com'. " +
      "SPF: Return-Path bounce-28817.pl@bounce.paylio-alerts.com; TXT bounce.paylio-alerts.com is 'include:_spf.sendrift.net', which lists 198.51.100.200/29: pass. bounce.paylio-alerts.com and paylio-alerts.com share the organisational domain: aligned (relaxed). " +
      "DKIM: d=paylio-alerts.com s=sr1, key published, verifies, aligned. DMARC (RFC 9989): _dmarc.paylio-alerts.com 'p=none'; both pass aligned: pass. " +
      "Everything authenticates, for paylio-alerts.com. Authentication tells you which domain sent the mail; only the domain lookup tells you who owns that domain.",
  },
  actions: {
    required: ["purge_mailboxes", "block_sender", "block_url", "report_brand", { action: "confirm_with_user", optional: true }, { action: "escalate_tier2", optional: true }],
    wrong: ["close_tune_detection", "release_message", "mark_spam", "isolate_host", "genuine_go_ahead"],
  },
  skills: ["Proving domain ownership with WHOIS and RDAP", "Following the link to the form action", "Authentication that passes for the sender's own domain", "Account-limitation lures"],
  reference:
    "Payment-wallet 'account limited' and 'unusual activity' phishing (APWG Phishing Activity Trends Reports 2025 list payment services among the most targeted sectors); brand-plus-word domains studied in Kintis et al., 'Hiding in Plain Sight: A Longitudinal Study of Combosquatting Abuse' (ACM CCS 2017); " +
    "credential forms posting to scripts on compromised WordPress sites are a common kit pattern. Brand is fictional.",
};
