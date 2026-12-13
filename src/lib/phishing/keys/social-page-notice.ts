import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "social-page-notice",
  verdict: "malicious",
  summary:
    "A page-takeover lure aimed at the admins of the Vescarta Hotels company page on circlo. It borrows circlo's mail look (teal bar, round 'c' mark, pill button), but the message itself gives it away: " +
    "the display name says 'cirlo Page Support' while the address belongs to a hotel supplier (encomendas@brindora-hotelsupply.com); the wordmark, the display name and the signature all spell the brand 'cirlo'; " +
    "the link text shows circlo.network/help/appeals but the link goes to brindora-hotelsupply.com; and the footer is not circlo's (circlo's mail always ends with Help Centre, Privacy and Unsubscribe and 'circlo Inc., 500 Tidewater Lane, Austin, TX 78701', never a Dublin company). " +
    "Nothing here is new. brindora-hotelsupply.com is a small supplier's site registered in 2012, clean with every engine but one that has just listed the uploaded file. The attacker logged in to the supplier's own mailbox from 203.0.113.162 (a VPS in the United States) and sent with a PHPMailer script, " +
    "so SPF, DKIM and DMARC pass for the supplier's real domain. The link runs a redirector planted in the supplier's WordPress plugins folder and lands on a page built on Pagerelle, a free site builder, that asks for the admin's password and then the login code: with both, the attacker takes over the page and its ad account. " +
    "A domain being old and clean does not make a link safe. Purge the three copies, block the supplier address and the URL, report the page to the site builder (and the hacked site to its host), and tell the user; circlo handles page reports inside the app.",
  indicators: [
    {
      spots: ["s1", "e1", "e2", "e3"], type: "display_name_spoof", weight: "required",
      explain: "The name says 'cirlo Page Support', the address is encomendas@ (orders) at a hotel supplier. A social network does not write from a supplier's order mailbox; the name and the address belong to different owners.",
      proof: "Mail search: all three copies came from encomendas@brindora-hotelsupply.com.",
    },
    {
      spots: ["s5", "s1", "s14", "s17"], type: "brand_inconsistency", accept: ["language_errors"], weight: "required",
      explain: "'cirlo' in the logo, the display name and the signature; the network is called circlo. The footer is not circlo's fixed footer either: no Unsubscribe link, and a 'circlo Platforms Ltd., Dublin' that does not exist. Real circlo mail ends with 'circlo Inc., 500 Tidewater Lane, Austin, TX 78701'.",
    },
    {
      spots: ["s13", "s12"], type: "link_text_mismatch", weight: "required",
      explain: "The text shows circlo.network/help/appeals; hovering shows the link really goes to www.brindora-hotelsupply.com/wp-content/plugins/... The 'Submit appeal' button goes to the same place.",
    },
    {
      spots: ["s10", "s2"], type: "urgency", weight: "required",
      explain: "'Final warning' and '24 hours' push the admin to act before checking in the app.",
    },
    {
      spots: ["s11"], type: "credential_request", weight: "required",
      explain: "It says up front that you must give your login details and the security code. No platform needs your password and code to hear an appeal.",
      proof: "URLs tool: the page asks for email and password, then a 6-digit code.",
    },
    {
      spots: ["s13", "s12"], type: "trusted_host_abuse", accept: ["open_redirect", "compromised_site"], weight: "bonus",
      explain: "The link first hits a script planted on the supplier's hacked website, which sends the visitor on to a page made with Pagerelle, a free site builder. circlo never hosts its appeal pages on a site builder or on a supplier's site.",
      proof: "URLs tool: 302 from www.brindora-hotelsupply.com to pagesupport-appeals.pagerellesites.com; the page shows 'Made with Pagerelle'; the form posts to the builder's own form handler.",
    },
    {
      spots: ["s10"], type: "threat_consequence", weight: "bonus",
      explain: "'Permanently disabled' threatens the loss of the company's page.",
    },
    {
      spots: ["s7"], type: "generic_greeting", weight: "bonus",
      explain: "'Hello Page Admin': the sender only knows the address from the page's public contact list, not the admin's name.",
    },
    {
      spots: ["s9"], type: "language_errors", weight: "bonus",
      explain: "'is violating our Community Standard's': a wrong apostrophe a large network's templates would not carry.",
    },
    {
      spots: ["h4"], type: "sending_software", weight: "bonus",
      explain: "X-Mailer: PHPMailer, a script library. A social network's notices come from its own mail platform, not from a PHP script logged in to a supplier's mailbox.",
      proof: "Headers: X-Mailer: PHPMailer 6.9.3.",
    },
    {
      spots: ["h5"], type: "odd_timing", accept: ["sending_software"], weight: "bonus",
      explain: "The first hop shows who really sent it: a login to the supplier's mailbox (esmtpsa) from 203.0.113.162, a VPS in the United States, for a small company in Portugal. Someone else is using that mailbox.",
      proof: "Headers: the lowest Received line, 'from [203.0.113.162] ... by cp7.ribaltahost.pt with esmtpsa'; IP lookup: AS64652, United States.",
    },
  ],
  decoys: [
    { spot: "e4", explain: "After the report she opened the real page on www.circlo.network herself. That is the right check, and the proxy shows nobody here opened the supplier's link." },
    { spot: "e5", explain: "She checked the page's notification settings on the real circlo site. Nothing there came from the message." },
    { spot: "s15", explain: "Help Centre goes to the real help.circlo.network. Copied links to the real site are common in lures; only the appeal links lead elsewhere." },
    { spot: "s8", explain: "The page name is correct. It is public, as are the admin contact addresses the message was sent to." },
    { spot: "h1", explain: "The Return-Path is the supplier's own mailbox. It matches From, because the attacker sent from inside that mailbox; there is no mismatch to find here." },
    { spot: "h2", explain: "The DKIM signature verifies with the key the supplier's hosting publishes. It proves the supplier's server signed it, not that circlo sent it." },
    { spot: "h3", explain: "203.0.113.161 is the supplier's own hosting server and is in its SPF record: SPF passes for brindora-hotelsupply.com, a domain that has nothing to do with circlo." },
    { spot: "s4", explain: "The external banner is on every outside mail, the real circlo's included." },
  ],
  clears: [
    { spots: ["h8", "h2"], reason: "aligned_auth",
      explain: "Our gateway's stamp shows SPF, DKIM and DMARC passing for brindora-hotelsupply.com: the message really left the mail system of brindora-hotelsupply.com, so the sender is not forged. That is worth checking and worth knowing, but it proves who sent it, not that it is safe: the question moves to who controls that account or domain." },
    { spots: ["e4", "e5"], reason: "usual_pattern", accept: ["real_infrastructure"],
      explain: "Her own visits to www.circlo.network after the report, from her usual Mac and browser: she checked the page the right way, and nothing in the proxy went to the supplier's site or the site builder." },
    { spots: ["s15"], reason: "real_infrastructure", accept: ["brand_owned_domain"],
      explain: "The Help Centre link really goes to help.circlo.network, circlo's own domain since 2016. Copied footer links are not the danger; the appeal links are." },
  ],
  auth: {
    sendingIp: "203.0.113.161",
    envelopeDomain: "brindora-hotelsupply.com",
    fromDomain: "brindora-hotelsupply.com",
    dkimDomain: "brindora-hotelsupply.com",
    spfAuthorizes: true,
    dkimValid: true,
    spfAligned: true,
    dkimAligned: true,
    dmarcPolicy: "none",
    dmarcResult: "pass",
    explain:
      "Sending IP: 'Received: from cp7.ribaltahost.pt (cp7.ribaltahost.pt [203.0.113.161]) by edge1.vescartahotels.it (Postfix)' is the hop into our edge gateway; the Exchange hops above it are internal, and the hop below it is the attacker's login to the supplier's server. " +
      "SPF: Return-Path encomendas@brindora-hotelsupply.com; TXT 'v=spf1 +a +mx +ip4:203.0.113.161 ~all', and the domain's A record is 203.0.113.161: pass, aligned. " +
      "DKIM: d=brindora-hotelsupply.com s=default; key published at default._domainkey.brindora-hotelsupply.com, signature verifies, aligned. " +
      "DMARC (RFC 9989): _dmarc.brindora-hotelsupply.com 'p=none': both aligned checks pass, so DMARC passes. A perfect result, for a hotel supplier's domain that is not circlo.network.",
  },
  actions: {
    required: ["purge_mailboxes", "block_sender", "block_url", "report_brand", "notify_user", { action: "notify_partner", optional: true }, { action: "confirm_with_user", optional: true }, { action: "escalate_tier2", optional: true }],
    wrong: ["close_tune_detection", "release_message", "mark_spam"],
  },
  skills: [
    "Display name against the real address",
    "Misspelled brand names and a footer that is not the brand's",
    "Old, clean domains that carry a lure (a hacked small-business site)",
    "Pages on free site builders",
    "Authentication that passes for the wrong domain",
  ],
  reference:
    "Business-page takeover phishing with fake 'policy violation' and 'page will be disabled' notices aimed at social media page admins (reported widely in 2023 to 2025, for example Trustwave SpiderLabs and Guardio Labs research on fake copyright-violation notices), sent from hijacked small-business mailboxes and hosted on compromised WordPress sites and free site builders (APWG Phishing Activity Trends reports 2024 and 2025 on abuse of hacked sites and website builders). Brand, supplier and site builder are fictional.",
};
