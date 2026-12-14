import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "social-page-notice",
  verdict: "legitimate",
  summary:
    "A genuine circlo notice to the admins of the Vescarta Hotels Page: circlo asks the business behind a Page that runs ads in the EU to confirm who it is. " +
    "It reads like the page-takeover lures the marketing team has been warned about ('Action required', a deadline, a big pill button), which is why g.ferraris reported it. The look decides nothing either way; the tools do. " +
    "Our edge gateway's stamp shows SPF, DKIM and DMARC passing for circlo itself: the message left circlo's own mail server out-21.mail.circlo.network (192.0.2.121, listed in the SPF record of mail.circlo.network, on circlo's own network AS64624), it is signed d=circlo.network with the key published at cl2026._domainkey.circlo.network, and both align with From under circlo's p=reject. " +
    "circlo.network is circlo Inc.'s domain since 2016 (MarkMonitor, its own name servers, an organisation-validated certificate), and every link in the mail ends on www.circlo.network, where the button only asks the visitor to sign in to circlo itself. " +
    "The Page's own settings in the circlo app show the same request, raised today, due 7 January, with the same consequence (ads paused, the Page stays visible) and no restriction on the Page. The mail went to the two Page admins only, as circlo writes to admins. " +
    "Tell her it is genuine and that she (or a.conti) completes the verification inside the circlo app or by going to circlo.network herself; nothing needs blocking.",
  indicators: [],
  decoys: [
    { spot: "s2", explain: "'Action required' and a date in the subject are how circlo writes service notices. The wording is a reason to check, not a verdict." },
    { spot: "s10", explain: "A deadline four weeks away, which the Page's own settings show too. Lures use hours; circlo gives a month and says what happens after it." },
    { spot: "s11", explain: "'Ads will be paused' is circlo's real rule for unverified advertisers, stated calmly, and the Page itself stays visible. It is information, not a threat." },
    { spot: "s12", explain: "A big button is circlo's normal mail layout. This one goes to www.circlo.network, and without a session it only shows circlo's own sign-in." },
    { spot: "s4", explain: "Every outside mail gets the external banner, circlo's genuine notices included. It says 'outside', not 'bad'." },
    { spot: "h6", explain: "rspamd's score is slightly negative because the signature verifies and DMARC passes. A low score is not a verdict on its own; here the stamp and the owner of the domain agree with it." },
  ],
  clears: [
    { spots: ["h8", "h2", "h3"], reason: "aligned_auth", accept: ["real_infrastructure"],
      explain: "Our edge gateway's stamp: dkim=pass header.d=circlo.network, spf=pass for mail.circlo.network from 192.0.2.121, dmarc=pass (policy=reject) header.from=circlo.network. The sending server is in the SPF record of mail.circlo.network and on circlo's own network, and the signature verifies with the key at cl2026._domainkey.circlo.network. Both checks align with From, so this really left circlo's mail system." },
    { spots: ["w1", "s12", "s15", "s16", "s18", "s1"], reason: "brand_owned_domain", accept: ["real_infrastructure"],
      explain: "circlo.network has been registered to circlo Inc. since 2016 at MarkMonitor, on its own name servers, with an OV certificate naming circlo Inc. The sender address and every link in the mail are on it, and the URLs tool shows the button ends on circlo's own sign-in." },
    { spots: ["e6", "e5", "s9", "s13"], reason: "sender_portal_confirms", accept: ["consented_sender", "expected_by_user", "known_thread"],
      explain: "The Page's own settings, opened in the circlo app, show the same business-verification request raised on 8 December, due 7 January, status not started, with no restriction on the Page. g.ferraris is an admin of that Page, which is why circlo wrote to her; the proxy shows she opened the same settings page on www.circlo.network herself at 10:33." },
    { spots: ["e1", "e2", "e3"], reason: "known_thread", accept: ["consented_sender"],
      explain: "Mail search: the notice reached the two Page admins only (g.ferraris and a.conti), from the same sender that sends the Page's weekly summary (16 November). circlo writes to the admins of a Page, not to a company's whole address list." },
  ],
  auth: {
    sendingIp: "192.0.2.121",
    envelopeDomain: "mail.circlo.network",
    fromDomain: "circlo.network",
    dkimDomain: "circlo.network",
    spfAuthorizes: true,
    dkimValid: true,
    spfAligned: true,
    dkimAligned: true,
    dmarcPolicy: "reject",
    dmarcResult: "pass",
    explain:
      "Sending IP: 'Received: from out-21.mail.circlo.network (out-21.mail.circlo.network [192.0.2.121]) by edge1.vescartahotels.it (Postfix)' is the hop into our edge gateway; the Exchange hops above it are internal, the hop below it is inside circlo. Our gateway's Authentication-Results (authserv-id edge1.vescartahotels.it) sits above it. " +
      "SPF: Return-Path bounce-pv7k2m9@mail.circlo.network; TXT mail.circlo.network 'v=spf1 ip4:192.0.2.121 ip4:192.0.2.122 -all' authorises 192.0.2.121: pass, and mail.circlo.network aligns with circlo.network under relaxed alignment. " +
      "DKIM: d=circlo.network s=cl2026; key published at cl2026._domainkey.circlo.network; the signature verifies and d= is the From domain: aligned. " +
      "DMARC (RFC 9989): _dmarc.circlo.network 'p=reject'; both aligned checks pass, so DMARC passes.",
  },
  actions: {
    required: ["notify_user", { action: "release_message", optional: true }, { action: "confirm_with_user", optional: true }],
    wrong: ["block_sender", "block_url", "purge_mailboxes", "report_brand", "reset_credentials", "mark_spam", "isolate_host"],
  },
  skills: [
    "Reading the gateway stamp for a brand notice",
    "Domain ownership of a brand's real domain",
    "Checking a notice in the service itself",
    "Telling a genuine page notice from a page-takeover lure",
  ],
  reference:
    "Genuine platform notices to business-page admins (advertiser and business verification requests of the kind large social networks send to EU advertisers) used as the contrast case to page-takeover phishing with fake 'policy violation' notices (Trustwave SpiderLabs and Guardio Labs research, 2023 to 2025). Brand is fictional.",
};
