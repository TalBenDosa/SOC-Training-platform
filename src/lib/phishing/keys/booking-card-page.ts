import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "booking-card-page",
  verdict: "malicious",
  summary:
    "Card theft through a taken-over hotel account on a booking platform. Someone has the login of Hotel Lindtorp's partner account on Tripsela and uses it the way the hotel would: through Tripsela's own guest messaging. " +
    "That is why the message reached m.kurowiecka as a genuine Tripsela notice (SPF, DKIM and DMARC aligned for tripsela.com), why it knows her name, her dates and her booking, and why the card form has her name in it: the person behind it can read the hotel's reservations. Real details prove access to the booking, not who is asking. " +
    "The page is a faithful copy of Tripsela's real card update page, word for word: the same heading, the same 24-hour deadline, the same cancellation line, a reference number and footer links to tripsela.com. Tripsela really sends guests to a card update page on a second domain it owns for payments, so neither the wording nor a host that is not tripsela.com decides. " +
    "The domain lookup does. roomhold-checkout.com was created on 4 December at a retail registrar with the owner hidden and the registrar's name servers, with a Let's Encrypt certificate from the same evening; no payment provider runs card pages on a four-day-old, ownerless domain. Tripsela's own domains are years old, registered by Tripsela Travel AB at CSC on its own name servers, with organisation-validated certificates. " +
    "The travel account says the same from the other side: opened directly, the booking's Payment page shows the guarantee card checked by the property on 24 November and no payment request from the property, so the message's 'could not verify the card' matches nothing on record. " +
    "The card form posts to holdcheck-api.top, a third domain created on 3 December; only the page source and the sandbox show it. The proxy shows that her browser opened the page and its three resources and sent nothing to holdcheck-api.top. A colleague, b.wilczarski, has a booking at the same hotel and got a notice of a message from it six seconds later. " +
    "Block both attacker hosts at the proxy (never tripsela.com, which carries every real booking mail), check who else opened the link, tell her not to enter card data and warn her colleague, whose copy came through the same genuine platform notice, call the hotel on the number in the booking confirmation so it can secure its account, and report the page and the abused hotel account to Tripsela. Nothing was downloaded and nothing ran, so isolating the laptop does nothing.",
  indicators: [
    {
      // Wave R (R11 playtest): the host reads like a payment provider's, not like the brand; only the lookup shows whose it is.
      spots: ["s1", "w1"], type: "brand_inconsistency", accept: ["lookalike_domain"], weight: "bonus",
      explain:
        "A Tripsela page on a host that belongs to neither Tripsela nor any payment provider. A payment page on a brand's second domain is normal; what is not normal is that this host's domain was registered four days ago with the owner hidden, while the Help Centre and Privacy links at the bottom of this same page go to tripsela.com.",
      proof: "Address bar: pay.roomhold-checkout.com; Domain lookup: roomhold-checkout.com registered 2026-12-04, REDACTED FOR PRIVACY, against tripsela.com (Tripsela Travel AB, 2011).",
    },
    {
      spots: ["w1", "w2", "s1", "e2", "e3", "e4", "e5"], type: "new_domain", weight: "required", decides: true,
      explain:
        "The ownership record settles who runs the page. roomhold-checkout.com was created on 4 December, four days before the message, at NameSilo with the owner redacted and the registrar's default name servers; the certificate for pay.roomhold-checkout.com was issued by Let's Encrypt the same evening and first logged that day. " +
        "Tripsela's domain was created in 2011 by Tripsela Travel AB at CSC, runs its own name servers and has an organisation-validated wildcard certificate. Neither a brand nor its payment provider takes card details on a four-day-old domain with no owner on record. The form target holdcheck-api.top is a day older still.",
      proof:
        "Domain lookup / WHOIS: roomhold-checkout.com registered 2026-12-04, NameSilo, REDACTED FOR PRIVACY, ns1 to ns3.dnsowl.com; certificate for pay.roomhold-checkout.com Let's Encrypt YR1, notBefore 2026-12-04 19:41, CT first seen 2026-12-04. holdcheck-api.top registered 2026-12-03, Gname. " +
        "tripsela.com: 2011-04-12, CSC Corporate Domains, Tripsela Travel AB, ns-a1/ns-a2.tripsela.com, Sectigo OV certificate.",
    },
    {
      // Wave S: the form looks the same as on Tripsela's real card page; where it posts is found in the source and settled on the target's lookup.
      spots: ["w2"], type: "form_offsite", accept: ["new_domain"], weight: "required", decides: true,
      explain:
        "The card form does not post to the page's own host, and not to Tripsela either: the page source sends name, card number, expiry and security code to holdcheck-api.top, and that domain's lookup shows a registration of 3 December with the owner hidden. Nothing on the page shows this; the form looks exactly like the one on Tripsela's real card update page, which posts back to its own host.",
      proof: "View source (fetched): <form method=\"POST\" action=\"https://holdcheck-api.top/v2/card/hold\">; URLs tool, sandbox run of the page: Form posts to holdcheck-api.top; GET on it answers 405 Allow: POST. Domain lookup: holdcheck-api.top registered 2026-12-03, Gname.com, REDACTED FOR PRIVACY.",
    },
    {
      spots: ["e7", "e8"], type: "compromised_sender", weight: "required",
      explain:
        "The link did not come from a look-alike mail. It came through Tripsela's own messaging, written in the hotel's name: the notice is real Tripsela mail and quotes the hotel's message, link included, and a notice of a message from the same hotel reached the second Wirbonia guest there six seconds later. " +
        "The channel is genuine; the hotel's partner account behind it is in someone else's hands. This is why 'it came from Tripsela' does not clear the link.",
      proof:
        "Mail search: notice from messages@tripsela.com at 07:52:41, open it: DKIM d=mail.tripsela.com pass, SPF pass for 192.0.2.118, DMARC pass for tripsela.com; body 'Message from Hotel Lindtorp' with the pay.roomhold-checkout.com link. Next row: a notice of a message from Hotel Lindtorp about booking TS-6182-5519 (b.wilczarski) at 07:52:47.",
    },
    {
      // Wave R (R11 playtest), wave S: the guest's own account, opened directly, contradicts the message.
      spots: ["e12"], type: "claim_contradicted", accept: ["unusual_request"], weight: "required",
      explain: "The page and the message say the property could not verify the card. The booking's Payment page in the company's Tripsela account, opened directly, shows the guarantee card checked by the property on 24 November and no payment request from it. On a real card update, this is where the failed check and the open request show up; here the record holds none.",
      proof: "Records: Tripsela for Business, booking TS-6182-3407: Payment: card check by the property Passed 2026-11-24 14:09; payment requests from the property: None.",
    },
    {
      spots: ["e2"], type: "user_clicked", weight: "bonus",
      explain: "Her browser opened the page at 08:58:26 and loaded its three resources. Opening alone gives nothing away; there is no request to holdcheck-api.top after it.",
    },
  ],
  decoys: [
    { spot: "s2", explain: "The Tripsela wordmark is right. A brand's look takes minutes to copy and proves nothing either way." },
    { spot: "s5", explain: "A card update reference looks official, and Tripsela's real card pages show one. A copied page can print any number; only the account record can say whether a request with it exists." },
    { spot: "s6", explain: "'You pay at the property' matches her booking, and it is the line Tripsela's real page carries. Copied wording proves nothing." },
    { spot: "s10", explain: "Her name is already in the card form. It comes from the reservation, which the attacker can read in the hotel's account; Tripsela's real page fills it in too, so it decides nothing." },
    { spot: "s14", explain: "'Encrypted in transit' is true of any HTTPS page, the attacker's included. A padlock says the connection is encrypted, not who is on the other end." },
    { spot: "s15", explain: "The Help Centre link goes to the real help.tripsela.com. Copied pages keep the brand's own footer links, and so do real pages on a brand's second domain; the domain lookup decides." },
    { spot: "s16", explain: "The Privacy link goes to the real www.tripsela.com. Footer links say nothing about who runs the page they sit on." },
    { spot: "s17", explain: "The Terms link goes to the real www.tripsela.com, like the other footer links." },
    { spot: "s18", explain: "Tripsela's company line is copied with the rest of the footer. It is the same on the real card update page." },
    { spot: "e1", explain: "This is the real Tripsela message page on www.tripsela.com, where she read the hotel's message. Visiting it is normal; the message inside is the problem." },
  ],
  clears: [
    { spots: ["e9", "e10"], reason: "real_infrastructure", accept: ["brand_owned_domain", "known_thread"],
      explain: "The booking confirmations of 24 November are Tripsela's own mail (bookings@tripsela.com, Message-IDs from mail.tripsela.com) for two real, confirmed bookings in the company's travel account. They explain why a hotel message is plausible; they say nothing about who wrote this morning's message." },
    { spots: ["w3"], reason: "brand_owned_domain",
      explain: "tripsela.com belongs to Tripsela Travel AB since 2011 (CSC, own name servers, OV certificate). It is the yardstick the page host fails, and the reason tripsela.com itself must stay unblocked." },
  ],
  actions: {
    required: ["block_url", "check_clicks", "notify_user", "notify_partner", "report_brand", "warn_recipients",
      { action: "verify_out_of_band", optional: true }, { action: "block_ip", optional: true }, { action: "purge_mailboxes", optional: true },
      { action: "confirm_with_user", optional: true }, { action: "escalate_tier2", optional: true }],
    wrong: ["close_tune_detection", "block_sender", "isolate_host", "genuine_go_ahead"],
  },
  // R7 playtest: the light intermediate scope step (accounts only).
  scope: { recipients: [], accounts: [], hosts: [] },
  skills: ["Messages through a booking platform from a taken-over partner account", "A word-for-word copy of a real card update page: who really owns the host", "Domain age and ownership with WHOIS and the certificate", "Where a card form posts", "Checking the request in the account itself"],
  reference:
    "Hotel partner-account takeover on a booking platform, then card phishing of the hotel's guests through the platform's genuine messaging: " +
    "Secureworks Counter Threat Unit, 'Vidar Infostealer Steals Booking.com Credentials in Fraud Scam' (November 2023; stolen admin.booking.com logins used to message guests and ask them to confirm card details); " +
    "Akamai Security Intelligence Group, 'Sophisticated Phishing Campaign Targeting Hospitality' (September 2023; a message through the platform with a card 'verification' link and a 24-hour cancellation threat, a payment page in the platform's look with the real reservation); " +
    "Perception Point research on compromised Booking.com hotel accounts (September 2023; payment pages on new domains that carry the platform's name); " +
    "Swiss NCSC weekly review 10/2024 'Fraudulent emails sent using booking.com platform'; " +
    "Microsoft Threat Intelligence, 'Phishing campaign impersonates Booking.com, delivers a suite of credential-stealing malware' (13 March 2025; Storm-1865 targets hotel staff, and in 2023 targeted hotel guests with the same techniques). " +
    "Brands and the hotel are fictional.",
};
