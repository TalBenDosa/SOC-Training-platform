import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "booking-card-page",
  verdict: "malicious",
  summary:
    "Card theft through a taken-over hotel account on a booking platform. Someone has the login of Hotel Lindtorp's partner account on Tripsela and uses it the way the hotel would: through Tripsela's own guest messaging. " +
    "That is why the message reached m.kurowiecka as a genuine Tripsela notice (SPF, DKIM and DMARC aligned for tripsela.com) and why the page knows her name, her dates, her room and the price: the person behind it can read the hotel's reservations. Real details prove access to the booking, not who is asking. " +
    "The page itself is a faithful copy of the Tripsela look on pay.roomhold-checkout.com, a name that reads like a hosted payment page: platforms and hotels do take card details on a payment provider's own domain under their branding, so the address bar alone does not decide. The domain lookup does. roomhold-checkout.com was created on 4 December at a retail registrar with the owner hidden and the registrar's name servers, with a Let's Encrypt certificate from the same evening; no payment provider runs card pages on a four-day-old, ownerless domain. Tripsela's own domain is from 2011, registered by Tripsela Travel AB at CSC on its own name servers, with an organisation-validated certificate. " +
    "The travel account says the same from the other side: opened directly, the booking's Payment page shows the guarantee card checked by the property on 24 November and no payment request from the property, so the message's 'could not verify the card' matches nothing on record. " +
    "The card form posts to holdcheck-api.top, a third domain created on 3 December. The proxy shows that her browser opened the page and its three resources and sent nothing to holdcheck-api.top. A colleague, b.wilczarski, has a booking at the same hotel and got a notice of a message from it six seconds later. " +
    "Block both attacker hosts at the proxy (never tripsela.com, which carries every real booking mail), check who else opened the link, tell her not to enter card data and warn her colleague, whose copy came through the same genuine platform notice, call the hotel on the number in the booking confirmation so it can secure its account, and report the page and the abused hotel account to Tripsela. Nothing was downloaded and nothing ran, so isolating the laptop does nothing.",
  indicators: [
    {
      // Wave R (R11 playtest): the host reads like a payment provider's, not like the brand; only the lookup shows whose it is.
      spots: ["s1", "w1"], type: "brand_inconsistency", accept: ["lookalike_domain"], weight: "bonus",
      explain:
        "A Tripsela page on a host that belongs to neither Tripsela nor any payment provider. A hosted payment page under a platform's branding is normal; what is not normal is that the host's domain was registered four days ago with the owner hidden, while the Help Centre and Privacy links at the bottom of this same page go to tripsela.com.",
      proof: "Address bar: pay.roomhold-checkout.com; Domain lookup: roomhold-checkout.com registered 2026-12-04, REDACTED FOR PRIVACY, against tripsela.com (Tripsela Travel AB, 2011).",
    },
    {
      spots: ["w1", "w2", "s1", "s12", "e2", "e3", "e4", "e5"], type: "new_domain", weight: "required", decides: true,
      explain:
        "The ownership record settles who runs the page. roomhold-checkout.com was created on 4 December, four days before the message, at NameSilo with the owner redacted and the registrar's default name servers; the certificate for pay.roomhold-checkout.com was issued by Let's Encrypt the same evening and first logged that day. " +
        "Tripsela's domain was created in 2011 by Tripsela Travel AB at CSC, runs its own name servers and has an organisation-validated wildcard certificate. Neither a brand nor its payment provider takes card details on a four-day-old domain with no owner on record. The form target holdcheck-api.top is a day older still.",
      proof:
        "Domain lookup / WHOIS: roomhold-checkout.com registered 2026-12-04, NameSilo, REDACTED FOR PRIVACY, ns1 to ns3.dnsowl.com; certificate for pay.roomhold-checkout.com Let's Encrypt YR1, notBefore 2026-12-04 19:41, CT first seen 2026-12-04. holdcheck-api.top registered 2026-12-03, Gname. " +
        "tripsela.com: 2011-04-12, CSC Corporate Domains, Tripsela Travel AB, ns-a1/ns-a2.tripsela.com, Sectigo OV certificate.",
    },
    {
      spots: ["s12"], type: "form_offsite", weight: "required", decides: true,
      explain:
        "The card form does not post to the page's own host, and not to Tripsela either: it sends name, card number, expiry and security code to holdcheck-api.top. Nothing on the page shows this; only the fetched page source and the sandbox run do. A real payment step posts to the platform or its payment provider.",
      proof: "View source (fetched): <form method=\"POST\" action=\"https://holdcheck-api.top/v2/card/hold\">; URLs tool, sandbox run of the page: Form posts to holdcheck-api.top; GET on it answers 405 Allow: POST.",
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
      spots: ["s14", "s15", "s16"], type: "credential_request", accept: ["payment_request"], weight: "bonus",
      explain:
        "Full card number, expiry and security code. A card form alone is not the tell: real booking sites ask for a card on their own pages. Where the form lives and where it posts decide.",
    },
    {
      // Wave R (R11 playtest): the guest's own account, opened directly, contradicts the message.
      spots: ["e12"], type: "claim_contradicted", accept: ["unusual_request"], weight: "bonus",
      explain: "The message says the property could not verify the card. The booking's Payment page in the company's Tripsela account, opened directly, shows the guarantee card checked by the property on 24 November and no payment request from it. The record that would hold such a problem holds none.",
      proof: "Records: Tripsela for Business, booking TS-6182-3407: Payment: card check by the property Passed 2026-11-24 14:09; payment requests from the property: None.",
    },
    {
      spots: ["s10"], type: "urgency", weight: "bonus",
      explain: "Twenty-four hours, so the guest acts before calling the hotel.",
    },
    {
      spots: ["s11", "s9"], type: "threat_consequence", accept: ["unusual_request"], weight: "bonus",
      explain: "Losing the room before a business trip is the pressure. A property that cannot charge a guaranteed card contacts the platform or calls the guest; it does not send a link to a card form.",
    },
    {
      spots: ["s13"], type: "prefilled_victim", weight: "bonus",
      explain: "Her name is already in the card form, filled in from the reservation the attacker can read in the hotel's account.",
    },
    {
      spots: ["e2"], type: "user_clicked", weight: "bonus",
      explain: "Her browser opened the page at 08:58:26 and loaded its three resources. Opening alone gives nothing away; there is no request to holdcheck-api.top after it.",
    },
  ],
  decoys: [
    { spot: "s2", explain: "The Tripsela wordmark is right. A brand's look takes minutes to copy and proves nothing either way." },
    { spot: "s4", explain: "The greeting uses her full name. It comes from the reservation, which the attacker can read in the hotel's account; it does not show that Tripsela wrote the page." },
    { spot: "s6", explain: "The dates are correct: they match booking TS-6182-3407 in the travel desk record. Correct details prove access to the reservation, not who is asking." },
    { spot: "s8", explain: "The price and 'pay at the property' match the booking record. Copied from the reservation, like the dates." },
    { spot: "s18", explain: "'Encrypted in transit' is true of any HTTPS page, the attacker's included. A padlock says the connection is encrypted, not who is on the other end." },
    { spot: "s19", explain: "The Help Centre link goes to the real help.tripsela.com. Copied pages keep the brand's own footer links; the form target decides." },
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
  skills: ["Messages through a booking platform from a taken-over partner account", "A branded page on a payment-like host: who really owns it", "Domain age and ownership with WHOIS and the certificate", "Where a card form posts"],
  reference:
    "Hotel partner-account takeover on a booking platform, then card phishing of the hotel's guests through the platform's genuine messaging: " +
    "Secureworks Counter Threat Unit, 'Vidar Infostealer Steals Booking.com Credentials in Fraud Scam' (November 2023; stolen admin.booking.com logins used to message guests and ask them to confirm card details); " +
    "Akamai Security Intelligence Group, 'Sophisticated Phishing Campaign Targeting Hospitality' (September 2023; a message through the platform with a card 'verification' link and a 24-hour cancellation threat, a payment page in the platform's look with the real reservation); " +
    "Perception Point research on compromised Booking.com hotel accounts (September 2023; payment pages on new domains that carry the platform's name); " +
    "Swiss NCSC weekly review 10/2024 'Fraudulent emails sent using booking.com platform'; " +
    "Microsoft Threat Intelligence, 'Phishing campaign impersonates Booking.com, delivers a suite of credential-stealing malware' (13 March 2025; Storm-1865 targets hotel staff, and in 2023 targeted hotel guests with the same techniques). " +
    "Brands and the hotel are fictional.",
};
