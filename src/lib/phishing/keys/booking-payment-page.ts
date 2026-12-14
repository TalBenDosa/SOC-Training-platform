import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "booking-payment-page",
  verdict: "legitimate",
  summary:
    "Tripsela's own card update page. The property, Hotel Brannevik, checked the guarantee card eight days before arrival and the check failed because the company travel card stored on 23 November expired at the end of November; " +
    "Tripsela then posted a request in the booking's messages and emailed t.rantanen a notice with a link to its payment site, secure.tripsela-pay.com. The page sits on a domain other than tripsela.com while its footer links go to tripsela.com, it asks for the full card with the security code, gives 24 hours and says the room may be cancelled: everything a copied card page says too, which is why he asked. " +
    "The tools settle it. The domain lookup shows tripsela-pay.com registered in 2019 by Tripsela Travel AB at CSC, on Tripsela's own name servers and its own network (AS64723), with an organisation-validated certificate for secure.tripsela-pay.com in Tripsela's name. " +
    "The page source and the sandbox show the card form posts back to the same host. The company's Tripsela account, opened directly, shows the property's card check Failed on 8 December (card expired) and an open request to update the card with the same reference the page shows, and finance confirms card 3381 expired and card 7045 replaced it. " +
    "The notice came from Tripsela's own mail servers with SPF, DKIM and DMARC passing, and in November a colleague's card update on the same payment site went through and the property's next check passed. " +
    "Tell him the page is genuine and to enter the replacement card (ending 7045); nothing to block.",
  indicators: [],
  decoys: [
    { spot: "s3", explain: "'Update the card for your reservation' is the heading of Tripsela's real card update page. A copied page can carry the same heading; it decides nothing either way." },
    { spot: "s4", explain: "'Could not be verified' is how lures open too. Here it is true: the company's Tripsela account shows the property's card check Failed on 8 December because the stored card had expired." },
    { spot: "s7", explain: "A 24-hour deadline is pressure, and lures use it. Tripsela's request in the account is open until 9 December 08:40, exactly 24 hours after it was sent." },
    { spot: "s8", explain: "Cancelling an unguaranteed reservation is what properties really do. The threat is real here and matches the request on record; on its own it proves neither case." },
    { spot: "s9", explain: "A card form that asks for the number, expiry and security code is what a guarantee card update needs. Where it posts decides: the source shows it posts back to secure.tripsela-pay.com." },
    { spot: "s11", explain: "Asking for the full card number is normal on a payment page. Whose page it is decides, not the question." },
  ],
  clears: [
    {
      spots: ["w1", "s1"], reason: "brand_owned_domain", accept: ["real_infrastructure"],
      explain: "tripsela-pay.com has been registered to Tripsela Travel AB since 2019 at CSC, uses Tripsela's own name servers (ns-a1/ns-a2.tripsela.com) and points into Tripsela's own network, AS64723; the certificate for secure.tripsela-pay.com is organisation-validated in Tripsela's name. A brand keeping a second domain for payments is ordinary.",
    },
    {
      spots: ["e14", "e13"], reason: "sender_portal_confirms", accept: ["expected_by_user", "known_thread"],
      explain: "Opened directly in the company's Tripsela account, the booking's Payment page shows the property's card check Failed on 8 December at 08:31 (card expired) and an open request to update the card, sent at 08:40, with the link on secure.tripsela-pay.com and the same reference the page shows.",
    },
    {
      spots: ["e16"], reason: "expected_by_user", accept: ["approved_change"],
      explain: "Finance's card list explains the failed check: the card stored with the booking, Mastercard ending 3381, expired on 30 November, and card 7045 replaced it. The request is about a real, expired card.",
    },
    {
      spots: ["e10"], reason: "real_infrastructure", accept: ["known_thread"],
      explain: "The notice came from mta-out-02.mail.tripsela.com (192.0.2.118) on Tripsela's network; SPF, DKIM (d=mail.tripsela.com) and DMARC for tripsela.com pass at our Microsoft 365 gateway, like the booking confirmation of 23 November.",
    },
    {
      spots: ["e8", "e15"], reason: "usual_pattern", accept: ["real_infrastructure"],
      explain: "In November r.salminen got the same kind of request for her Malmö booking, posted her card on secure.tripsela-pay.com at 13:06 and was sent back to her trip on www.tripsela.com; the property's check passed at 13:21. The payment site is where Tripsela takes card updates.",
    },
  ],
  actions: {
    required: [{ action: "genuine_go_ahead", alt: ["notify_user"] }, { action: "confirm_with_user", optional: true }, { action: "verify_out_of_band", optional: true }],
    wrong: ["block_url", "block_ip", "block_sender", "report_brand", "notify_partner", "warn_recipients", "purge_mailboxes", "check_clicks", "isolate_host", "escalate_tier2"],
  },
  // The light intermediate scope step (accounts only).
  scope: { recipients: [], accounts: [], hosts: [] },
  skills: ["A brand's second domain for payments: who owns it", "Where a card form posts", "Checking a payment request in the account itself, not through the link", "Domain age, owner and certificate with WHOIS"],
  reference:
    "Contrast case to hotel partner-account takeover and card phishing through a booking platform's messaging: platforms ask guests to update an invalid guarantee card within a deadline through their own messages and payment pages (Booking.com Customer Service, 'What happens if my credit card is invalid?' and partner help on invalid card reporting); " +
    "brands taking card details on a separate payment domain they own is common, so the address bar alone does not decide (PCI SSC, 'Best Practices for Securing E-commerce', 2017, hosted payment pages). " +
    "Brands, the hotel and the payment domain are fictional.",
};
