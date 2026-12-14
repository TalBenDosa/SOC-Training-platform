import type { PhishKey } from "../types";

/** The practice case's key (tutorial.ts): graded like any case, never credited with XP. */
export const key: PhishKey = {
  id: "how-it-works",
  verdict: "malicious",
  summary:
    "A 'confirm your reservation' lure in the name of Tripsela, the travel booking service. The layout copies Tripsela's own mail (teal bar and hero, orange pill button, Help Centre footer), but the wordmark and the display name read 'Tripsella', and the sender domain tripsella-booking.com (an extra 'l' plus a word) was registered three days before it arrived. " +
    "The text link shows www.tripsela.com/trips; the link and the button both go to tripsella-booking.com, where a copied sign-in page already holds the reader's address and asks for the Tripsela password. " +
    "A 12-hour deadline and a lost deposit push the reader to act before checking. Her real Tripsela booking, confirmed by bookings@tripsela.com on 2 December, has another reference. The same message reached nine Quaystead mailboxes.",
  indicators: [
    {
      spots: ["s1", "h2", "h3", "s10", "s11", "e1", "e2", "e3", "e4"], type: "lookalike_domain", weight: "required",
      explain: "tripsella-booking.com adds a second 'l' to the brand and the word 'booking'. Tripsela mails from tripsela.com, and its genuine confirmation in the mail search comes from bookings@tripsela.com.",
      proof: "WHOIS tripsella-booking.com: created 2026-12-05, privacy-masked; tripsela.com belongs to Tripsela Travel AB since 2011.",
    },
    {
      spots: ["s5", "s1"], type: "brand_inconsistency", weight: "required",
      explain: "The logo and the display name say 'Tripsella', while the sign-off and the footer say 'Tripsela'. A company does not misspell its own name in its own logo.",
    },
    {
      spots: ["s11", "s10"], type: "link_text_mismatch", weight: "required",
      explain: "The text reads www.tripsela.com/trips; hovering shows https://tripsella-booking.com/r/... The button goes to the same place. What a link says and where it leads are two separate things; the target decides.",
      proof: "URLs tool: the link redirects to tripsella-booking.com/account/signin.",
    },
    {
      spots: ["s8", "s2"], type: "urgency", weight: "required",
      explain: "Twelve hours to act, in the subject and again in bold in the body: a short deadline leaves no time to check the booking in the app or with a colleague.",
    },
    {
      spots: ["s9"], type: "threat_consequence", weight: "bonus",
      explain: "Losing the room and a deposit that 'will not be refunded' adds fear of a loss to the deadline.",
    },
    {
      spots: ["s7"], type: "generic_greeting", weight: "bonus",
      explain: "'Dear Guest' instead of her name. Tripsela knows the name on every booking; a bulk sender does not.",
    },
    {
      spots: ["s10", "s11"], type: "credential_request", weight: "bonus",
      explain: "The page behind the link asks for the Tripsela password to 'confirm' the booking. A booking is confirmed in the app or on tripsela.com, never by typing a password into a page reached from a mail.",
      proof: "URLs tool: the final page has an 'Email address' and a 'Password' box; the form posts to tripsella-booking.com/account/verify.php.",
    },
    {
      spots: ["s10", "s11"], type: "prefilled_victim", weight: "bonus",
      explain: "Her address is already in the sign-in box, taken from the e= parameter of the link. The page knows who clicked, which makes it feel like a real account page.",
      proof: "URLs tool: the screenshot shows h.kestley@quaystead-events.co.uk in the 'Email address' box.",
    },
    {
      spots: ["s1", "h2", "h3", "s10", "s11", "e1", "e2", "e3", "e4", "w1"], type: "new_domain", weight: "bonus",
      explain: "tripsella-booking.com was registered on 5 December, three days before the message, and its certificate was issued on 6 December. A travel company sends booking mail from a domain it has used for years.",
      proof: "WHOIS tripsella-booking.com: created 2026-12-05; certificate notBefore 2026-12-06.",
    },
    {
      spots: ["e1", "e2", "e3", "e4", "t1"], type: "mass_recipients", accept: ["bulk_marketing"], weight: "bonus",
      explain: "The same message reached nine mailboxes within a minute, including a shared events mailbox. A note about one person's reservation does not go to a whole team at once.",
      proof: "Message trace: 9 recipients, 9 delivered; Mail search delivery rows seconds apart.",
    },
  ],
  clears: [
    {
      spots: ["s13", "s14"], reason: "brand_owned_domain", accept: ["real_infrastructure"],
      explain: "Both footer links go to tripsela.com, which WHOIS ties to Tripsela Travel AB since 2011; the URLs tool shows the real Help Centre and the real sign-in page. A copied template keeps the genuine footer, so these two links are harmless; they clear the links, not the message.",
    },
    {
      spots: ["e5"], reason: "consented_sender", accept: ["brand_owned_domain", "real_infrastructure"],
      explain: "The 2 December row is Tripsela's genuine confirmation from bookings@tripsela.com: she has a real account and a real trip (reference TS-8820-1456). Compare it with the reported message: another sender domain and another booking reference.",
    },
  ],
  decoys: [
    { spot: "s4", explain: "Our mail system puts this notice on all mail from the internet, so Tripsela's own booking mail carries it as well. It tells you where a message came from, not whether it is honest." },
    { spot: "h1", explain: "Our gateway's stamp: spf=pass for tripsella-booking.com, dkim=none, dmarc=none. SPF passes because the sender owns that domain and listed its own server. A pass proves who sent it, not that the sender is honest; the giveaway is whose domain it is." },
    { spot: "h4", explain: "SFV:NSPM means the spam filter did not class it as spam, so it reached the inbox. Getting through the filter proves little: a domain three days old has no bad history yet, so it often passes." },
    { spot: "s15", explain: "The company line and 'you have a Tripsela account' are copied from a genuine mail. Anyone can paste a company's public address and a stock sentence, so the line neither helps nor hurts." },
  ],
  auth: {
    sendingIp: "203.0.113.188",
    envelopeDomain: "tripsella-booking.com",
    fromDomain: "tripsella-booking.com",
    dkimDomain: "none",
    spfAuthorizes: true,
    dkimValid: false,
    spfAligned: true,
    dkimAligned: false,
    dmarcPolicy: "no record",
    dmarcResult: "none",
    explain:
      "Sending IP: our MX is Exchange Online; its hop reads 'Received: from mail.tripsella-booking.com (203.0.113.188) by LO3PEPF00003A6C.mail.protection.outlook.com', and X-Forefront-Antispam-Report says CIP:203.0.113.188. Our gateway's Authentication-Results sits right above that hop. " +
      "Envelope: Return-Path reservations@tripsella-booking.com; TXT tripsella-booking.com 'v=spf1 ip4:203.0.113.188 -all' authorises it: SPF pass, aligned with From. " +
      "DKIM: no DKIM-Signature header (none). DMARC: tripsella-booking.com publishes no DMARC record, so there is no DMARC result (Exchange Online writes dmarc=none). " +
      "None of this touches tripsela.com, whose DMARC is p=reject: the sender did not forge Tripsela's domain, it registered a similar one and authenticated as itself.",
  },
  actions: {
    required: ["block_sender", "block_url", "purge_mailboxes", "check_clicks", { action: "confirm_with_user", optional: true }, { action: "escalate_tier2", optional: true }],
    wrong: ["close_tune_detection", "release_message", "mark_spam", "genuine_go_ahead"],
  },
  skills: ["Look-alike sender domains", "Link text versus real target", "Misspelled brand names and logos", "Urgency and deadline pressure", "Reading the sender in the headers"],
  reference:
    "Hotel and travel booking lures that ask the guest to 'confirm the reservation' on a copied page: Netcraft, 'Thousands of Domains Target Hotel Guests in Massive Phishing Campaign' (11 November 2025), brand names combined with words such as 'confirmation' and 'reservation'. Look-alike domains and urgent account notices: CISA, 'Recognize and Report Phishing'. Brand is fictional.",
};
