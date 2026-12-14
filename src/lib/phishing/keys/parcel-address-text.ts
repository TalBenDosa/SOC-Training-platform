import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "parcel-address-text",
  verdict: "malicious",
  summary:
    "Parcel redelivery smishing. Two texts from a random UK mobile number use the Veltra Post name, invent an address problem and then a EUR 1.99 fee. " +
    "The short link expands to veltra-post-redelivery.com, registered the day before, where a page in courier colours collects the address and then the full card details. " +
    "The small fee is the hook: the card data is the goal. 'Reply Y, then reopen' is a known trick to make the phone turn an unknown sender's link clickable.",
  indicators: [
    {
      spots: ["s1", "e1", "s2"], type: "sender_number", weight: "required",
      explain: "A courier texts from its own sender ID or short code, not from a private +44 mobile number to an Irish company phone. The Veltra Post help centre says its texts come from the sender name VeltraPost and never from a mobile number.",
    },
    {
      spots: ["s6", "s10"], type: "url_shortener", weight: "required",
      explain: "A public shortener hides where the link goes. Expand it before deciding anything.",
      proof: "URL tool: sniplink.cc/vP7x2 redirects to veltra-post-redelivery.com.",
    },
    {
      spots: ["s5", "s8"], type: "urgency", weight: "required",
      explain: "'Within 12 hours' and 'Final notice' are there to make the reader pay before thinking.",
    },
    {
      spots: ["s9"], type: "payment_request", weight: "required",
      explain: "A tiny fee by card is the classic hook: the real target is the card number, expiry and CVV typed into the page.",
      proof: "URL tool: the final page asks for full card details.",
    },
    {
      spots: ["s5"], type: "threat_consequence", weight: "bonus",
      explain: "'It will be returned to sender' adds a loss to the deadline.",
    },
    {
      // Wave O (R9 newcomer): "reply Y to activate" is a request for one action; either label counts.
      spots: ["s11"], type: "unusual_request", accept: ["call_to_action"], weight: "bonus",
      explain: "The phone disables links from unknown senders until you reply. Asking for a 'Y' reply is how this kit gets around that protection, and also confirms the number is live.",
    },
    {
      spots: ["s6", "s10", "w2"], type: "new_domain", weight: "bonus",
      explain: "The landing domain veltra-post-redelivery.com is one day old; the real courier uses veltrapost.com, registered in 2008.",
      proof: "WHOIS 2026-12-07; certificate and CT first seen 2026-12-07.",
    },
    {
      spots: ["s6", "s10"], type: "lookalike_domain", weight: "bonus",
      explain: "veltra-post-redelivery.com borrows the brand and adds words; it is not the courier's domain.",
    },
    {
      spots: ["e2"], type: "claim_contradicted", weight: "bonus",
      explain: "The order log is the record that would hold this parcel, and it does not: the one Veltra Post parcel expected this week is VP-88301726, two cartons from Porto due on Wednesday, with no fee to pay. The texts describe VP-4471, a failed delivery and a fee. A real parcel being due is also why the lure works on a company that receives goods: it makes a delivery text believable, but the details do not match ours.",
      proof: "Records: Purchasing order log, inbound parcels this week: Veltra Post VP-88301726, due Wed 09 Dec. Texts: parcel VP-4471, a failed delivery and a EUR fee.",
    },
  ],
  // Wave O (R9 newcomer): the order log contradicts the parcel the texts describe.
  // (Was a decoy; the record does show the claim is not ours, so marking it is right.)
  decoys: [
    { spot: "s3", explain: "A plausible parcel number means nothing: Corrabeg Wines does expect a Veltra Post parcel this week (the order log shows VP-88301726), but not VP-4471 and the attacker sends the same text to thousands of numbers." },
    { spot: "s4", explain: "Failed deliveries really happen; the story is not the tell, the sender, link and fee are." },
  ],
  actions: {
    required: ["block_url", "check_clicks", "notify_user", { action: "report_junk_phone", optional: true }, { action: "confirm_with_user", optional: true }, { action: "escalate_tier2", optional: true }],
    wrong: ["close_tune_detection", "isolate_host", "text_stop"],
  },
  skills: ["Smishing lures", "Expanding short links", "Sender numbers versus brand sender IDs", "Small-fee card harvesting"],
  reference:
    "Parcel and toll smishing by the 'Smishing Triad' kit family (Resecurity 2023, Palo Alto Unit 42 2025); FBI IC3 PSA I-041224-PSA (12 Apr 2024) on the same text pattern for unpaid tolls.",
};
