import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "delivery-update-thread",
  verdict: "malicious",
  summary:
    "Parcel smishing under a forged sender ID. The 09:37 text was sent with the alphanumeric sender 'VeltraPost', so the iPhone filed it in the same thread as Veltra Post's genuine texts from 26 November and from 08:12 this morning. The thread makes it look trusted; the content does not fit it. " +
    "Every genuine Veltra Post text links to vltr.post, which the brand has owned since 2021, and its help page says delivery texts never ask for card details, payments or address confirmation. The 09:37 link goes to vltr-post.com, registered yesterday with a redacted owner on a Romanian VPS. The tracking number in it, VP 7350 2186 04, is not the parcel in the order log (VP 6031 4482 19) or in the genuine 08:12 text: a mass sender writes any number in the brand's format. " +
    "The landing page asks for name, address and phone, then for a card to pay EUR 0.89, then for the one-time code the bank sends to approve the payment. n.hribar opened it and stopped. The proxy shows that m.zajc, a warehouse colleague who did not report anything, posted the address form at 09:52 and the card form at 09:54; the card platform then shows EUR 0.89 approved and two EUR 1,186.00 card-not-present attempts at another merchant from 10:06, declined only by 3-D Secure. " +
    "Block vltr-post.com (not Veltra Post's own domains), contact m.zajc and have finance call the card issuer on the number on the card to block card ending 2290, check who else opened the link, report the domain. Blocking the sender ID on the phones would only silence Veltra Post's genuine texts: anyone can type 'VeltraPost' as a sender name.",
  indicators: [
    {
      spots: ["s1", "s10"], type: "spoofed_sender_id", weight: "required",
      explain: "An alphanumeric sender ID is a free-text label set by whoever submits the text to an SMS gateway; the phone threads every message with that label together. Being in the genuine thread proves nothing. What proves the 09:37 text is not Veltra Post's is that it breaks the brand's own rules: another link domain and an address request by text.",
      proof: "Thread history: the 26 Nov and 08:12 texts link to vltr.post; the Veltra Post help page and the carrier account record (e9) list vltr.post as the only link domain and say texts never ask for address confirmation or payment.",
    },
    {
      spots: ["s14", "e2", "e11", "e3", "e4", "e12", "e5", "e13"], type: "lookalike_domain", weight: "required",
      explain: "vltr-post.com copies the brand's short domain vltr.post with a hyphen and .com. Read side by side with the genuine links two messages up, the difference is one character and a TLD.",
      proof: "WHOIS vltr.post: registrant Veltra Post N.V. since 2021; WHOIS vltr-post.com: redacted, Gname.com, A 203.0.113.233 (AS64598 Ilmora Hosting SRL, Romania).",
    },
    {
      spots: ["s14", "e2", "e11", "e3", "e4", "e12", "e5", "e13"], type: "new_domain", weight: "required",
      explain: "Registered the day before the text, certificate and first CT entry the same morning: the classic profile of a smishing domain that will be dropped within days.",
      proof: "WHOIS vltr-post.com 2026-12-07; Let's Encrypt YR2 notBefore 2026-12-07 06:12 UTC; CT first seen 2026-12-07.",
    },
    {
      spots: ["s11", "e6"], type: "unusual_request", accept: ["brand_inconsistency"], weight: "bonus",
      explain: "The parcel number in the 09:37 text is not one the company is waiting for. Mass smishing texts carry a made-up number in the brand's format; the genuine 08:12 text and the order log both have the real parcel, VP 6031 4482 19.",
      proof: "Order log PO-2026-0931 (e6): tracking VP 6031 4482 19; the 09:37 text: VP 7350 2186 04.",
    },
    {
      spots: ["e4", "e5"], type: "credential_request", accept: ["payment_request"], weight: "bonus",
      explain: "m.zajc's phone posted the address form (a 247-byte body) and, 86 seconds later, the card form (a 389-byte body). The page asks for a tiny fee so that the card number, expiry and code are typed in.",
      proof: "Proxy rows 09:52:40 and 09:54:06 from SLS-IPH-022; URL tool: the fee page holds card number, expiry, security code and cardholder fields.",
    },
    {
      spots: ["e7"], type: "account_misused", weight: "bonus",
      explain: "Twelve minutes after the card form was sent, the card was tried for EUR 1,186.00 at an electronics merchant, twice. The small approved charge confirmed the card works; 3-D Secure stopped the large ones, which also means the attacker may try again with a merchant that does not ask for it.",
      proof: "Card platform (e7): 09:54:12 EUR 0.89 approved; 10:06:48 and 10:07:31 EUR 1,186.00 declined (3-D Secure not completed).",
    },
    {
      spots: ["s13"], type: "urgency", weight: "bonus",
      explain: "'Before 12:00 to keep today's slot' rides on a delivery the user really expects today.",
    },
  ],
  decoys: [
    { spot: "s8", explain: "The 08:12 link is on vltr.post, the brand's own short domain, and ends on the genuine tracking page for the parcel in the order log. That text is genuine." },
    { spot: "s4", explain: "The 26 November proof-of-delivery link is genuine: vltr.post to veltrapost.com tracking, no form." },
    { spot: "e1", explain: "n.hribar's 08:14 visit went through vltr.post to the genuine tracking page. Nothing was sent." },
    { spot: "e8", explain: "p.kos followed a genuine vltr.post link for another parcel at 10:03. Same sender ID, genuine domain, genuine tracking page." },
    { spot: "s9", explain: "A pointer to switch off delivery texts in the app is normal in Veltra Post's genuine texts and asks for nothing." },
  ],
  actions: {
    required: [
      { action: "block_url", targets: ["vltr-post.com"], wrongTargets: ["vltr.post", "veltrapost.com", "www.veltrapost.com"] },
      { action: "contact_actor_user", targets: ["m.zajc@sotlavia.si"] },
      "call_bank_known_number",
      "check_clicks",
      "report_brand",
      "notify_user",
    ],
    wrong: ["block_number_mdm", "reset_credentials", "isolate_host", "mark_spam"],
  },
  scope: { recipients: [], accounts: ["m.zajc@sotlavia.si"], hosts: [] },
  skills: [
    "Forged alphanumeric sender IDs in a genuine thread",
    "Comparing a new text with the brand's own earlier texts and published rules",
    "Finding the colleague who did not report from proxy rows",
    "Card data theft: small test charge, then card-not-present attempts",
  ],
  reference:
    "Parcel and delivery smishing with forged sender IDs (national CERT and police warnings on delivery smishing 2023 to 2026; the Smishing Triad kit family described by Resecurity 2023 and Palo Alto Networks Unit 42 2025, with small 'redelivery fees' to capture cards); " +
    "sender ID protection registries exist because the ID itself is not authenticated (UK Mobile Ecosystem Forum SMS SenderID Protection Registry; Singapore SMS Sender ID Registry since 2023). Brands and people are fictional.",
};
