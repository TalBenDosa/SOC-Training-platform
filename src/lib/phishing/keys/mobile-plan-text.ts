import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "mobile-plan-text",
  verdict: "spam",
  summary:
    "Unsolicited marketing from a real carrier, not an attack. Short code 4411 has sent two promos since 20 November; both links go to telvio.eu, " +
    "the carrier's own domain since 2006, and land on ordinary product pages that ask for nothing. The recipient never asked for these texts, so they are spam: " +
    "an annoyance and a possible consent breach, not an incident. Reply STOP to a known carrier short code is safe. Tell her what it is and how to opt out, and move on. Reporting the texts to a spam service is optional here: the sender is the carrier's own short code, so the opt-out is the fix.",
  indicators: [
    {
      spots: ["s9"], type: "urgency", weight: "bonus",
      explain: "'Offer ends Sunday' is sales pressure. Here it pushes a purchase on the real carrier's site, not a credential or a payment to a stranger.",
    },
    {
      spots: ["s7", "s8"], type: "too_good", weight: "bonus",
      explain: "'Exclusive for you' and a steep introductory price are marketing language, typical of bulk promos.",
    },
    {
      spots: ["e2", "s3", "s8"], type: "unsolicited_marketing", weight: "bonus",
      explain: "The fleet register shows the line is a company contract with no Telvio account and no marketing consent on file. Adverts the owner of the number never agreed to are what makes this spam, not a service message.",
      proof: "IT asset register: Telvio account or contract on this line: None; the line is on the practice's own fleet contract and its number is published only on the internal staff phone list.",
    },
  ],
  decoys: [
    { spot: "s10", explain: "The link expands to www.telvio.eu, a domain held by the carrier since 2006, and lands on a product page with no form." },
    { spot: "s1", explain: "A four-digit short code is how Dutch carriers send bulk texts. It is not a random mobile number." },
    { spot: "s11", explain: "STOP to the short code is the legal opt-out and works; it is not a trick to confirm the number." },
    { spot: "s4", explain: "Same domain and same pattern on 20 November: a marketing series, not a campaign that rotates domains." },
  ],
  actions: {
    required: ["notify_user", { action: "text_stop", alt: ["report_junk_phone"] }],
    wrong: ["reset_credentials", "isolate_host", "block_ip", "genuine_go_ahead"],
  },
  clears: [
    { spots: ["s10", "s4"], reason: "brand_owned_domain", accept: ["real_infrastructure"],
      explain: "Both links expand to www.telvio.eu, a domain the carrier has held since 2006, and land on ordinary product pages with no form." },
    { spots: ["s1", "e1"], reason: "brand_owned_domain", accept: ["real_infrastructure"],
      explain: "Short code 4411 is the carrier's own sender: Telvio's own page lists it for offer texts, and the same code sent the earlier promo in the thread. A stranger's lure comes from a random mobile number or a fresh sender." },
  ],
  skills: ["Spam versus phishing", "Short codes and opt-out", "Following a link chain to its owner", "When not to raise an incident"],
  reference:
    "Unsolicited carrier SMS marketing; spam rather than phishing (contrast with smishing trends in APWG Phishing Activity Trends Q4 2025).",
};
