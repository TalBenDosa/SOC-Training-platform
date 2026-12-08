import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "mobile-plan-text",
  verdict: "spam",
  summary:
    "Unsolicited marketing from a real carrier, not an attack. Short code 4411 has sent two promos in three weeks; both links go to telvanta.nl, " +
    "the carrier's own domain since 1999, and land on ordinary product pages that ask for nothing. The recipient never asked for these texts, so they are spam: " +
    "an annoyance and a possible consent breach, not an incident. Reply STOP to a known carrier short code is safe; report it as junk and move on.",
  indicators: [
    {
      spots: ["s9"], type: "urgency", weight: "bonus",
      explain: "'Offer ends Sunday' is sales pressure. Here it pushes a purchase on the real carrier's site, not a credential or a payment to a stranger.",
    },
    {
      spots: ["s7", "s8"], type: "too_good", weight: "bonus",
      explain: "'Exclusive for you' and a steep introductory price are marketing language, typical of bulk promos.",
    },
  ],
  decoys: [
    { spot: "s10", explain: "The link expands to www.telvanta.nl, a domain held by the carrier since 1999, and lands on a product page with no form." },
    { spot: "s1", explain: "A four-digit short code is how Dutch carriers send bulk texts. It is not a random mobile number." },
    { spot: "s11", explain: "STOP to the short code is the legal opt-out and works; it is not a trick to confirm the number." },
    { spot: "s4", explain: "Same domain and same pattern three weeks ago: a marketing series, not a campaign that rotates domains." },
  ],
  actions: {
    required: ["mark_spam", "notify_user"],
    wrong: ["reset_credentials", "isolate_host", "block_hash", "purge_mailboxes"],
  },
  reference:
    "Unsolicited carrier SMS marketing; spam rather than phishing (contrast with smishing trends in APWG Phishing Activity Trends Q4 2025).",
};
