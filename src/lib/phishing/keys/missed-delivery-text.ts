import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "missed-delivery-text",
  verdict: "legitimate",
  summary:
    "A genuine Veltra Post missed-delivery text. It looks exactly like the parcel redelivery lures people are warned about (a courier, a failed delivery, a link to rebook), and its look twin is one of them: the same sender name, the same template, the same question from the user. " +
    "One tool check settles it. The link is on vltr.post, which the domain lookup shows Veltra Post N.V. has held since 2021, on Veltra's own name servers with an organisation-validated certificate; the Veltra help centre describes texts with vltr.post links, and the courier texts Purchasing noted on earlier orders carried vltr.post links too, a redelivery text in November among them. " +
    "Expanded, it ends on Veltra's redelivery page on veltrapost.com, which shows the parcel's history (attempted at 17:40, premises closed) and offers a new day or a pickup point, with no sign-in, no fee and no card fields. " +
    "The order log agrees: c.moran ordered from Cartwell on 3 December with exactly this tracking number, and the workshop closes at 17:00. Tell her the text is genuine and she can rebook through it or in the Veltra Post app. One engine rates vltr.post suspicious with the note 'Category: URL shortener': some engines mark every short-link domain that way. The WHOIS block shows who owns it, and that is what counts.",
  indicators: [],
  decoys: [
    { spot: "s1", explain: "VeltraPost is Veltra's real sender name, but a sender name is typed by whoever sends the text, and a lure can arrive under the same name. The name alone decides nothing; the link's owner does." },
    { spot: "s4", explain: "A failed delivery is the story lures tell, and it is also what really happened here: the attempt was at 17:40 and the workshop closes at 17:00." },
    { spot: "s5", explain: "Choosing a new day or a pickup point is how Veltra handles a missed delivery. It asks for nothing." },
    { spot: "s6", explain: "A short link on an unfamiliar ending (.post) can look odd. It is Veltra's own short domain: expand it and look up its owner before judging it." },
    { spot: "s7", explain: "The switch-off line is part of Veltra's template, genuine and copied alike, so it decides nothing either way." },
  ],
  clears: [
    {
      spots: ["s6", "w1", "e1"], reason: "brand_owned_domain", accept: ["real_infrastructure"],
      explain: "vltr.post is registered to Veltra Post N.V. since 2021 (CSC, Veltra's own name servers, a DigiCert OV certificate naming Veltra Post), and the help centre describes texts with vltr.post links, as the earlier texts noted in the order log show. The URLs tool shows it ends on Veltra's redelivery page on veltrapost.com, which asks for nothing but a day.",
    },
    {
      spots: ["e2", "s3"], reason: "expected_by_user",
      explain: "The order log shows Cartwell order 204-7781563, placed by c.moran on 3 December, shipped with Veltra Post under VP 6120 5583 09, the number in the text. The tracking page shows the attempt at 17:40, after the workshop's 17:00 closing time.",
    },
  ],
  actions: {
    required: ["notify_user", { action: "confirm_with_user", optional: true }],
    wrong: ["block_url", "report_brand", "block_number_mdm", "report_junk_phone", "reset_credentials", "isolate_host"],
  },
  skills: ["Checking a link's domain owner before judging a delivery text", "A brand's own short link domains", "Matching a delivery text to the order log", "Telling a genuine courier text from its look twin"],
  reference:
    "Genuine courier missed-delivery notification, the contrast case to parcel-redelivery smishing that copies the same template (FBI IC3 PSA I-041224-PSA; APWG Phishing Activity Trends Report Q4 2025 on rising smishing).",
};
