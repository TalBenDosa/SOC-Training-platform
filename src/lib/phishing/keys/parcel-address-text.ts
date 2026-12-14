import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "parcel-address-text",
  verdict: "malicious",
  summary:
    "Parcel redelivery smishing that copies Veltra Post's own text word for word. The sender name is Veltra's (anyone can type a sender name, and the phone files the text in the VeltraPost thread), " +
    "the parcel number has Veltra's format, the wording is the template of Veltra's genuine 'could not be delivered' texts, and it names Cartwell because a parcel from a big marketplace is believable anywhere. Read alone, it cannot be told from the genuine text in the look-twin case. " +
    "One tool check decides it. The domain lookup shows that vltr-post.com, the link's host, was registered on 7 December at a retail registrar with the owner hidden and got its certificate the same morning; Veltra Post's own short domain is vltr.post, held by Veltra Post N.V. since 2021, and its help centre names vltr.post and veltrapost.com as the only link domains in its texts. " +
    "The rest confirms it: the sandbox shows a 'choose a new day' page that asks for the address and then a EUR 1.99 'redelivery fee' with card number, expiry and CVV (Veltra's redelivery is free), and the order log shows no Cartwell parcel on its way. " +
    "She has not opened the link. Block the domain at the proxy, check whether anyone else reached it, and tell her to delete the text; never block the VeltraPost sender name or Veltra's real domains.",
  indicators: [
    {
      spots: ["s6", "w1"], type: "new_domain", weight: "required", decides: true,
      explain: "The link's host was registered the day before the text, with the owner hidden behind a privacy service and a free certificate issued the same morning. Veltra Post's texts link to vltr.post, a domain Veltra Post N.V. has held since 2021. A one-day-old domain that no record ties to the courier is where the card form lives.",
      proof: "Domain lookup / WHOIS: vltr-post.com registered 2026-12-07 at Gname.com, REDACTED FOR PRIVACY, certificate and CT 2026-12-07; vltr.post registered 2021-03-14 by Veltra Post N.V. Records: the Veltra Post help centre lists vltr.post and veltrapost.com as the only link domains.",
    },
    {
      spots: ["s6", "e1"], type: "lookalike_domain", accept: ["new_domain"], weight: "bonus",
      explain: "vltr-post.com reads like Veltra's real short domain vltr.post with a hyphen and .com. On its own that is a weak signal: brands do run extra domains. The help centre and the domain lookup are what show this one is not Veltra's.",
    },
    {
      spots: ["s6"], type: "payment_request", accept: ["credential_request"], weight: "bonus",
      explain: "The page behind the link asks for name, address and phone, then a EUR 1.99 'redelivery fee' with card number, expiry and CVV. Veltra's help centre says redelivery is free. The small fee is the hook; the card data is the goal.",
      proof: "URLs tool (sandbox): /r/api/step answers {\"next\":\"fee\",\"amount\":\"1.99\",\"currency\":\"EUR\"}; the fee page asks for card number, expiry date and CVV. Records: help centre, redelivery free of charge.",
    },
    {
      spots: ["e2"], type: "claim_contradicted", weight: "bonus",
      explain: "The order log is the record that would hold this parcel, and it does not: the one Veltra Post parcel expected this week is VP 8830 1726 04 from Porto, due on Wednesday, and the last Cartwell order arrived in October. A real parcel being due is also why the lure works on a company that receives goods.",
      proof: "Records: Purchasing order log, inbound parcels this week: VP 8830 1726 04, due Wed 09 Dec; other open orders: none.",
    },
  ],
  decoys: [
    { spot: "s1", explain: "VeltraPost is Veltra's real sender name, and the genuine look-twin text arrives under the same name. A sender name is typed by whoever sends the text, so it proves nothing either way; the link has to be checked." },
    { spot: "s3", explain: "A parcel number in Veltra's format and a marketplace that ships everywhere make the text believable; the attacker sends the same text to thousands of numbers. The order log, not the wording, says whether the parcel is ours." },
    { spot: "s4", explain: "Missed deliveries really happen, and Veltra texts about them in exactly these words." },
    { spot: "s5", explain: "Choosing a new day or a pickup point is what Veltra's genuine missed-delivery text offers too." },
    { spot: "s7", explain: "The line about switching texts off in the app is part of Veltra's genuine template; copying it costs the attacker nothing." },
  ],
  clears: [
    {
      spots: ["w2", "w3"], reason: "brand_owned_domain", accept: ["real_infrastructure"],
      explain: "vltr.post and veltrapost.com belong to Veltra Post N.V. (CSC, Veltra's own name servers, OV certificates). They are the yardstick the link fails, and they must stay unblocked.",
    },
  ],
  actions: {
    required: ["block_url", "check_clicks", "notify_user", { action: "report_junk_phone", optional: true }, { action: "report_brand", optional: true }, { action: "confirm_with_user", optional: true }, { action: "escalate_tier2", optional: true }],
    wrong: ["close_tune_detection", "isolate_host", "text_stop", "block_number_mdm", "reset_credentials"],
  },
  skills: ["Delivery texts that copy the courier's template", "Checking a link's domain owner and age", "A brand's own link domains (help centre)", "Small-fee card harvesting"],
  reference:
    "Parcel and toll smishing by the 'Smishing Triad' kit family, which copies the courier's own wording and sends under its sender name (Resecurity 2023; Palo Alto Unit 42, 2025, on bulk-registered look-alike domains); FBI IC3 PSA I-041224-PSA (12 Apr 2024) on the same text pattern for unpaid tolls.",
};
