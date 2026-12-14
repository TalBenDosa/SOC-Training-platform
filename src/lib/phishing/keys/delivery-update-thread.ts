import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "delivery-update-thread",
  verdict: "malicious",
  summary:
    "Parcel smishing under a forged sender ID, routed through Veltra Post's own short-link domain. The 09:37 text was sent with the alphanumeric sender 'VeltraPost', so the iPhone filed it in the same thread as Veltra Post's genuine texts from 26 November and from 08:12 this morning. Even its link starts with vltr.post, the brand's own domain since 2021, which is why the user thought it looked like their usual link. " +
    "The link shape decides nothing: Veltra Post itself uses both vltr.post/t/<code> and the redirect endpoint vltr.post/r?u=<base64> (the genuine 26 November proof-of-delivery link is one, and it ends on www.veltrapost.com). The redirect sends the visitor to whatever address is encoded in u=, so the question is where this one lands. Decoded, and confirmed by the URLs tool and her own proxy row, it is https://www.torvanel-ceramics.com/wp-content/plugins/tc-gallery/cache/si/9DW7RX/: a ceramics shop's WordPress site, registered in 2014 with a valid certificate and a mostly clean reputation, broken into and carrying the kit in a plugin folder. Nothing in the chain is a new domain. " +
    "The text names no parcel and no sender, unlike every genuine Veltra Post text in the thread; the kit page then shows a tracking number, VP 7350 2186 04, that is not the parcel in the order log (VP 6031 4482 19): a mass sender writes any number in the brand's format. The page asks for name, address and phone, then for a card to pay EUR 0.89, then for the one-time code the bank sends. " +
    "n.hribar opened it and sent nothing (two GETs, no POST). The join that proves the loss is elsewhere: m.zajc, a warehouse colleague who did not report, reached the same kit through her own vltr.post/r link with the session token 4HX8PN, posted the address form at 09:52:40 and the card form at 09:54:06; " +
    "eight seconds later, at 09:54:14, the card platform shows someone asking to add her company card ending 2290 to a mobile wallet on a phone that is not hers, and the bank texting her the one-time code for it: the 'code to approve EUR 0.89' the kit's third page asks for. She did not type it, so the wallet token was never activated; from 10:06 two EUR 1,186.00 card-not-present attempts at another merchant followed, stopped only by 3-D Secure. " +
    "Block the compromised site, not Veltra Post's own domains; contact m.zajc and have finance call the card issuer on the number on the card to cancel card ending 2290 (the card data left her phone; no bank session was taken); check who else opened the redirect and warn the staff with company phones, because a text cannot be purged like an email; report the open redirect to Veltra Post and the kit to the site's host. Blocking the sender ID on the phones would only silence Veltra Post's genuine texts: anyone can type 'VeltraPost' as a sender name.",
  indicators: [
    {
      spots: ["e3", "e4", "e7"], type: "user_clicked", weight: "bonus",
      explain: "n.hribar's iPhone opened the new link at 09:38:55, so the chain ran in a real browser, not only in the sandbox.",
      proof: "Proxy: 2026-12-08 09:38:55, n.hribar@sotlavia.si, SLS-IPH-014, GET vltr.post/r, 302.",
    },
    {
      spots: ["s14", "e3", "e4", "e5", "e6", "e7", "e9", "e11"], type: "open_redirect", weight: "required", decides: true,
      explain: "The link uses a redirect endpoint on the brand's real short-link domain. vltr.post/r takes any address in u= (here base64url-encoded, so the destination cannot be read in the text) and answers with a 302 to it. The trusted first hop is what made the link look like the usual one and pass the web filter.",
      proof: "URLs tool: GET vltr.post/r?u=... 302, Location https://www.torvanel-ceramics.com/wp-content/plugins/tc-gallery/cache/si/9DW7RX/; proxy rows 09:38:55 (n.hribar) and 09:51:16 (m.zajc): 302 with that Location, then the page on www.torvanel-ceramics.com. Records: the carrier account (e15) lists vltr.post/t/<code> tracking links, and the help page adds vltr.post/i/<code> for import charges; neither ends on a shop's WordPress folder.",
    },
    {
      spots: ["e8", "e10"], type: "credentials_submitted", accept: ["credential_request", "payment_request"], weight: "required", decides: true, followUp: true,
      explain: "m.zajc's phone posted the address form (a 247-byte body) and, 86 seconds later, the card form (a 389-byte body). The page asks for a tiny fee so that card number, expiry and security code are typed in.",
      proof: "Proxy rows 09:52:40 and 09:54:06 from SLS-IPH-022 (POST, sent 247 B and 389 B, 302 to the next step); URLs tool: the fee page holds card number, expiry, security code and cardholder fields.",
    },
    {
      spots: ["e16"], type: "account_misused", accept: ["payment_request"], weight: "required", decides: true, followUp: true,
      explain: "Eight seconds after her card form left the phone, someone asked to add the card to a mobile wallet on a phone that is not hers, and the bank sent her the one-time code for it. That code is what the kit's next page asks for, dressed up as approval of the EUR 0.89 fee: typed into the kit, it would have put her card in the attacker's phone wallet. She stopped before the code, so the token was not activated, and twelve minutes later the card was tried twice for EUR 1,186.00 at an electronics merchant. 3-D Secure stopped those, which also means the attacker may try again where it is not asked. The card details are in someone else's hands either way.",
      proof: "Records, card platform (e16): 09:54:14 mobile wallet token request from a phone not registered to the holder, one-time code sent, not entered, joined to the proxy POST at 09:54:06 on /si/4HX8PN/fee by time, holder and the manual entry of number, expiry and security code (data that only the physical card and the kit's form had); the kit's form itself is not in any record, so the card match is inferred, not read; URLs tool: the next kit page asks for 'a one-time code by SMS'; 10:06:48 and 10:07:31 EUR 1,186.00 declined (3-D Secure not completed).",
    },
    {
      spots: ["s10", "s11", "s13", "s1"], type: "spoofed_sender_id", weight: "required",
      explain: "An alphanumeric sender ID is a free-text label set by whoever submits the text to an SMS gateway; the phone threads every message with that label together. Being in the genuine thread proves nothing. What shows the 09:37 text is not Veltra Post's is where its link lands and what it asks: the brand's redirect sends this one to a ceramics shop's WordPress folder instead of www.veltrapost.com, and the page asks for an address and a fee.",
      proof: "URLs tool: the 26 Nov and 08:12 links end on www.veltrapost.com, the 09:37 link on www.torvanel-ceramics.com; the carrier's SMS records (e17) show a VeltraPost text to m.zajc's phone at 09:49:58, 78 seconds before that phone opened its own vltr.post/r link with token 4HX8PN, though the content is not kept, so which text carried that link is inferred from the timing; the carrier account record (e15) shows this company's charges are invoiced monthly with no card payments, and the Veltra Post help page describes delivery changes on the tracking page or in the app and a charge text for import charges on a parcel from outside the EU, which this text does not claim.",
    },
    {
      spots: ["s11", "e14", "s13"], type: "unusual_request", accept: ["brand_inconsistency"], weight: "bonus",
      explain: "Every genuine Veltra Post text names the parcel number and the sender (Kestner Labware); the 09:37 text names neither, and the page behind it shows a parcel the company is not waiting for. Mass smishing texts carry a made-up number in the brand's format; the genuine 08:12 text and the order log both have the real parcel, VP 6031 4482 19.",
      proof: "Records, order log PO-2026-0931 (e14): tracking VP 6031 4482 19; URL tool, the kit page: parcel 'VP 7350 2186 04'; the 09:37 text: 'Your parcel', with no number and no sender.",
    },
    {
      spots: ["e4", "e7", "w3", "s14"], type: "compromised_site", weight: "bonus",
      explain: "The kit sits in a plugin cache folder of www.torvanel-ceramics.com, a ceramics shop registered in 2014 with an ordinary certificate. The owner did not build this page; someone broke into the WordPress site and uses its good name. Block it now, tell the site's host, and lift the block once the owner has cleaned the site.",
      proof: "WHOIS torvanel-ceramics.com: created 2014-04-11; reputation mostly clean, one engine with '2 URLs under /wp-content/plugins/ reported since 2026-12-07'; proxy rows 09:38:55 and 09:51:17: kit path /wp-content/plugins/tc-gallery/cache/si/.",
    },
    {
      spots: ["s13"], type: "urgency", weight: "bonus",
      explain: "'Before 12:00 to keep today's slot' rides on a delivery the user really expects today.",
    },
  ],
  decoys: [
    { spot: "e1", explain: "n.hribar's 08:14 visit went through vltr.post/t/ to the genuine tracking page. Nothing was sent." },
    { spot: "e12", explain: "p.kos followed a genuine vltr.post/t/ link for another parcel at 10:03. Same sender ID, same domain, genuine tracking page." },
    { spot: "s9", explain: "A pointer to switch off delivery texts in the app is normal in Veltra Post's genuine texts and asks for nothing." },
    { spot: "s12", explain: "'Address could not be confirmed' sounds like a carrier problem, and genuine carriers do have address problems. The wording proves nothing; the link and the request decide." },
  ],
  clears: [
    {
      spots: ["s4", "s8", "w1"], reason: "real_infrastructure", accept: ["known_thread", "brand_owned_domain"],
      explain: "The 26 November link (the brand's own redirect, vltr.post/r?u=) and the 08:12 link (vltr.post/t/) both end on www.veltrapost.com for the parcels the company really ordered: the genuine texts in the thread, and the pattern the 09:37 link departs from.",
    },
    {
      spots: ["s6", "s7", "e2"], reason: "known_thread", accept: ["expected_by_user", "usual_pattern"],
      explain: "The 08:12 text names parcel VP 6031 4482 19, the one in the order log, and her 08:14 visit landed on its genuine tracking page. That is the real delivery the forged text leans on.",
    },
  ],
  actions: {
    required: [
      { action: "block_url", targets: ["torvanel-ceramics.com"], wrongTargets: ["vltr.post", "veltrapost.com", "www.veltrapost.com"] },
      { action: "contact_actor_user", targets: ["m.zajc@sotlavia.si"] },
      "call_bank_known_number",
      "bank_cancel_card",
      "check_clicks",
      "warn_recipients",
      "report_brand",
      "notify_user",
      { action: "confirm_with_user", optional: true },
      { action: "escalate_tier2", optional: true },
    ],
    wrong: ["close_tune_detection", "block_number_mdm", "reset_credentials", "isolate_host", "report_junk_phone", "bank_revoke_access", "genuine_go_ahead"],
  },
  scope: { recipients: [], accounts: ["m.zajc@sotlavia.si"], hosts: [] },
  keyTerms: ["Redirect parameter (u=, url=, next=)", "Sender ID (a name instead of a number)"],
  skills: [
    "Open redirects on a brand's own domain with an encoded target",
    "Compromised legitimate websites as phishing hosts (no new domain anywhere)",
    "Forged alphanumeric sender IDs in a genuine thread",
    "Joining proxy POSTs with card authorisations on time and a session token",
    "Card data theft: mobile wallet token request with a one-time code, then card-not-present attempts",
  ],
  reference:
    "Open-redirect delivery on trusted domains (Microsoft Threat Intelligence, 'Widespread credential phishing campaign abuses open redirector links', Aug 2021; OWASP 'Unvalidated Redirects and Forwards'); parcel and delivery smishing with forged sender IDs and small 'redelivery fees' to capture cards (the Smishing Triad kit family described by Resecurity 2023 and Palo Alto Networks Unit 42 2025; national CERT and police warnings 2023 to 2026); " +
    "kits placed on compromised WordPress sites (APWG Phishing Activity Trends reports; Sucuri and Wordfence website threat reports). Brands, organisations and people are fictional.",
};
