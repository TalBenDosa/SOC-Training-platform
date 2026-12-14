import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "courier-tracking-text",
  verdict: "legitimate",
  summary:
    "A genuine Veltra Post delivery update. It sits in the same thread as last month's genuine delivery text, the tracking number follows the same format, " +
    "and the short link is on vltr.post, a domain Veltra Post N.V. has owned since 2021 (.post is a sponsored domain reserved for postal operators). " +
    "Expanded, it lands on the tracking page on veltrapost.com, which shows the parcel and asks for nothing: no fee, no card, no sign-in. " +
    "Short links and 'today' are normal in delivery texts; what makes the redelivery lures malicious is a stranger's number, a fresh domain and a payment request, none of which are here. One engine rates vltr.post suspicious with the note 'Category: URL shortener': some engines mark every short-link domain that way. The WHOIS block shows who owns it, and that is what counts.",
  indicators: [],
  decoys: [
    { spot: "s9", explain: "A short link, but on the brand's own short domain: WHOIS registrant Veltra Post N.V. since 2021, and it redirects only to veltrapost.com tracking." },
    { spot: "s1", explain: "The alphanumeric sender is the same one that delivered the genuine November text. Sender IDs can be forged, so this alone proves nothing, but the link and the content agree with it." },
    { spot: "s7", explain: "A delivery window for today is information, not pressure: there is no deadline, no penalty and nothing to pay." },
    { spot: "s10", explain: "A pointer to where delivery texts can be switched off is normal in a courier's service texts. It sends the reader to the app, not to a link or a reply, so it asks for nothing." },
  ],
  actions: {
    required: ["notify_user"],
    wrong: ["block_url", "report_brand", "reset_credentials", "isolate_host", "block_number_mdm"],
  },
  clears: [
    { spots: ["s9", "w1", "w2"], reason: "brand_owned_domain", accept: ["real_infrastructure"],
      explain: "The short link is on vltr.post: WHOIS shows Veltra Post N.V. as registrant since 2021, and the URL tool shows it ends on the tracking page at veltrapost.com, which asks for nothing." },
    { spots: ["e1", "s6"], reason: "expected_by_user",
      explain: "The order log shows PO-2026-1187 from Northbeam Electronics with exactly this tracking number, VP 4108 3392 71, ordered by the user herself on 1 December. The text announces a parcel she is waiting for." },
    { spots: ["s1", "s3", "s4", "e2"], reason: "known_thread",
      explain: "The text joins the thread of the genuine November delivery (same sender ID, same tracking number format, same short domain). A sender ID alone can be forged; it counts here because the link agrees with it." },
  ],
  // R7 playtest: the light intermediate scope step (accounts only).
  scope: { recipients: [], accounts: [], hosts: [] },
  skills: ["Brand-owned short links", "Reading a text thread's history", "Expanding a short link safely", "Telling a delivery notice from a redelivery lure"],
  reference:
    "Genuine courier notification used as the contrast case to parcel-redelivery smishing (FBI IC3 PSA I-041224-PSA on toll and delivery texts; APWG Q4 2025 on rising smishing).",
};
