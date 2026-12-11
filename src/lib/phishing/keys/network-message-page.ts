import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "network-message-page",
  verdict: "malicious",
  summary:
    "Credential phishing hosted on a legitimate service. The page is a clean copy of the Workvine sign-in, but it is published on Boxlane Pages, the page-hosting feature of the Boxlane file-sharing service. " +
    "Everything an analyst checks first about the host is clean: boxlane.net is from 2012, has a valid DigiCert certificate and a spotless reputation, because it is a real service. The attacker only rented a page on it. " +
    "The proof is elsewhere: Workvine signs in on workvine.io, never on a file-sharing host; the form posts to inmail-relay.top, registered yesterday; the address was pre-filled from the link; " +
    "and the proxy shows i.haugen's POST to that host at 09:47, answered with a redirect to the real Workvine feed so nothing looked wrong. Her Workvine password is stolen, and she reuses it on the candidate portal. The carrying mail came from workvine-inbox.com, a domain that only borrows the network's name: block that sender domain, never workvine.io itself.",
  indicators: [
    {
      spots: ["s1", "s13"], type: "trusted_host_abuse", weight: "required",
      explain: "A Workvine sign-in served from pages.boxlane.net, a page-hosting service anyone can publish on. Workvine never asks you to sign in on another company's domain; the clean reputation belongs to Boxlane, not to this page.",
      proof: "Address bar host pages.boxlane.net; HTTP header x-bxp-owner (a Boxlane user page published 2026-12-07 21:14 UTC); genuine sign-in lives on www.workvine.io.",
    },
    {
      spots: ["s5", "e2"], type: "form_offsite", weight: "required",
      explain: "The form sends the email and password to inmail-relay.top, neither Boxlane nor Workvine.",
      proof: "Page source: <form method=\"POST\" action=\"https://inmail-relay.top/api/v2/collect\">; proxy log POST 09:47:31 with an 84-byte request body, then the Workvine sign-in.",
    },
    {
      spots: ["s5", "e2"], type: "new_domain", weight: "required",
      explain: "The collection domain was registered and got its certificate the evening before the mail.",
      proof: "WHOIS inmail-relay.top 2026-12-07; Let's Encrypt notBefore 2026-12-07 20:58, CT the same day.",
    },
    {
      spots: ["s6"], type: "prefilled_victim", weight: "bonus",
      explain: "The script copies the u= parameter into the email box: the link was built for her.",
      proof: "Page source: URLSearchParams(location.search).get('u').",
    },
    {
      spots: ["s5", "s3", "s7"], type: "credential_request", weight: "bonus",
      explain: "The page exists to collect the password; the collector answers the POST with a redirect to the real Workvine feed, which then asks her to sign in again, to hide what happened.",
    },
    {
      spots: ["e4", "e5", "e10", "e11", "e12", "e13", "e14", "e15"], type: "lookalike_domain", accept: ["new_domain"], weight: "bonus",
      explain: "The notice that carried the link came from workvine-inbox.com, a domain built to read as the network's own (workvine.io) and registered two days before the mail. The network's real notices come from its own domain.",
      proof: "Mail search: sender messages-noreply@workvine-inbox.com on every delivery row; Domain lookup workvine-inbox.com: registered 2026-12-06, privacy-redacted owner.",
    },
  ],
  decoys: [
    { spot: "e3", explain: "e.solberg opened the page but sent nothing: one GET and no POST to inmail-relay.top. Her password did not leave the browser." },
    { spot: "s11", explain: "The Privacy Policy link goes to the real workvine.io. The copy kept Workvine's own links; only the form target was changed." },
    { spot: "s2", explain: "The wordmark is correct. The page is a faithful copy; the address and the form target are what matter." },
    { spot: "s8", explain: "'Forgot password?' goes to the real www.workvine.io. Real links in a copied page prove nothing." },
    { spot: "s14", explain: "The 'Report abuse' link is Boxlane's own, and it is exactly how to get the page removed." },
  ],
  actions: {
    required: [
      { action: "block_url", targets: ["inmail-relay.top", "https://pages.boxlane.net/p/7Qm2xWv9/inmail-view.html?u=i.haugen%40fjordrekrutt.no"], wrongTargets: ["boxlane.net", "www.workvine.io"] },
      { action: "reset_credentials", targets: ["i.haugen"], wrongTargets: ["e.solberg"] },
      "report_brand",
      "check_clicks",
      { action: "block_sender", targets: ["workvine-inbox.com"], wrongTargets: ["workvine.io"] },
    ],
    wrong: ["isolate_host"],
  },
  scope: {
    recipients: ["i.haugen@fjordrekrutt.no", "e.solberg@fjordrekrutt.no", "k.nygaard@fjordrekrutt.no", "post@fjordrekrutt.no", "m.lie@fjordrekrutt.no", "t.berge@fjordrekrutt.no", "oppdrag@fjordrekrutt.no"],
    accounts: ["i.haugen"],
    hosts: [],
  },
  skills: ["Legitimate hosting services abused for phishing", "Reading where a form posts", "Proxy logs as proof of submission", "Why a clean domain reputation is not a verdict"],
  reference:
    "Phishing pages hosted on legitimate file-sharing, form and site-builder services to inherit their reputation and certificates ('living off trusted sites'), described in Netskope Threat Labs Cloud and Threat Reports 2024 and 2025 and CISA guidance on phishing via trusted cloud services. " +
    "Block the exact page URL and the collector domain, not the whole hosting service the company also uses. Brands are fictional.",
};
