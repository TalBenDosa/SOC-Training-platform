import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "network-message-page",
  verdict: "malicious",
  summary:
    "Credential phishing hosted on a legitimate service. The page is a clean copy of the Workvine sign-in, published on Boxlane Pages, the page-hosting feature of the Boxlane file-sharing service. " +
    "Everything an analyst checks first about the host is clean: boxlane.net is from 2012, has a valid DigiCert certificate and a spotless reputation, because it is a real service. The attacker only rented a page on it, so the address bar alone does not tell you whose page it is or where your password goes. " +
    "The page source and the URLs tool do: the form posts to inmail-relay.top, a host that is neither Boxlane nor Workvine. The proxy then shows that i.haugen's browser sent that form at 09:47:31 (an 84-byte request body), answered with a redirect to the real Workvine feed, which asked her to sign in again, so nothing looked wrong. " +
    "Her Workvine password is stolen, and she reuses it on the candidate portal. The carrying mail came from workvine-inbox.com, a domain that only borrows the network's name and is still in seven mailboxes: purge it and block that sender, never workvine.io itself. Block the collector and the page, not the whole of Boxlane.",
  indicators: [
    {
      spots: ["s5"], type: "form_offsite", weight: "required", decides: true,
      explain: "The sign-in form sends the email and password to inmail-relay.top, neither Boxlane nor Workvine. A real sign-in posts to the service it signs you in to. This is invisible on the page; only the source and the URLs tool show it.",
      proof: "Page source: <form method=\"POST\" action=\"https://inmail-relay.top/api/v2/collect\">; URLs tool: form action on the replayed page.",
    },
    {
      spots: ["e3"], type: "credentials_submitted", accept: ["form_offsite", "credential_request"], weight: "required", decides: true,
      explain: "Her browser posted the form to the collector: a POST with an 84-byte request body, the size of an address and a password, answered with a 302 to the real Workvine feed. That redirect is why she saw a normal Workvine sign-in afterwards.",
      proof: "Proxy row 09:47:31: POST https://inmail-relay.top/api/v2/collect, 302, request body 84 bytes, Location https://www.workvine.io/feed/.",
    },
    {
      // Wave P (Tal 2026-12-14): the host in the address bar is a weak signal, not the proof. Brands do host pages on
      // outside services; the form target and the POST decide.
      spots: ["s1"], type: "trusted_host_abuse", weight: "bonus",
      explain: "A Workvine sign-in served from pages.boxlane.net, a page-hosting service anyone can publish on. On its own that is a reason to check, not a verdict (companies do publish pages on outside services); the URLs tool then shows a Boxlane user page, and Workvine signs you in on workvine.io. The clean reputation belongs to Boxlane, not to this page.",
      proof: "URLs tool: HTTP headers x-bxp-owner u_93be41c7 and x-bxp-published 2026-12-07T21:14:08Z (a Boxlane user page); page source: Boxlane's 'Made with Boxlane Pages' badge is there but hidden with a style rule; the Workvine sign-in lives on www.workvine.io.",
    },
    {
      spots: ["s5", "e3", "w2"], type: "new_domain", weight: "bonus",
      explain: "The collection domain was registered and got its certificate the evening before the mail. A fact that fits, not the proof: the form target and the POST are.",
      proof: "Domain lookup / WHOIS inmail-relay.top 2026-12-07; Let's Encrypt notBefore 2026-12-07 20:58, CT the same day.",
    },
    {
      spots: ["s6"], type: "prefilled_victim", weight: "bonus",
      explain: "The script copies the u= parameter into the email box: the link was built for her.",
      proof: "Page source: URLSearchParams(location.search).get('u').",
    },
    {
      spots: ["s3", "s7"], type: "credential_request", weight: "bonus",
      explain: "The page exists to collect the password: 'Sign in to read your message' in front of a message that is not there.",
    },
    {
      spots: ["e6", "e7", "e8", "e9", "e10", "e11", "e12", "e13", "w3"], type: "lookalike_domain", accept: ["new_domain"], weight: "bonus",
      explain: "The notice that carried the link came from workvine-inbox.com, a domain built to read as the network's own (workvine.io) and registered two days before the mail. The network's notices come from its own domain.",
      proof: "Mail search: sender messages-noreply@workvine-inbox.com on every delivery row; Domain lookup workvine-inbox.com: registered 2026-12-06, privacy-redacted owner.",
    },
    {
      spots: ["e1"], type: "user_clicked", weight: "bonus",
      explain: "Her own browser opened the page at 09:45:12, two minutes before the POST. Opening alone gives nothing away; the POST at 09:47:31 is what does.",
    },
    {
      spots: ["t1"], type: "mass_recipients", weight: "bonus",
      explain: "Message trace: the same 'new message from a recruiter' mail went to 8 addresses at the agency within 18 seconds, shared mailboxes included, 7 delivered. A real message notification goes to the one member it is for.",
    },
  ],
  decoys: [
    { spot: "s11", explain: "The Privacy Policy link goes to the real workvine.io. The copy kept Workvine's own links; only the form target was changed." },
    { spot: "s2", explain: "The wordmark is correct. The page is a faithful copy; the form target is what matters." },
    { spot: "s8", explain: "'Forgot password?' goes to the real www.workvine.io. Real links in a copied page prove nothing." },
    { spot: "e5", explain: "The Workvine sign-in her browser reached after the POST is the real www.workvine.io. It is where the collector sent her, not a second collection point." },
  ],
  actions: {
    required: ["block_url", { action: "reset_outside_account", alt: ["reset_credentials"] }, "purge_mailboxes", "block_sender", "report_brand", "check_clicks", { action: "confirm_with_user", optional: true }, { action: "escalate_tier2", optional: true },
      // Wave O (R9 newcomer): the reporter is the one who typed her password, so both the call that asks what she did
      // and the result to her are right; neither is required, because the proxy row already shows what she sent.
      { action: "contact_actor_user", optional: true }, { action: "notify_user", optional: true }],
    wrong: ["close_tune_detection", "isolate_host"],
  },
  skills: ["Legitimate hosting services abused for phishing", "Reading where a form posts", "Proxy logs as proof of submission", "Why a clean domain reputation is not a verdict"],
  reference:
    "Phishing pages hosted on legitimate file-sharing, form and site-builder services to inherit their reputation and certificates ('living off trusted sites'), described in Netskope Threat Labs Cloud and Threat Reports 2024 and 2025 and CISA guidance on phishing via trusted cloud services. " +
    "Block the exact page URL and the collector domain, not the whole hosting service the company also uses. Brands are fictional.",
};
