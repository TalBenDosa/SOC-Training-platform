import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "sso-session-page",
  verdict: "malicious",
  summary:
    "A copy of our sign-in page on a homoglyph domain, reached through an open redirect. The email link started on go.webinarly.com, a platform our filter trusts, which forwards to any address in its u= parameter. " +
    "The landing host is login.xn--rocketstck-6qi.io: decoded, rocketstаck.io with a Cyrillic letter a, registered and certified on 2026-12-07. The username was pre-filled for j.lee. " +
    "The Okta log shows the outcome: right after j.lee entered his password and approved the push, a session for him was created from 203.0.113.160, the same server that hosts the page, " +
    "and used to reach AWS and GitHub. The page sat between him and our real sign-in and kept the session (adversary-in-the-middle), so MFA did not stop it. Revoke his sessions, reset, block, and scope the other recipients.",
  indicators: [
    {
      spots: ["s1"], type: "lookalike_domain", weight: "required",
      explain: "xn-- marks a punycode (internationalised) name. Decoded it reads rocketstаck.io, where the a is Cyrillic U+0430: visually our domain, technically someone else's.",
      proof: "Domain tool: Unicode form rocketstаck.io; our real sign-in is login.rocketstack.io.",
    },
    {
      spots: ["s1"], type: "new_domain", weight: "required",
      explain: "Registered the day before the email, with a certificate issued the same day. Our sign-in domain has been ours since 2018.",
      proof: "WHOIS 2026-12-07; Let's Encrypt certificate notBefore 2026-12-07; CT first seen 2026-12-07.",
    },
    {
      spots: ["s6"], type: "prefilled_victim", weight: "required",
      explain: "The username arrives through login_hint in the link, so each recipient gets a page addressed to them. It makes the page feel like a real session time-out.",
      proof: "URL tool: login_hint=j.lee%40rocketstack.io carried through every hop.",
    },
    {
      spots: ["s5"], type: "aitm_proxy", weight: "required",
      explain: "The sign-in succeeded with MFA, then a new session for j.lee appeared from the page's own hosting IP. That is the signature of a relay page that passes the credentials and push through and keeps the session cookie.",
      proof: "Message trace / Okta log: auth_via_mfa SUCCESS and new session from 203.0.113.160, the A record of the phishing host, followed by app SSO to AWS and GitHub.",
    },
    {
      spots: ["s1"], type: "open_redirect", weight: "bonus",
      explain: "The link began on go.webinarly.com, which our filter allows, and that site forwards to any address given in u=. The trusted first hop got the link past the mail and web filters.",
      proof: "URL tool: go.webinarly.com 302 straight to the value of u=, no interstitial.",
    },
    {
      spots: ["s1"], type: "cert_issue", weight: "bonus",
      explain: "A free certificate one day old on a page that presents itself as our identity provider. The padlock only says the connection is encrypted.",
    },
    {
      spots: ["s4"], type: "urgency", weight: "bonus",
      explain: "'Your session has ended' gives a reason to sign in at once without checking the address.",
    },
  ],
  decoys: [
    { spot: "s2", explain: "The logo and layout are pixel-identical to our real page. A relay page shows the real page, so appearance proves nothing either way." },
    { spot: "s10", explain: "The Help link goes to the genuine www.rocketstack.io help article; it was copied unchanged." },
    { spot: "s8", explain: "'Keep me signed in' is a normal option on our real sign-in page." },
  ],
  actions: {
    required: ["reset_credentials", "block_url", "check_clicks", "purge_mailboxes"],
    wrong: ["release_message", "mark_spam"],
  },
  reference:
    "Open-redirect delivery as in Microsoft's 'Widespread credential phishing campaign abuses open redirector links' (Aug 2021); IDN homograph domains (Xudong Zheng, 'Phishing with Unicode Domains', 2017); adversary-in-the-middle session theft as in Microsoft Threat Intelligence 'From cookie theft to BEC' (Jul 2022) and Sekoia's Tycoon 2FA analysis (2024).",
};
