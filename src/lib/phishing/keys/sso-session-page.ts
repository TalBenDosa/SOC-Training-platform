import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "sso-session-page",
  verdict: "malicious",
  summary:
    "A copy of our sign-in page on a homoglyph domain, reached through an open redirect. The email link started on go.meetro.io, a platform our filter trusts, which forwards to any address in its u= parameter. " +
    "The landing host is login.xn--rocketstck-lj3e.com: decoded, rocketstạck.com with a Latin a carrying a dot below (U+1EA1), a letter the .com registry accepts under its Vietnamese IDN table, registered and certified on 2026-12-07. The username was pre-filled for j.lee. " +
    "The kit cloaks itself: our sandbox, coming from a hosting address, was sent to the public www.rocketstack.io and saw nothing, and a residential replay got a CAPTCHA. " +
    "The FortiGate log for j.lee shows what his browser really reached: the sign-in page on the homoglyph host, a POST of the form to /idp/idx/identify on that host, a push challenge and two polls for the push answer (the same calls the real sign-in widget makes), then the same page again. " +
    "The Okta log shows the outcome: right after j.lee entered his password and approved the push, a session for him was created from 203.0.113.160, the same server that hosts the page, " +
    "and used to reach AWS and GitHub. The page sat between him and our real sign-in and kept the session (adversary-in-the-middle), so MFA did not stop it. Revoke his sessions, reset, block, and scope the other recipients.",
  indicators: [
    {
      spots: ["s1"], type: "lookalike_domain", weight: "required",
      explain: "xn-- marks a punycode (internationalised) name. Decoded it reads rocketstạck.com, where the a is U+1EA1, a Latin a with a dot below: at address-bar size it reads as our name, but it is a different .com domain, and our real one is rocketstack.io.",
      proof: "Domain tool: Unicode form rocketstạck.com; our real sign-in is login.rocketstack.io.",
    },
    {
      spots: ["s1"], type: "new_domain", weight: "required",
      explain: "Registered the day before the email, with a certificate issued the same day. Our sign-in domain has been ours since 2018.",
      proof: "WHOIS 2026-12-07; Let's Encrypt certificate notBefore 2026-12-07; CT first seen 2026-12-07; FortiGate categorised it 'Newly Registered Domain' in j.lee's proxy log.",
    },
    {
      spots: ["s6"], type: "prefilled_victim", weight: "required",
      explain: "The username arrives through login_hint in the link, so each recipient gets a page addressed to them. It makes the page feel like a real session time-out.",
      proof: "URL tool: login_hint=j.lee%40rocketstack.io in the u= parameter and the first hop; proxy log: j.lee's browser loaded /signin/verify?login_hint=j.lee%40rocketstack.io.",
    },
    {
      spots: ["s5"], type: "aitm_proxy", weight: "required",
      explain: "j.lee's browser never talked to login.rocketstack.io during the sign-in: it posted his password and the push verification to the homoglyph host, and Okta saw the sign-in come from that host's IP. " +
        "That is a relay page that passes the credentials and push through and keeps the session cookie. The sandbox cannot show it, because the kit sends scanners to the real homepage; the proxy log can.",
      proof: "Proxy log: 10:56:04 POST login.xn--rocketstck-lj3e.com/idp/idx/identify, 10:56:05 POST /idp/idx/challenge, 10:56:09 and 10:56:13 POST /idp/idx/authenticators/poll, no request to login.rocketstack.io; Okta log: auth_via_mfa SUCCESS at 08:56:12 UTC and a new session from 203.0.113.160, the A record of that host, then app SSO to AWS and GitHub.",
    },
    {
      spots: ["s1"], type: "open_redirect", weight: "bonus",
      explain: "The link began on go.meetro.io, which our filter allows, and that site forwards to any address given in u=. The trusted first hop got the link past the mail and web filters.",
      proof: "URL tool and proxy log: go.meetro.io answers 302 straight to the value of u=, no interstitial.",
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
    { spot: "s11", explain: "The 'authorised staff' notice is the standard footer text of our real sign-in page, copied with the rest of it. It is neither a tell nor proof." },
  ],
  actions: {
    required: ["reset_credentials", "block_url", "check_clicks", "purge_mailboxes"],
    wrong: ["release_message", "mark_spam"],
  },
  skills: ["Punycode and homoglyph domains", "Open redirects on allowed sites", "Certificate transparency dates", "Sandbox cloaking and the proxy log", "Reading the IdP sign-in log after a reported click"],
  reference:
    "Server-side cloaking that sends scanners to the impersonated brand's real site or a CAPTCHA, as described in Sekoia's Tycoon 2FA analysis (2024) and Proofpoint reporting on traffic distribution systems; " +
    "open-redirect delivery as in Microsoft's 'Widespread credential phishing campaign abuses open redirector links' (Aug 2021); IDN homograph domains (Xudong Zheng, 'Phishing with Unicode Domains', 2017); adversary-in-the-middle session theft as in Microsoft Threat Intelligence 'From cookie theft to BEC' (Jul 2022) and Sekoia's Tycoon 2FA analysis (2024).",
};
