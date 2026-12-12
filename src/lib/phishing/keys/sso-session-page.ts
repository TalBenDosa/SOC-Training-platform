import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "sso-session-page",
  verdict: "malicious",
  summary:
    "A copy of our sign-in page on a homoglyph domain, reached through an open redirect. The email link started on go.meetro.io, a platform our filter trusts, which forwards to any address in its u= parameter. " +
    "The landing host is login.xn--pakkasrnta-kj3e.com: decoded, pakkasrạnta.com with a Latin a carrying a dot below (U+1EA1), a letter the .com registry accepts under its Vietnamese IDN table, registered and certified on 2026-12-07. The username was pre-filled for t.salmi. " +
    "The kit cloaks itself: our sandbox, coming from a hosting address, was sent to the public www.pakkasranta.com and saw nothing, and a residential replay got a CAPTCHA. " +
    "The FortiGate log for t.salmi shows what his browser really reached: the sign-in page on the homoglyph host, a POST of the form to /idp/idx/identify on that host, a push challenge and two polls for the push answer (the same calls the real sign-in widget makes), then the same page again. " +
    "The Okta log shows the outcome: right after t.salmi entered his password and approved the push, a session for him was created from 203.0.113.160, the same server that hosts the page, still with his own browser's user agent because the page relayed it; " +
    "28 seconds later the same session was replayed from that server with another browser (a Windows user agent) and used to reach AWS and GitHub. The page sat between him and our real sign-in and kept the session (adversary-in-the-middle), so MFA did not stop it. Two values join the rows: the client IP of the Okta rows, 203.0.113.160, is the A record of the phishing host, and the session id of the replayed rows (e7 to e9) is the one created for him at 10:56:12 (e10). Revoke his sessions, reset, block, and scope the other recipients.",
  indicators: [
    {
      spots: ["e1"], type: "user_clicked", weight: "bonus",
      explain: "t.salmi opened the link at 10:55:31: the meetro redirect was his own click, and every row after it follows from it.",
      proof: "Proxy: 2026-12-08 10:55:31, t.salmi, GET go.meetro.io/r, 302.",
    },
    {
      spots: ["s1", "s5", "s9", "e1", "e12", "e13", "e14", "e2", "e15", "e16", "e3", "e17", "e18", "e19", "e20", "e4", "e22", "e23", "e24", "e25", "e26", "e27", "e28", "e29", "e30"], type: "lookalike_domain", weight: "bonus",
      explain: "xn-- marks a punycode (internationalised) name. Decoded it reads pakkasrạnta.com, where the a is U+1EA1, a Latin a with a dot below: at address-bar size it reads as our name, but it is a different .com domain from our real pakkasranta.com.",
      proof: "Domain tool: Unicode form pakkasrạnta.com; our real sign-in is login.pakkasranta.com.",
    },
    {
      spots: ["s1", "s5", "s9", "e1", "e12", "e13", "e14", "e2", "e15", "e16", "e3", "e17", "e18", "e19", "e20", "e4", "e22", "e23", "e24", "e25", "e26", "e27", "e28", "e29", "e30", "w1"], type: "new_domain", weight: "required", decides: true,
      explain: "xn--pakkasrnta-kj3e.com (pakkasrạnta.com, with a dotted a) was registered the day before the email, with a certificate issued the same day. Our own domain has been ours since 2014.",
      proof: "WHOIS xn--pakkasrnta-kj3e.com 2026-12-07; Let's Encrypt certificate notBefore 2026-12-07; CT first seen 2026-12-07; FortiGate categorised it 'Newly Registered Domain' in t.salmi's proxy log.",
    },
    {
      spots: ["s6"], type: "prefilled_victim", weight: "required",
      explain: "The username arrives through login_hint in the link, so each recipient gets a page addressed to them. It makes the page feel like a real session time-out.",
      proof: "URL tool: login_hint=t.salmi%40pakkasranta.com in the u= parameter and the first hop; proxy log: t.salmi's browser loaded /signin/verify?login_hint=t.salmi%40pakkasranta.com.",
    },
    {
      spots: ["s5", "e2", "e15", "e16", "e3", "e6", "e10", "e7", "e8", "e9"], type: "aitm_proxy", weight: "required", decides: true,
      explain: "t.salmi's browser never talked to login.pakkasranta.com during the sign-in: it posted his password and the push verification to the homoglyph host, and Okta saw the sign-in come from that host's IP. " +
        "That is a relay page that passes the credentials and push through and keeps the session cookie. The sandbox cannot show it, because the kit sends scanners to the real homepage; the proxy log can.",
      proof: "Proxy log: 10:56:04 POST login.xn--pakkasrnta-kj3e.com/idp/idx/identify, 10:56:05 POST /idp/idx/challenge, 10:56:09 and 10:56:13 POST /idp/idx/authenticators/poll, no request to login.pakkasranta.com; Okta log: auth_via_mfa SUCCESS and user.session.start at 10:56:12 from 203.0.113.160 (the A record of that host) with his own Mac user agent, relayed by the page; from 10:56:40 the same session id 102Rk8wXe5JmN0aBbX37kaBed is used from that IP with a Windows user agent, and SSO to AWS and GitHub.",
    },
    {
      spots: ["e1"], type: "open_redirect", weight: "bonus",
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
    {
      spots: ["e7", "e8", "e9", "e10"], type: "account_misused", weight: "required", followUp: true,
      explain: "The session t.salmi's push created at 10:56:12 is then used from the phishing server with another browser: a sign-on policy check, AWS IAM Identity Center and GitHub. He did none of that; the session is in someone else's hands.",
      proof: "Okta rows 10:56:12 to 10:58:31: one session id from 203.0.113.160, a Windows user agent after 10:56:40.",
    },
  ],
  decoys: [
    { spot: "e5", explain: "t.salmi's genuine morning sign-in from the office address on his Mac. It is the baseline: compare the IP and user agent with the rows after 10:56." },
    { spot: "s2", explain: "The logo and layout are pixel-identical to our real page. A relay page shows the real page, so appearance proves nothing either way." },
    { spot: "s10", explain: "The Help link goes to the genuine www.pakkasranta.com help article; it was copied unchanged." },
    { spot: "s8", explain: "'Keep me signed in' is a normal option on our real sign-in page." },
    { spot: "s11", explain: "The 'authorised staff' notice is the standard footer text of our real sign-in page, copied with the rest of it. It is neither a tell nor proof." },
  ],
  actions: {
    required: [
      { action: "reset_credentials", targets: ["t.salmi@pakkasranta.com"], wrongTargets: ["m.korhonen@pakkasranta.com"] },
      { action: "revoke_downstream", targets: ["t.salmi@pakkasranta.com"] },
      { action: "block_url", targets: ["xn--pakkasrnta-kj3e.com"] },
      { action: "block_ip", targets: ["203.0.113.160"] },
      "check_clicks",
      "purge_mailboxes",
    ],
    wrong: ["isolate_host"],
  },
  scope: {
    recipients: ["t.salmi@pakkasranta.com", "m.korhonen@pakkasranta.com", "j.nieminen@pakkasranta.com", "s.lahtinen@pakkasranta.com", "o.vuorela@pakkasranta.com", "k.hamalainen@pakkasranta.com", "p.anttila@pakkasranta.com", "sre-oncall@pakkasranta.com", "l.ruotsalainen@pakkasranta.com"],
    accounts: ["t.salmi@pakkasranta.com"],
    hosts: [],
  },
  skills: ["Punycode and homoglyph domains", "Open redirects on allowed sites", "Certificate transparency dates", "Sandbox cloaking and the proxy log", "Reading the IdP sign-in log after a reported click"],
  reference:
    "Server-side cloaking that sends scanners to the impersonated brand's real site or a CAPTCHA, as described in Sekoia's Tycoon 2FA analysis (2024) and Proofpoint reporting on traffic distribution systems; " +
    "open-redirect delivery as in Microsoft's 'Widespread credential phishing campaign abuses open redirector links' (Aug 2021); IDN homograph domains (Xudong Zheng, 'Phishing with Unicode Domains', 2017); adversary-in-the-middle session theft as in Microsoft Threat Intelligence 'From cookie theft to BEC' (Jul 2022) and Sekoia's Tycoon 2FA analysis (2024).",
};
