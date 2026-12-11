import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "shared-file-viewer",
  verdict: "malicious",
  summary:
    "Browser-in-the-browser credential phishing, delivered from a partner's mailbox. The page on boxlane-share.com (registered 2026-12-06, certificate issued the same day) imitates a Boxlane " +
    "document share. 'Continue with Aubrelle SSO' does not open a real window: it shows a div drawn to look like one, with a title bar, a padlock and the address of our real sign-in. " +
    "The form inside posts to boxlane-share.com, and it asks for a password, which our real sign-in never does because Fondation Aubrelle signs in with FIDO2 keys only. " +
    "a.fauvel posted the form once. The password is not enough to sign in here, but it is her directory password and may work elsewhere: reset it, block the domain, find the other clicks, and warn the partner whose mailbox sent the link. Until the partner confirms the mailbox is clean, block that one address (m.brunner@alpstein-vv.ch) at the gateway, not the whole alpstein-vv.ch domain, which still sends us genuine work.",
  indicators: [
    {
      spots: ["s9", "s10"], type: "fake_browser_ui", weight: "required",
      explain: "The 'window' is part of the page. A real pop-up is a separate browser window you can drag outside the page and whose address bar you can click and edit; this one is an element of boxlane-share.com.",
      proof: "URL tool: pressing the button opens no new window; no request was ever made to login.fondation-aubrelle.org. Page source: div#sso-window with a drawn title bar and address line.",
    },
    {
      spots: ["s12", "e2"], type: "form_offsite", weight: "required",
      explain: "The window shows login.fondation-aubrelle.org, but the form sends the username and password to boxlane-share.com/auth/session.",
      proof: "Page source: <form method=\"post\" action=\"https://boxlane-share.com/auth/session\">.",
    },
    {
      spots: ["s1", "s7", "s8", "s12", "e7", "e1", "e8", "e9", "e10", "e2"], type: "new_domain", weight: "required",
      explain: "boxlane-share.com is two days old. A file-sharing brand serves shares from its own long-lived domain, not from a fresh one with a hyphenated word.",
      proof: "WHOIS 2026-12-06; Let's Encrypt certificate notBefore 2026-12-06, CT first seen the same day; genuine boxlane.net dates from 2012.",
    },
    {
      spots: ["s14"], type: "unusual_request", weight: "required",
      explain: "Our real sign-in asks for a username and a FIDO2 key touch, never a password. A Fondation Aubrelle sign-in box that wants a password is not ours.",
      proof: "URL tool: the genuine login.fondation-aubrelle.org page has no password field.",
    },
    {
      spots: ["s1", "s7", "s8", "s12", "e7", "e1", "e8", "e9", "e10", "e2"], type: "lookalike_domain", weight: "bonus",
      explain: "boxlane-share.com borrows the Boxlane name; the real service is boxlane.net.",
    },
    {
      spots: ["s13"], type: "prefilled_victim", weight: "bonus",
      explain: "The username is already filled in: the link was built for a.fauvel, which also tells you the attacker knows who received it.",
    },
    {
      spots: ["s1"], type: "cert_issue", weight: "bonus",
      explain: "The padlock is real but means only that the connection to boxlane-share.com is encrypted. A free certificate issued the day the domain was registered says nothing about who runs it.",
    },
  ],
  decoys: [
    { spot: "e3", explain: "l.perrin opened the link but stopped at the proxy caution page: one 4 KB page and nothing after it. No password left her browser, so her account needs no reset." },
    { spot: "e4", explain: "a.fauvel's genuine morning sign-in with her FIDO2 key from the office. No sign-in for her came from anywhere else after the POST, which is what the key protects; the password is still exposed for anything that accepts a password alone." },
    { spot: "s4", explain: "Marco Brunner is a real contact at a partner firm. The mail search shows this message coming from the same Exchange Online mailbox server (ZR0P278MB1294) as his genuine 1 December report, so his mailbox was most likely taken over. His name is not the tell; warn his firm." },
    { spot: "s17", explain: "The Privacy link goes to the genuine boxlane.net. Copying real links into a kit is common and proves nothing either way." },
    { spot: "s15", explain: "Ext. 4100 is our real IT Service Desk number, copied from public material." },
    { spot: "s5", explain: "Share links that expire are a normal file-sharing feature." },
  ],
  actions: {
    required: [
      { action: "block_url", targets: ["boxlane-share.com"], wrongTargets: ["boxlane.net"] },
      { action: "reset_credentials", targets: ["a.fauvel"], wrongTargets: ["l.perrin"] },
      "check_clicks",
      "purge_mailboxes",
      "notify_partner",
      { action: "block_sender", targets: ["m.brunner@alpstein-vv.ch"], wrongTargets: ["alpstein-vv.ch"] },
    ],
    wrong: ["isolate_host"],
  },
  scope: {
    recipients: ["a.fauvel@fondation-aubrelle.org", "l.perrin@fondation-aubrelle.org", "s.garnier@fondation-aubrelle.org", "finance-direction@fondation-aubrelle.org"],
    accounts: ["a.fauvel"],
    hosts: [],
  },
  skills: ["Browser-in-the-browser windows", "Reading page source for form targets", "Certificate and WHOIS age", "Matching a sign-in page against the company's real sign-in method"],
  reference:
    "Browser-in-the-browser technique published by mr.d0x ('Browser In The Browser (BITB) Attack', March 2022) and seen in the wild in Ghostwriter campaigns reported by Google TAG (2022); delivery from a compromised partner mailbox as in Microsoft Threat Intelligence reporting on multi-stage AiTM and BEC chains (2023).",
};
