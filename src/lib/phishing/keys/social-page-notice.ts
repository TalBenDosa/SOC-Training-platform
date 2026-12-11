import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "social-page-notice",
  verdict: "malicious",
  summary:
    "A page-takeover lure aimed at the admins of the Vescarta Hotels company page on circlo. It copies circlo's mail look (teal bar, round 'c' mark, pill button, Austin footer), " +
    "but the wordmark, the display name and the domain all say 'cirlo' (the 'c' before 'l' is missing). The domain cirlo-security.net is three days old. " +
    "The button and the text link both go to an 'appeal center' on that domain that asks for the admin's password and then the login code: with both, the attacker takes over the page and its ad account. " +
    "circlo handles page reports inside the app, never through a mailed 24-hour ultimatum. SPF, DKIM and DMARC all pass, for the attacker's own look-alike domain.",
  indicators: [
    {
      spots: ["s5", "s1", "s14"], type: "brand_inconsistency", weight: "required",
      explain: "'cirlo' in the logo, the display name and the signature. The network is called circlo; the copy gets its own name wrong.",
    },
    {
      spots: ["s1", "h1", "s12", "s13", "e1", "e2", "e3"], type: "lookalike_domain", weight: "required",
      explain: "cirlo-security.net drops a letter and adds 'security'. circlo mails from circlo.network.",
      proof: "WHOIS: registered 2026-12-05, privacy-masked; circlo.network belongs to circlo Inc. since 2016.",
    },
    {
      spots: ["s13", "s12"], type: "link_text_mismatch", weight: "required",
      explain: "The text shows circlo.network/help/appeals; the link really goes to cirlo-security.net.",
    },
    {
      spots: ["s10", "s2"], type: "urgency", weight: "required",
      explain: "'Final warning' and '24 hours' push the admin to act before checking in the app.",
    },
    {
      spots: ["s11"], type: "credential_request", weight: "required",
      explain: "It says up front that you must give your login details and the security code. No platform needs your password and code to hear an appeal.",
      proof: "URL tool: login.php asks for email and password, verify.php for the 6-digit code.",
    },
    {
      spots: ["s10"], type: "threat_consequence", weight: "bonus",
      explain: "'Permanently disabled' threatens the loss of the company's page.",
    },
    {
      spots: ["s7"], type: "generic_greeting", weight: "bonus",
      explain: "'Hello Page Admin': the sender only knows the address from the page's public contact list.",
    },
    {
      spots: ["s1", "h1", "s12", "s13", "e1", "e2", "e3"], type: "new_domain", weight: "bonus",
      explain: "The domain and its certificate are three days old.",
      proof: "WHOIS 2026-12-05; Let's Encrypt notBefore 2026-12-05, CT first seen the same day.",
    },
  ],
  decoys: [
    { spot: "e4", explain: "After the report she opened the real page on www.circlo.network herself. That is the right check, and the proxy shows no request to cirlo-security.net from anyone here." },
    { spot: "s17", explain: "Unsubscribe goes to the real circlo notification settings and asks for a normal circlo log-in. The footer was copied from a genuine mail; only the 'Submit appeal' button leads to the attacker." },
    { spot: "s8", explain: "The page name is correct. It is public, as are the admin contact addresses the message was sent to." },
    { spot: "h2", explain: "The DKIM signature verifies, with a key the attacker published for cirlo-security.net. It proves the look-alike domain signed it, nothing more." },
    { spot: "h3", explain: "203.0.113.88 is in the SPF of cirlo-security.net: SPF passes for the attacker's own domain." },
    { spot: "s18", explain: "circlo's real footer text and address, copied from a genuine mail." },
    { spot: "s4", explain: "The external banner is on every outside mail, the real circlo's included." },
  ],
  auth: {
    sendingIp: "203.0.113.88",
    envelopeDomain: "cirlo-security.net",
    fromDomain: "cirlo-security.net",
    dkimDomain: "cirlo-security.net",
    spfAuthorizes: true,
    dkimValid: true,
    spfAligned: true,
    dkimAligned: true,
    dmarcPolicy: "none",
    dmarcResult: "pass",
    explain:
      "Sending IP: 'Received: from mail.cirlo-security.net (mail.cirlo-security.net [203.0.113.88]) by edge1.vescartahotels.it (Postfix)' is the hop into our edge gateway; the Exchange hops above it are internal. " +
      "SPF: Return-Path no-reply@cirlo-security.net; TXT 'v=spf1 ip4:203.0.113.88 -all': pass, aligned. " +
      "DKIM: d=cirlo-security.net s=default; key published at default._domainkey.cirlo-security.net, signature verifies, aligned. " +
      "DMARC (RFC 9989): _dmarc.cirlo-security.net 'p=none': both aligned checks pass, so DMARC passes. A perfect result, for a domain that is not circlo.network.",
  },
  actions: {
    required: ["purge_mailboxes", "block_sender", "block_url", "notify_user"],
    wrong: ["release_message", "mark_spam", "isolate_host"],
  },
  skills: ["Misspelled brand names and wordmarks", "Look-alike sender domains", "Authentication that passes for the wrong domain", "Page-admin takeover lures"],
  reference:
    "Business-page takeover phishing with fake 'policy violation' and 'page will be disabled' notices aimed at social media page admins (reported widely in 2023 to 2025, for example Trustwave SpiderLabs and Guardio Labs research on fake copyright-violation notices). Brand is fictional.",
};
