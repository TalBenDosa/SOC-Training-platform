import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "wallet-activity-review",
  verdict: "malicious",
  summary:
    "Account-limitation phishing in Paylio's name. The mail is a clean copy of Paylio's own layout: correct green wordmark, pill button, Luxembourg footer, no spelling slips. " +
    "The tell is the domain. service@paylio-resolution.com is a combo-squat: the brand plus a word, registered two days ago, and sent through a commercial email service that the attacker signed up to. " +
    "SPF, DKIM and DMARC all pass because the attacker set them up for paylio-resolution.com; none of it says anything about paylio.money. " +
    "The button and the 'paylio.money/resolution' text both go to paylio-resolution.com, which asks for the wallet password and then the full card with CVV. " +
    "A real limitation notice tells you to open the app or type paylio.money yourself.",
  indicators: [
    {
      spots: ["s1", "h1", "h2", "s11", "s13", "e1", "e2", "e5"], type: "lookalike_domain", weight: "required",
      explain: "paylio-resolution.com is not paylio.money. Adding a word like 'resolution', 'secure' or 'support' to a brand name (a combo-squat) is the most common look-alike pattern, and the logo being right does not change the domain.",
    },
    {
      spots: ["s1", "s11", "s13", "h1", "h2", "e1", "e2", "e5"], type: "new_domain", weight: "required",
      explain: "The sending and landing domain was registered two days before the mail and got its certificate the same evening.",
      proof: "WHOIS 2026-12-06 (privacy-masked); Let's Encrypt notBefore 2026-12-06, CT first seen 2026-12-06; paylio.money dates from 2015.",
    },
    {
      spots: ["s13", "s11"], type: "link_text_mismatch", weight: "required",
      explain: "The text says paylio.money/resolution; the link really goes to paylio-resolution.com/signin.",
    },
    {
      spots: ["s8"], type: "credential_request", weight: "required",
      explain: "'Confirm your identity and your payment card' means typing the password and card into the attacker's page.",
      proof: "URL tool: /signin posts email and password to /api/session, then /verify/card asks for card number, expiry, CVV and date of birth.",
    },
    {
      spots: ["s9", "s10"], type: "urgency", weight: "bonus",
      explain: "72 hours and a 180-day hold on the balance: pressure plus loss.",
    },
    {
      spots: ["s10"], type: "threat_consequence", weight: "bonus",
      explain: "Holding the balance for half a year is the threat that makes a finance person click.",
    },
    {
      spots: ["s6"], type: "generic_greeting", weight: "bonus",
      explain: "Paylio addresses the account holder or business by name; 'Hello Customer' is a bulk greeting.",
    },
    {
      spots: ["h2", "h4"], type: "brand_inconsistency", weight: "bonus",
      explain: "Paylio sends from its own mail servers on em.paylio.money. This came through a shared email service provider's pool with a bounce domain under paylio-resolution.com.",
      proof: "Received: from mta205.sendrift.net [198.51.100.205]; Return-Path on bounce.paylio-resolution.com.",
    },
  ],
  decoys: [
    { spot: "e3", explain: "A genuine Paylio statement from service@paylio.money last week: the real sender domain, for comparison. It is not evidence against this message, only the yardstick." },
    { spot: "s17", explain: "The Security Centre link is the real paylio.money page, and it even explains how to spot fake Paylio mail. Copied footers point to the real brand; check where the button goes." },
    { spot: "s4", explain: "The wordmark is correct. At this level the copy is clean; the domain is what gives it away." },
    { spot: "h3", explain: "The DKIM signature is valid and aligned, for paylio-resolution.com. Attackers set up DKIM on their own domains through the email service." },
    { spot: "s19", explain: "'Paylio will never ask for your password by email' is copied from the real footer. Kits keep it because it builds trust." },
    { spot: "s20", explain: "Paylio's real company address, copied. Public details prove nothing." },
    { spot: "s12", explain: "A case reference looks official but anyone can invent one." },
  ],
  auth: {
    sendingIp: "198.51.100.205",
    envelopeDomain: "bounce.paylio-resolution.com",
    fromDomain: "paylio-resolution.com",
    dkimDomain: "paylio-resolution.com",
    spfAuthorizes: true,
    dkimValid: true,
    spfAligned: true,
    dkimAligned: true,
    dmarcPolicy: "none",
    dmarcResult: "pass",
    explain:
      "Sending IP: the hop into Google (our gateway; its stamp with authserv-id mx.google.com sits right above it) is 'Received: from mta205.sendrift.net (mta205.sendrift.net. [198.51.100.205]) by mx.google.com'. " +
      "SPF: Return-Path bounce-28817.pl@bounce.paylio-resolution.com; TXT bounce.paylio-resolution.com is 'include:_spf.sendrift.net', which lists 198.51.100.200/29: pass. bounce.paylio-resolution.com and paylio-resolution.com share the organisational domain: aligned (relaxed). " +
      "DKIM: d=paylio-resolution.com s=sr1, key published, verifies, aligned. DMARC (RFC 9989): _dmarc.paylio-resolution.com 'p=none'; both pass aligned: pass. " +
      "Everything authenticates, for the look-alike. paylio.money (p=reject) was never involved.",
  },
  actions: {
    required: ["purge_mailboxes", "block_sender", "block_url", "report_brand"],
    wrong: ["release_message", "mark_spam", "isolate_host"],
  },
  skills: ["Combo-squat domains with a correct logo", "WHOIS and certificate age", "Authentication that passes for the wrong domain", "Account-limitation lures"],
  reference:
    "Payment-wallet 'account limited' and 'unusual activity' phishing, one of the most persistent consumer and small-business lures (APWG Phishing Activity Trends Reports 2025 list payment services among the most targeted sectors); sending through legitimate email service providers to inherit their IP reputation is described in Proofpoint and Abnormal Security research (2024). Brand is fictional.",
};
