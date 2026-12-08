import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "authenticator-reregistration",
  verdict: "malicious",
  summary:
    "QR-code phishing (quishing) aimed at hospital staff. The only call to action is a QR code, so the mail gateway has no link to scan and the victim moves to a phone, outside the hospital proxy. " +
    "The sender domain medcorehealth-it.org was registered on 2026-12-04 and passes SPF, DKIM and DMARC for itself, which proves only that the attacker set up their own domain properly. " +
    "The QR payload opens an adversary-in-the-middle copy of the MedCore AD FS sign-in that relays the password and the MFA approval and keeps the session cookie. " +
    "Two accounts already signed in through the proxy address: those sessions are the attacker's.",
  indicators: [
    {
      spots: ["s10", "s12"], type: "qr_code", weight: "required",
      explain: "A QR code instead of a link hides the destination from the mail filter and from the reader, and 'cannot be completed on a workstation' pushes the victim onto a phone with no proxy and no EDR.",
      proof: "QR tool: payload https://login.medcorehealth-it.org/mfa/register?id=...",
    },
    {
      spots: ["s1"], type: "lookalike_domain", weight: "required",
      explain: "MedCore mail comes from @medcorehealth.org. medcorehealth-it.org only adds '-it' to the real name.",
    },
    {
      spots: ["s11"], type: "threat_consequence", weight: "required",
      explain: "A lock-out deadline two days away turns a request into a threat.",
    },
    {
      spots: ["s1", "s10"], type: "new_domain", weight: "required",
      explain: "The domain behind both the sender and the QR code is four days old. ICT does not set up a new domain for an audit.",
      proof: "WHOIS registered 2026-12-04; certificate notBefore and CT first seen 2026-12-04.",
    },
    {
      spots: ["s4", "h2"], type: "external_origin", weight: "bonus",
      explain: "A message from our own ICT office arrives from inside the tenant; this one is anonymous internet mail with our external banner.",
      proof: "Headers: AuthAs Anonymous, first hop mail.medcorehealth-it.org (203.0.113.60).",
    },
    {
      spots: ["s8"], type: "generic_greeting", weight: "bonus",
      explain: "Sent to 212 people with no name: a bulk lure, not a ticket for you.",
    },
    {
      spots: ["s12"], type: "unusual_request", weight: "bonus",
      explain: "Real MFA registration at MedCore is done on the security info page after signing in, never by scanning a code from an email.",
    },
    {
      spots: ["s10"], type: "aitm_proxy", weight: "bonus",
      explain: "The landing page is the real AD FS page relayed through the attacker's host, so MFA alone does not stop the theft of the session.",
      proof: "URL tool: all resources load from login.medcorehealth-it.org relaying sts.medcorehealth.org.",
    },
    {
      spots: ["s2", "s11"], type: "urgency", weight: "bonus",
      explain: "'Action required' and a deadline in the subject.",
    },
  ],
  decoys: [
    { spot: "h1", explain: "DMARC passes, but for medcorehealth-it.org, the attacker's own domain. Pass tells you who sent it, not that it is safe." },
    { spot: "h4", explain: "The DKIM signature is valid; it was made with the attacker's key for their own domain." },
    { spot: "s9", explain: "NEN 7510 is the real Dutch healthcare security standard MedCore works to. Attackers borrow real context to sound credible." },
    { spot: "s16", explain: "ext. 2200 is the real ICT Service Desk number, copied to look genuine." },
  ],
  actions: {
    required: ["purge_mailboxes", "block_url", "block_sender", "reset_credentials", "check_clicks"],
    wrong: ["release_message", "mark_spam"],
  },
  reference:
    "QR-code MFA re-registration lures (APWG Phishing Activity Trends Report Q1 2025 on QR-code waves; FTC consumer alert on QR codes, Dec 2023) landing on adversary-in-the-middle kits such as Tycoon 2FA (Sekoia 2024).",
};
