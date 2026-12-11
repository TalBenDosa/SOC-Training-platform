import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "staff-portal-login",
  verdict: "malicious",
  summary:
    "A credential harvesting page that copies the Ösmarby staff sign-in: the dark blue logo, 'Staff Portal' and the ICT Service Desk extension. It is served over plain HTTP from a bare IP address on a rented Romanian VPS, the home-care nurse's address is already " +
    "filled in from the tracked link, and the form posts the password to formrelay-sync.xyz, a domain registered five days ago, which then bounces the victim to the real " +
    "staff sign-in on sts.osmarby.se so the attempt looks like a typo. The gateway logged a POST from WS-HC-033 to that domain: her password must be treated as stolen.",
  indicators: [
    {
      spots: ["s1"], type: "ip_literal_url", weight: "required",
      explain: "Ösmarby staff sign in on sts.osmarby.se, the municipality's own name. A login page on a bare IP address has no name to trust and no certificate to check.",
      proof: "IP tool: 203.0.113.55 is a Romanian VPS with phishing reputation.",
    },
    {
      spots: ["s1"], type: "no_https", weight: "required",
      explain: "http:// with 'Not secure': anything typed travels in clear text. The real staff sign-in is never served without TLS.",
    },
    {
      spots: ["s7"], type: "form_offsite", weight: "required",
      explain: "The form sends the password to formrelay-sync.xyz, a different host from the page and nothing to do with Ösmarby.",
      proof: "View source: form action http://formrelay-sync.xyz/collect.php; URL tool shows it bounces to the real SSO afterwards.",
    },
    {
      spots: ["s8"], type: "prefilled_victim", weight: "required",
      explain: "Her address is already in the box because the link carried it (u= in the URL). The attacker knew who would open it, and the pre-fill makes the page feel familiar.",
    },
    {
      spots: ["s9"], type: "credential_request", weight: "bonus",
      explain: "The page exists to collect the password.",
    },
    {
      spots: ["s1"], type: "bad_reputation", weight: "bonus",
      explain: "Two engines already list the hosting address as serving fake staff portals.",
      proof: "IP tool: Arclight and Kestrel malicious.",
    },
    {
      spots: ["s7"], type: "new_domain", weight: "bonus",
      explain: "The collection domain was registered on 2026-12-03.",
      proof: "WHOIS formrelay-sync.xyz.",
    },
  ],
  decoys: [
    { spot: "s12", explain: "A copyright year that is a year old is common on genuine sign-in pages too, and the real staff portal still shows 2025. It proves nothing either way; where the page lives and where it posts do." },
    { spot: "s11", explain: "ext. 4100 is the real ICT Service Desk number. Attackers copy real details; they prove nothing either way." },
    { spot: "s14", explain: "The real staff sign-in uses the same wording. Kits copy the municipality's own page from a real capture; the wording proves nothing either way." },
    { spot: "s3", explain: "The real sign-in also shows a 'session expired' notice. The notice is not the tell; where the page lives and where it posts are." },
  ],
  actions: {
    required: ["block_url", "reset_credentials", "purge_mailboxes", "check_clicks"],
    wrong: ["isolate_host", "notify_partner"],
  },
  skills: ["Reading the address bar", "Plain HTTP and raw IP addresses", "Where a form really posts", "Pre-filled victim addresses", "When to reset credentials"],
  reference:
    "Credential harvesting kits on rented VPS addresses imitating council, hospital and staff portals; CISA, NSA, FBI and MS-ISAC 'Phishing Guidance: Stopping the Attack Cycle at Phase One' (Oct 2023).",
};
