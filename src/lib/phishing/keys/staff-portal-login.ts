import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "staff-portal-login",
  verdict: "malicious",
  summary:
    "A credential harvesting page that copies the Ösmarby staff sign-in: the dark blue logo, 'Staff Portal' and the ICT Service Desk extension. It is served over plain HTTP from a bare IP address on a rented Romanian VPS, the home-care nurse's address is already " +
    "filled in from the tracked link, and the form posts the password to formrelay-sync.xyz, a domain registered five days ago, which then bounces the victim to the real " +
    "staff sign-in on sts.osmarby.se so the attempt looks like a typo. The gateway log shows a POST from WS-HC-033 to that domain at 09:15:07, a minute after she opened the page: her password must be treated as stolen.",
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
      spots: ["s7", "e8"], type: "form_offsite", weight: "required",
      explain: "The form sends the password to formrelay-sync.xyz, a different host from the page and nothing to do with Ösmarby, and the gateway log shows her browser did send it: a POST from WS-HC-033 to that host at 09:15:07.",
      proof: "View source: form action http://formrelay-sync.xyz/collect.php; gateway log 09:15:07 POST collect.php, 61-byte body, 302 to sts.osmarby.se.",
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
      spots: ["s7", "e8", "w1"], type: "new_domain", weight: "bonus",
      explain: "The collection domain was registered on 2026-12-03.",
      proof: "WHOIS formrelay-sync.xyz.",
    },
    {
      spots: ["e1", "e2", "e4", "e5", "w3"], type: "freemail_sender", accept: ["brand_inconsistency"], weight: "bonus",
      explain: "The rota link reached the staff from schema.planering@orbimail.io, a personal mailbox at a free provider, while the Scheduling Office's own rota mail comes from schema@osmarby.se on the municipality's own Exchange server (e3).",
      proof: "Mail search: the four delivery rows of 8 Dec against the 7 Dec rota mail; Domain lookup orbimail.io: Orbimail GmbH, category Free webmail.",
    },
  ],
  decoys: [
    { spot: "s12", explain: "A copyright year that is a year old is common on genuine sign-in pages too, and the real staff portal still shows 2025. It proves nothing either way; where the page lives and where it posts do." },
    { spot: "s11", explain: "ext. 4100 is the real ICT Service Desk number. Attackers copy real details; they prove nothing either way." },
    { spot: "s14", explain: "The real staff sign-in uses the same wording. Kits copy the municipality's own page from a real capture; the wording proves nothing either way." },
    { spot: "s3", explain: "The real sign-in also shows a 'session expired' notice. The notice is not the tell; where the page lives and where it posts are." },
  ],
  actions: {
    required: ["block_url", "reset_credentials", "purge_mailboxes", "check_clicks", { action: "confirm_with_user", optional: true }, { action: "escalate_tier2", optional: true }],
    wrong: ["close_tune_detection", "isolate_host", "notify_partner"],
  },
  skills: ["Reading the address bar", "Plain HTTP and raw IP addresses", "Where a form really posts", "Pre-filled victim addresses", "When to reset credentials"],
  reference:
    "Credential harvesting kits on rented VPS addresses imitating council, hospital and staff portals; CISA, NSA, FBI and MS-ISAC 'Phishing Guidance: Stopping the Attack Cycle at Phase One' (Oct 2023).",
};
