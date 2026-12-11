import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "contest-vote-text",
  verdict: "malicious",
  summary:
    "A messaging-app account takeover. An unknown UK number claims to be 'Hannah from the office' and asks for a vote in a children's contest. The vote page, on kidsart-vote.com registered yesterday, " +
    "asks for a phone number, then for the 6-digit code that Chirpa (the messaging app) texts when someone tries to register that number on a new phone. " +
    "The unrequested Chirpa code d.okeke received at 13:06 is the proof: the attacker had already started registering his number on their own device and only needs the code. " +
    "With it they take over his Chirpa account and message his contacts, colleagues included, with the same lure or money requests. The staff directory has one Hannah, h.pryce, and her trust phone is a different number; the sender asks for the code twice, the second time with a deadline. Tell d.okeke never to share codes and to set the Chirpa app PIN (it is not set), and warn h.pryce that someone is using her name.",
  indicators: [
    {
      spots: ["s8", "s9"], type: "credential_request", weight: "required",
      explain: "A login code is a password for one use. Whoever types it on their own phone owns the account; no contest needs it to count a vote.",
      proof: "URL tool: /verify asks for 'the 6-digit code Chirpa sent you' and posts it to kidsart-vote.com/api/confirm, never to chirpa.net.",
    },
    {
      spots: ["s1"], type: "sender_number", weight: "required",
      explain: "An unknown mobile number that only claims to be a colleague. Check by a channel you already have (the colleague's known number or the company chat), not by replying.",
    },
    {
      spots: ["s6"], type: "new_domain", weight: "required",
      explain: "The contest site was registered the day before the text and shares its server with other fresh 'vote' domains.",
      proof: "WHOIS 2026-12-07; certificate and CT 2026-12-07; IP 203.0.113.122 hosts 9 such domains.",
    },
    {
      spots: ["s9", "s8"], type: "unusual_request", weight: "required",
      explain: "A favour from a 'colleague' that ends in forwarding a security code is the account-takeover script, not a normal request.",
    },
    {
      spots: ["s12"], type: "urgency", weight: "bonus",
      explain: "'Quick please, it expires' is true: the code does expire, which is why the attacker pushes.",
    },
    {
      spots: ["s2", "s3", "e1"], type: "impersonates_contact", accept: ["display_name_spoof"], weight: "required",
      explain: "'Hannah from the office, this is my new number': a known colleague's name on a number she has never used with him. The directory lists one Hannah, whose trust phone is +44 7700 900128, not this number. Check with her on the known number or the staff chat, never by replying.",
      proof: "Staff directory: h.pryce, mobile +44 7700 900128.",
    },
    {
      spots: ["s5"], type: "call_to_action", weight: "bonus",
      explain: "'It takes one tap' sets up the one action the whole thread leads to: open the page and trigger the code.",
    },
  ],
  decoys: [
    { spot: "e2", explain: "Chirpa on a trust phone is allowed, and a missing app PIN is not evidence of this attack. It is the reason the code alone would be enough for a takeover, which is why the guidance asks him to set it." },
    { spot: "s7", explain: "Concrete detail (number 14, the blue whale) makes the story feel real; it proves nothing." },
    { spot: "s10", explain: "Warm, friendly tone is part of the script, not a tell on its own." },
    { spot: "s4", explain: "Contests and charity votes are real things people share; the code request is what makes this an attack." },
  ],
  actions: {
    required: ["user_guidance", "warn_impersonated", "block_url", "notify_user", "check_clicks"],
    wrong: ["isolate_host", "mark_spam", "reset_credentials"],
  },
  skills: ["Messaging-app account takeover by code", "Unknown numbers claiming to be colleagues", "Reading what a one-time code is for", "WHOIS age of a landing page"],
  reference:
    "'Vote for my niece' and 'I sent you a code by mistake' messaging-app takeovers, reported for WhatsApp by many national CERTs and police services in 2023 to 2025 (for example the UK Action Fraud alert of 2023 and the Israel National Cyber Directorate warnings of 2024). The messaging brand here is fictional.",
};
