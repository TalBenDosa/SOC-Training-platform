import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "contest-vote-text",
  verdict: "malicious",
  summary:
    "A messaging-app account takeover. An unknown UK number claims to be 'Hannah from the office' with a new number and asks for a vote in a children's contest. Nothing in the texts asks for a code, so the thread reads like a favour. " +
    "The page decides it. Run in the sandbox, the 'Vote' button opens 'Log in with Chirpa to vote' and asks for a phone number; the site's own server answers the number with {\"status\":\"sent\",\"app\":\"chirpa\",\"method\":\"sms\",\"length\":6,\"next\":\"verify\"}, and the next screen asks for 'the 6-digit code Chirpa sent you', posted to kidsart-vote.com. " +
    "That is the takeover in the middle: the server starts a Chirpa registration of the visitor's number on the attacker's phone, Chirpa texts the visitor the code, and the page collects it. Whoever types that code owns the account and then writes to his contacts, colleagues included, with the same lure or money requests. No contest needs your messaging-app login code to count a vote. " +
    "The staff directory has one Hannah, h.pryce, whose trust phone is another number and who is active in the staff chat, so she can be asked there in a minute. kidsart-vote.com was registered the day before. " +
    "Tell d.okeke not to open the page or enter any code and to set the Chirpa app PIN (it is not set), block the site, warn h.pryce that someone uses her name, and look for other staff who reached the site.",
  indicators: [
    {
      spots: ["s6"], type: "aitm_proxy", accept: ["credential_request"], weight: "required", decides: true,
      explain: "The vote page is a relay for Chirpa's own login: it takes the phone number, its server triggers a real Chirpa code to that number, and the next screen asks the visitor to type that code into kidsart-vote.com. A one-time login code is a password for one use; the server in the middle keeps the account. The texts never mention a code, so only running the page shows it.",
      proof: "URLs tool (sandbox): POST /api/vote with the test number answered {\"status\":\"sent\",\"app\":\"chirpa\",\"method\":\"sms\",\"length\":6,\"next\":\"verify\"}; /verify asks 'Enter the 6-digit code Chirpa sent you' and posts to https://kidsart-vote.com/api/confirm.",
    },
    {
      spots: ["s2", "s3", "e1", "s1"], type: "impersonates_contact", accept: ["display_name_spoof"], weight: "required",
      explain: "'Hannah from the office, this is my new number': a colleague's name on a number she has never used with him. The directory lists one Hannah, h.pryce, whose trust phone is +44 7700 900128 and who is active in the staff chat. Check with her there or on the known number, never by replying to the new one.",
      proof: "Records: staff directory, h.pryce, mobile +44 7700 900128, Google Chat active.",
    },
    {
      spots: ["s1"], type: "sender_number", weight: "required",
      explain: "An unknown mobile number that only claims to be a colleague. A real colleague with a new phone is common, which is why the number alone does not decide; it is the reason to check by a channel you already have.",
    },
    {
      spots: ["s6", "w1"], type: "new_domain", weight: "bonus",
      explain: "The contest site was registered the day before the text and shares its server with other 'vote' domains from the same month. New on its own proves little; here it fits what the page does.",
      proof: "Domain lookup / WHOIS kidsart-vote.com 2026-12-07; certificate and CT 2026-12-07; IP lookup 203.0.113.122 hosts 9 'vote' and 'contest' domains.",
    },
    {
      spots: ["s12"], type: "urgency", weight: "bonus",
      explain: "'Quick please, voting closes at 6' keeps him from stopping to check. The real hurry is the Chirpa code, which expires in minutes.",
    },
    {
      spots: ["s5"], type: "call_to_action", weight: "bonus",
      explain: "'It takes one tap' sets up the one action the thread leads to: open the page and type the number that triggers the code.",
    },
    {
      spots: ["s8"], type: "unusual_request", accept: ["credential_request"], weight: "bonus",
      explain: "'Confirm you're a real person first' prepares him for the login step, so the Chirpa box on a contest site does not surprise him.",
    },
    {
      spots: ["s13"], type: "user_replied", weight: "bonus",
      explain: "d.okeke answered the new number ('Sure, which one is she?'). He gave nothing away, but the sender now knows the number is read by a person who trusts the name Hannah, which is why he gets the warning too.",
    },
  ],
  decoys: [
    { spot: "e2", explain: "Chirpa on a trust phone is allowed, and a missing app PIN is not evidence of this attack. It is why the code alone would be enough for a takeover, which is why the guidance asks him to set it." },
    { spot: "s7", explain: "Concrete detail (number 14, the blue whale) makes the story feel real; it proves nothing either way." },
    { spot: "s10", explain: "Warm, friendly tone is part of the script, not a tell on its own." },
    { spot: "s4", explain: "Contests and charity votes are real things people share; what the page asks for is what makes this an attack." },
    { spot: "s9", explain: "'One vote per person' is what real voting pages say too; it only explains the login step away." },
  ],
  actions: {
    required: ["user_guidance", "warn_impersonated", "block_url", "notify_user", "check_clicks", { action: "confirm_with_user", optional: true }, { action: "escalate_tier2", optional: true }],
    wrong: ["close_tune_detection", "isolate_host", "text_stop", "reset_credentials"],
  },
  skills: ["Messaging-app account takeover by code", "Unknown numbers claiming to be colleagues", "Running a landing page to see what it asks for", "What a one-time code is for"],
  reference:
    "'Vote for my niece' and similar messaging-app takeovers, reported for WhatsApp by many national CERTs and police services in 2023 to 2025 (for example the UK Action Fraud alert of 2023 and the Israel National Cyber Directorate warnings of 2024): a fake vote page asks for the phone number and then for the registration code the app sends. The messaging brand here is fictional.",
};
