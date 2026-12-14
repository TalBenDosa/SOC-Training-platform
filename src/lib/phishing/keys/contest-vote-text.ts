import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "contest-vote-text",
  verdict: "malicious",
  summary:
    "A messaging-app account takeover that travels through real people. The text really comes from a colleague: +44 7700 900128 is Hannah Pryce's trust phone in the staff directory, and she writes in her own voice, asking for a vote for a friend's daughter. Nothing in the thread is false from her side, which is why reading it decides nothing. " +
    "The page decides it. Run in the sandbox, the 'Vote' button opens 'Log in with Chirpa to vote' and asks for a phone number; the site's own server answers the number with {\"status\":\"sent\",\"app\":\"chirpa\",\"method\":\"sms\",\"length\":6,\"next\":\"verify\"}, and the next screen asks for 'the 6-digit code Chirpa sent you', posted to kidsart-vote.com. " +
    "A real 'Log in with Chirpa' sends the visitor to login.chirpa.net and never shows the site a phone number or a code (Chirpa's help centre). Here the server registers Chirpa with the visitor's number on another phone, Chirpa texts the visitor the registration code, and the page collects it: whoever types it hands over the account. kidsart-vote.com was registered the day before. " +
    "Hannah's own call to the service desk settles who sent the texts and what happened to her: she sent them herself from her trust phone, she typed the code Chirpa texted her, and twenty minutes later Chirpa logged her out because her number was registered on another phone. The texts are genuine; her Chirpa account is the one that was taken over, and that is how these votes spread, from one real contact to the next. " +
    "Tell d.okeke not to vote or enter any code and to set the Chirpa two-step PIN (Chirpa is a personal app with no managed settings on his phone), block the site, call Hannah so she recovers her Chirpa account and warns her contacts, and look for other staff who reached the site.",
  indicators: [
    {
      spots: ["s6", "e4"], type: "aitm_proxy", accept: ["credential_request"], weight: "required", decides: true,
      explain: "The vote page is a relay for Chirpa's own registration: it takes the phone number, its server triggers a real Chirpa code to that number, and the next screen asks the visitor to type that code into kidsart-vote.com. Chirpa's help centre says a real 'Log in with Chirpa' goes to login.chirpa.net and that a registration code belongs in the Chirpa app only. The texts cannot show this; only running the page does.",
      proof: "URLs tool (sandbox): POST /api/vote with the test number answered {\"status\":\"sent\",\"app\":\"chirpa\",\"method\":\"sms\",\"length\":6,\"next\":\"verify\"}; /verify asks 'Enter the 6-digit code Chirpa sent you' and posts to https://kidsart-vote.com/api/confirm; no request goes to chirpa.net. Records: Chirpa help centre, Log in with Chirpa on other sites.",
    },
    {
      spots: ["s6", "w1"], type: "new_domain", weight: "bonus",
      explain: "The contest site was registered the day before the text and shares its server with other 'vote' domains from the same month. New on its own proves little; here it fits what the page does.",
      proof: "Domain lookup / WHOIS kidsart-vote.com 2026-12-07; certificate and CT 2026-12-07; IP lookup 203.0.113.122 hosts 9 'vote' and 'contest' domains.",
    },
    {
      spots: ["s8"], type: "unusual_request", accept: ["credential_request"], weight: "bonus",
      explain: "'It asks you to log in with Chirpa first' prepares the reader for the code step. Real voting sites do use a social login, which is why it reads as normal; only the sandbox shows the login is not Chirpa's.",
    },
    {
      spots: ["s11", "e5"], type: "user_replied", accept: ["account_misused"], weight: "bonus",
      explain: "'I've voted already': Hannah did what the page asked. Her call to the service desk confirms it: she typed the code Chirpa texted her, and at 13:20 Chirpa logged her out because her number was registered on another phone. Her Chirpa account is in someone else's hands.",
      proof: "Records: INC-7714, call from Hannah Pryce at 13:31 (typed the Chirpa code; logged out at 13:20, number registered on another phone).",
    },
  ],
  decoys: [
    { spot: "s2", explain: "It really is Hannah: the number is her trust phone in the directory. A genuine sender does not make a link safe; she is passing on what she was sent." },
    { spot: "s3", explain: "An apology for an unexpected text is ordinary politeness between colleagues." },
    { spot: "s4", explain: "Contests and charity votes are real things people share; what the page asks for is what makes this an attack." },
    { spot: "s5", explain: "Asking for a quick favour is normal between colleagues and proves nothing either way." },
    { spot: "s7", explain: "Concrete detail (number 14, the blue whale) makes the story feel real; it proves nothing either way." },
    { spot: "s10", explain: "Warm, friendly tone is how Hannah writes; it is not a tell." },
    { spot: "s12", explain: "A closing time is real for real contests. It is not pressure from the sender, who believes the contest is real." },
    { spot: "s13", explain: "Answering a colleague you know is normal; he gave nothing away by replying." },
    { spot: "e2", explain: "Chirpa as a personal app on a trust phone is allowed by policy, and having no managed settings for it is not evidence of this attack. It does mean nobody but David can turn on the two-step PIN, which is why the guidance asks him to." },
  ],
  clears: [
    {
      spots: ["s1", "e1"], reason: "brand_owned_domain",
      explain: "The number belongs to the claimed sender: the staff directory lists +44 7700 900128 as h.pryce's trust phone, and she is active in the staff chat. The sender is genuine; the page she forwards is not.",
    },
  ],
  actions: {
    required: ["user_guidance", "contact_actor_user", "block_url", "notify_user", "check_clicks", { action: "reset_outside_account", optional: true }, { action: "confirm_with_user", optional: true }, { action: "escalate_tier2", optional: true }],
    wrong: ["close_tune_detection", "isolate_host", "text_stop", "reset_credentials", "block_number_mdm", "report_carrier"],
  },
  skills: ["Messaging-app account takeover by code", "A genuine sender does not make a link safe", "Running a landing page to see what it asks for", "What a one-time registration code is for"],
  reference:
    "'Vote for my niece' and similar messaging-app takeovers, reported for WhatsApp by many national CERTs and police services in 2023 to 2025 (for example the UK Action Fraud alert of 2023 and the Israel National Cyber Directorate warnings of 2024): a fake vote page asks for the phone number and then for the registration code the app sends, and each victim's contacts receive the same request from someone they know. The messaging brand here is fictional.",
};
