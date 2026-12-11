import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "corporate-card-alert-text",
  verdict: "malicious",
  summary:
    "Bank-impersonation fraud using a forged sender ID. Texts sent under the alphanumeric ID 'OrvaneBank' land in the same thread as the bank's real messages, so the thread itself looks trustworthy. " +
    "The 10:02 and 10:06 texts are the attacker's: a card payment 'on hold' and a 'fraud officer' who will ask for a 'cancellation code'. The 10:05 text is genuine and gives the game away: " +
    "the code is to approve a new payee in Business Online, which means someone already signed in to c.lehner's Business Online account and is adding a payee for a transfer. " +
    "A card payment cannot be cancelled with an online-banking payee code, and the bank's own texts say staff never ask for codes. The caller ID will show the bank's real number because caller ID is forged too. " +
    "The bank portal confirms it: c.lehner's Business Online user signed in at 09:58 today from 203.0.113.140, not from the company egress 192.0.2.96, and TRADEWAVE LTD was added as a payee at 10:04. " +
    "Call the bank on the number on the card to stop the payee and lock the account, reset her online-banking credentials, search the logs for how the login was stolen (her laptop deserves an endpoint check), and review payments since 3 December.",
  indicators: [
    {
      spots: ["s1", "s10"], type: "spoofed_sender_id", weight: "required",
      explain: "An alphanumeric sender ID like 'OrvaneBank' is just a text label the sending service accepts; the phone threads every message with that label together. The phone number in the 10:06 text is the bank's real number because caller ID can be set by the caller.",
      proof: "Thread history: the bank's genuine texts (3 Dec, 10:05) never refer to a fraud team calling; the 10:02 and 10:06 texts contradict them.",
    },
    {
      spots: ["s11"], type: "credential_request", weight: "required",
      explain: "Asking for the code is the whole point. A one-time code is a signature: whoever reads it out approves what it was issued for.",
    },
    {
      spots: ["s8", "s5", "e4"], type: "unusual_request", weight: "required",
      explain: "The genuine code says what it really does: approve a new payee in Business Online. A 'cancellation code' for a card payment does not exist. The attacker already holds the Business Online login and needs only this code.",
      proof: "Correlation: the 10:05 text (genuine wording, same format as the 3 Dec code) against the 10:06 request.",
    },
    {
      spots: ["s7"], type: "urgency", weight: "bonus",
      explain: "'Within 5 minutes' keeps the victim waiting for the call instead of calling the bank on a known number.",
    },
    {
      spots: ["s6"], type: "threat_consequence", weight: "bonus",
      explain: "A held payment of EUR 2,480 creates fear of a loss, which the call then 'fixes'.",
    },
  ],
  decoys: [
    { spot: "s2", explain: "The 3 December card payment is a genuine past transaction alert; it is not part of this attempt." },
    { spot: "s3", explain: "+49 69 90009 770 is the bank's real number, printed on the card. Calling it yourself is the right move; only an incoming call showing it cannot be trusted." },
    { spot: "s4", explain: "The 3 December sign-in code is genuine and was used by c.lehner herself (she says so, and the proxy shows her sign-in at 14:15 from her laptop); a code message alone is not a lure." },
    { spot: "e1", explain: "Her own sign-in to the real bank portal on 3 December from IB-NB-0217, matching what she told us. It is the genuine use of the 14:15 code, not the attacker." },
    { spot: "s9", explain: "The warning never to share the code is the bank's genuine wording." },
  ],
  actions: {
    required: ["call_bank_known_number", { action: "reset_credentials", targets: ["c.lehner"] }, "check_clicks"],
    wrong: ["mark_spam", "block_number_mdm"],
  },
  scope: { recipients: [], accounts: ["c.lehner"], hosts: [] },
  skills: ["Sender ID and caller ID spoofing", "Reading what a one-time code is really for", "Using the genuine thread as evidence", "Out-of-band verification with a bank"],
  reference:
    "Bank impersonation and one-time-code theft through spoofed sender IDs and caller IDs, as described in UK Finance Annual Fraud Reports (impersonation scams) and in the UK SMS SenderID Protection Registry run by the Mobile Ecosystem Forum; FBI IC3 reporting on account-takeover fraud by callers posing as bank fraud departments.",
};
