import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "corporate-card-alert-text",
  verdict: "malicious",
  summary:
    "Bank-impersonation fraud using a forged sender ID. Texts sent under the alphanumeric ID 'OrvaneBank' land in the same thread as the bank's real messages, so the thread itself looks trustworthy. " +
    "The 10:02 and 10:06 texts are the attacker's: a card payment 'on hold' and a 'fraud officer' who will ask for a 'cancellation code'. The 10:05 text is genuine and gives the game away: " +
    "the code is to approve a new payee in Business Online, which means someone already signed in to c.lehner's Business Online account and is adding a payee for a transfer. " +
    "A card payment cannot be cancelled with an online-banking payee code, and the bank's own texts say staff never ask for codes. The caller ID will show the bank's real number because caller ID is forged too. " +
    "The raw rows show how. The bank's audit log has a sign-in today at 09:58 from 203.0.113.140, a Bulgarian hosting address, with her password and the 'trusted browser' token tb-5c21e8 that her laptop received on 3 December, so no sign-in code was texted; then TRADEWAVE LTD was added as a payee at 10:04 and the approval code went out at 10:05. " +
    "Her laptop's proxy rows show her working in the ERP at that time and no request to the bank, and every office and VPN client leaves through 192.0.2.96. Someone else holds her password and the browser token, and her laptop shows how: on 5 December BPViewer.exe started from her Downloads folder, read Chrome's Local State, saved logins and cookies within seven seconds, and connected out to 198.51.100.57 (an info-stealer pattern: it takes the browser's saved passwords and its session cookies, the trusted-browser token among them). " +
    "Call the bank on the number on the card to reject the payee and lock the access, isolate her laptop, reset her online-banking password and revoke the trusted browsers, and escalate to finance leadership: a payee was added to the company's business account, so payments since 3 December need a review by people who can stop them.",
  indicators: [
    {
      spots: ["e13", "e14", "e15", "e16", "e17"], type: "payload_ran", weight: "required", decides: true, followUp: true,
      explain: "A program from her Downloads folder read Chrome's Local State (the key that decrypts saved data), the saved logins and the cookie store within seven seconds, then connected out. That is how a stealer takes both the password and the trusted-browser token the bank accepted on 8 December.",
      proof: "Endpoint (IB-NB-0217, 5 Dec 17:41:56 to 17:42:09): BPViewer.exe started by explorer.exe; SensitiveFileRead on Local State, Login Data and Network\\Cookies; ConnectionSuccess to 198.51.100.57:443 (IP lookup: hosting in Moldova).",
    },
    {
      spots: ["s1", "s10"], type: "spoofed_sender_id", weight: "required",
      explain: "An alphanumeric sender ID like 'OrvaneBank' is just a text label the sending service accepts; the phone threads every message with that label together. The phone number in the 10:06 text is the bank's real number, and the call showed it too: caller ID can be forged. In Germany, carriers must suppress a German number on calls that arrive from foreign networks (Bundesnetzagentur, since 1 December 2022; German mobile numbers roaming abroad excepted), so a German landline number on screen points to a domestic route that did not screen it. It still proves nothing about who called.",
      proof: "Thread history: the bank's genuine texts (3 Dec, 10:05) never refer to a fraud team calling; the 10:02 and 10:06 texts contradict them.",
    },
    {
      spots: ["s11"], type: "credential_request", weight: "required",
      explain: "Asking for the code is the whole point. A one-time code is a signature: whoever reads it out approves what it was issued for.",
    },
    {
      spots: ["s8", "s5", "e5"], type: "unusual_request", weight: "required",
      explain: "The genuine code says what it really does: approve a new payee in Business Online. A 'cancellation code' for a card payment does not exist. The attacker already holds the Business Online login and needs only this code.",
      proof: "Correlation: the 10:05 text (genuine wording, same format as the 3 Dec code) against the 10:06 request; the bank audit log adds the payee at 10:04:51 from 203.0.113.140.",
    },
    {
      spots: ["e5", "e4"], type: "account_misused", accept: ["odd_timing"], weight: "required", decides: true, followUp: true,
      explain: "Today's sign-in comes from 203.0.113.140, a hosting address in Bulgaria, while every office and VPN client leaves through 192.0.2.96 and her laptop's proxy rows show no request to the bank at 09:58. It reused the trusted-browser token issued to her laptop on 3 December, so no sign-in code was sent.",
      proof: "Bank audit log (e5) against the network inventory (e6) and the proxy rows (e7); the user administration (e4) shows the payee that session created, TRADEWAVE LTD, waiting for her SMS approval.",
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
    { spot: "e18", explain: "Chrome starting on her laptop on the morning of 8 December is her normal start of day; the stolen token was already gone on 5 December." },
    { spot: "e7", explain: "Her own ERP work at 09:46 from IB-NB-0217. It is the alibi, not the attack: at 09:58 the bank sign-in came from another address while her laptop sent nothing to the bank." },
  ],
  actions: {
    required: ["call_bank_known_number", { action: "reset_credentials", targets: ["c.lehner"] }, { action: "isolate_host", targets: ["IB-NB-0217"] }, "escalate_finance"],
    wrong: ["report_junk_phone", "block_number_mdm"],
  },
  scope: { recipients: [], accounts: ["c.lehner"], hosts: ["IB-NB-0217"] },
  skills: ["Sender ID and caller ID spoofing", "Reading what a one-time code is really for", "Using the genuine thread as evidence", "Out-of-band verification with a bank"],
  reference:
    "Bank impersonation and one-time-code theft through spoofed sender IDs and caller IDs, as described in UK Finance Annual Fraud Reports (impersonation scams) and in the UK SMS SenderID Protection Registry run by the Mobile Ecosystem Forum; FBI IC3 reporting on account-takeover fraud by callers posing as bank fraud departments.",
};
