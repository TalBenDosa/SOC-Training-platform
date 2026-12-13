import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "corporate-card-alert-text",
  verdict: "malicious",
  summary:
    "Bank-impersonation fraud using a forged sender ID. Texts sent under the alphanumeric ID 'OrvaneBank' land in the same thread as the bank's real messages, so the thread itself looks trustworthy. " +
    "The 10:02 text is the attacker's: a card payment 'on hold' and a fraud team that will call within five minutes. The card portal shows no authorisation on her card today, so the payment it describes does not exist. The 10:05 text is genuine and gives the game away: " +
    "the code is to approve a new payee in Business Online, which means someone already signed in to c.lehner's Business Online account and is adding a payee for a transfer. " +
    "The 10:07 call from the bank's number is the next step: a caller who 'cancels' the held payment and asks for the code the bank just sent, which approves the payee. Caller ID is forged as easily as a sender ID, and a card payment cannot be cancelled with an online-banking payee code. " +
    "The raw rows show how. The bank's audit log has a sign-in today at 09:58 from 203.0.113.140, a Bulgarian hosting address, with her password and the 'trusted browser' token tb-5c21e8 that her laptop received on 3 December, so no sign-in code was texted; then TRADEWAVE LTD was added as a payee at 10:04 and the approval code went out at 10:05. " +
    "Her laptop's proxy rows show her working in the ERP at that time and no request to the bank, and every office and VPN client leaves through 192.0.2.96. Someone else holds her password and the browser token, and her laptop shows how: on 5 December BPViewer.exe started from her Downloads folder, read Chrome's Local State, saved logins and cookies within seven seconds, and connected out to 198.51.100.57 (an info-stealer pattern: it takes the browser's saved passwords and its session cookies, the trusted-browser token among them). " +
    "Call the bank on the number on the card to reject the payee and lock the access, isolate her laptop, reset her online-banking password and revoke the trusted browsers, and escalate to finance leadership: a payee was added to the company's business account, so payments since 3 December need a review by people who can stop them.",
  indicators: [
    {
      spots: ["e13", "e14", "e15", "e16", "e17", "e20"], type: "payload_ran", accept: ["data_accessed"], weight: "required", decides: true, followUp: true,
      explain: "A program from her Downloads folder read Chrome's Local State (the key that decrypts saved data), the saved logins and the cookie store within seven seconds, then connected out. That is how a stealer takes both the password and the trusted-browser token the bank accepted on 8 December.",
      proof: "Endpoint (IB-NB-0217, 5 Dec 17:41:56 to 17:42:09): BPViewer.exe started by explorer.exe; SensitiveFileRead on Local State, Login Data and Network\\Cookies; ConnectionSuccess to 198.51.100.57:443 (IP lookup: hosting in Moldova). Defender XDR raised 'Possible theft of passwords and other sensitive web browser information' on IB-NB-0217 at 17:43 that Saturday; it is still New and unassigned, so nobody has acted on it.",
    },
    {
      spots: ["s1", "s14", "e19", "e21"], type: "spoofed_sender_id", weight: "required",
      explain: "An alphanumeric sender ID like 'OrvaneBank' is just a text label the sending service accepts; the phone threads every message with that label together. The 10:02 text describes a card payment that never reached the card: the card portal has no authorisation on card 4417 today, and the bank audit log drafts the TRADEWAVE payment only at 10:05:02, three minutes after the text called it 'on hold'. The call that followed showed the bank's real number: caller ID can be forged. In Germany, carriers must suppress a German number on calls that arrive from foreign networks (Bundesnetzagentur, since 1 December 2022; German mobile numbers roaming abroad excepted), so a German landline number on screen points to a domestic route that did not screen it. It still proves nothing about who called.",
      proof: "Card portal (e19): 2026-12-08 00:00 to 10:20, no authorisation requests on card 4417. Bank audit log (e5): payee added 10:04:51, payment drafted 10:05:02. The bank's contact history (e21) holds the two 3 December texts and the 10:04:58 payee code, but no 10:02 text and no outbound call: the 10:02 text and the 10:07 call did not come from the bank.",
    },
    {
      spots: ["s8", "s5", "e5", "s7"], type: "unusual_request", weight: "required",
      explain: "The genuine code says what it really does: approve a new payee in Business Online. A 'cancellation code' for a card payment does not exist. The attacker already holds the Business Online login and needs only this code.",
      proof: "Correlation: the 10:05 text (genuine wording, same format as the 3 Dec code) against the 10:02 'card payment' story; the bank audit log adds the payee at 10:04:51 from 203.0.113.140.",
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
    { spot: "s2", explain: "The 3 December card payment is a genuine past transaction alert: the card portal shows the RHEINRAIL authorisation, posted and matched to her expense claim for the Frankfurt trip. It is not part of this attempt." },
    { spot: "s3", explain: "+49 69 90009 770 is the bank's real number, printed on the card. Calling it yourself is the right move; only an incoming call showing it cannot be trusted." },
    { spot: "s4", explain: "The 3 December sign-in code is genuine and was used by c.lehner herself: the proxy shows her laptop posting the code at 14:15:31 and the bank audit log has the sign-in with password and SMS code from the office address a second later. A code message alone is not a lure." },
    { spot: "e1", explain: "Her own sign-in to the real bank portal on 3 December from IB-NB-0217, matching the bank audit log. It is the genuine use of the 14:15 code, not the attacker." },
    { spot: "s9", explain: "The warning never to share the code is the bank's genuine wording." },
    { spot: "e18", explain: "Chrome starting on her laptop on the morning of 8 December is her normal start of day; the stolen token was already gone on 5 December." },
    { spot: "e7", explain: "Her own ERP work at 09:46 from IB-NB-0217. It is the alibi, not the attack: at 09:58 the bank sign-in came from another address while her laptop sent nothing to the bank." },
  ],
  actions: {
    required: ["call_bank_known_number", "bank_revoke_access", { action: "reset_credentials", targets: ["c.lehner"] }, { action: "isolate_host", targets: ["IB-NB-0217"] }, "escalate_finance", "block_hash", { action: "preserve_evidence", targets: ["IB-NB-0217"] }, { action: "confirm_with_user", optional: true }, { action: "escalate_tier2", optional: true }],
    wrong: ["report_junk_phone", "block_number_mdm"],
  },
  scope: { recipients: [], accounts: ["c.lehner"], hosts: ["IB-NB-0217"] },
  skills: ["Sender ID and caller ID spoofing", "Reading what a one-time code is really for", "Using the genuine thread as evidence", "Out-of-band verification with a bank"],
  reference:
    "Bank impersonation and one-time-code theft through spoofed sender IDs and caller IDs, as described in UK Finance Annual Fraud Reports (impersonation scams) and in the UK SMS SenderID Protection Registry run by the Mobile Ecosystem Forum; FBI IC3 reporting on account-takeover fraud by callers posing as bank fraud departments.",
};
