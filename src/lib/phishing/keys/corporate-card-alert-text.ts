import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "corporate-card-alert-text",
  verdict: "malicious",
  summary:
    "Bank-impersonation fraud using a forged sender ID, set up by an infostealer. Texts sent under the alphanumeric ID 'OrvaneBank' land in the same thread as the bank's real messages, so the thread itself looks trustworthy, and a call that shows the bank's real number feels like proof. Neither is: on the phone this thread looks exactly like a genuine card security check, and only the records decide. " +
    "The 10:02 text is the attacker's: a card payment 'on hold' and a fraud team that will call within five minutes. The card portal shows no authorisation on her card today, so the payment it describes does not exist, and the bank's own Messages history holds the two 3 December texts but no 10:02 text. " +
    "What the attacker really wanted sits in the bank's records. The audit log has a sign-in today at 09:58 from 203.0.113.140, a Bulgarian hosting address, with her password and the 'trusted browser' token tb-5c21e8 that her laptop received on 3 December, so no sign-in code was texted; then TRADEWAVE LTD was added as a payee at 10:04:51 and an approval request went to her Orvane Business app, where notifications are off. The 10:07 call was meant to make her open the app and approve that request 'to cancel the held payment'. She hung up, the request expired at 10:19:58 and the payment draft is blocked, but the attacker still holds a working password and browser token. " +
    "Her laptop's proxy rows show her working in the ERP at that time and no request to the bank, and every office and VPN client leaves through 192.0.2.96. Her laptop also shows how the attacker got them: on Saturday 5 December she downloaded Bauplan-Viewer-2.4.zip from bauplanviewer-pro.com (registered on 30 November), BPViewer.exe started from her Downloads folder, read Chrome's Local State, saved logins and cookies within seven seconds, and POSTed 1.28 MB to 198.51.100.57/upload (an infostealer: it takes the browser's saved passwords and its session cookies, the trusted-browser token among them). Defender XDR raised an alert that Saturday evening and it is still New and unassigned. " +
    "Call the bank on the number on the card to delete the pending payee and remove her trusted browsers, isolate her laptop after preserving evidence, block the stealer hash, reset her password and every password and session Chrome had stored, escalate to finance leadership, and fix the gap that left a credential-theft alert untouched for three days. " +
    "Proven or inferred: the stealer's read of Chrome's Cookies and Login Data files and its upload are proven by the endpoint rows; that the token used at 09:58 came from that upload is inferred, because no record carries the token value or the cookie name. The inference rests on the same trusted-browser id issued to her laptop on 3 December, reused from an address she never used, three days after the theft, with her browser version, and it is strong enough to act on.",
  indicators: [
    {
      spots: ["e13", "e14", "e15", "e16", "e17", "e20", "e25", "e27"], type: "payload_ran", accept: ["data_accessed"], weight: "required", decides: true, followUp: true,
      explain: "A program from her Downloads folder read Chrome's Local State (the key that decrypts saved data), the saved logins and the cookie store within seven seconds, then sent 1.28 MB out. That is how a stealer takes both the password and the trusted-browser token the bank accepted on 8 December.",
      proof: "Endpoint (IB-NB-0217, 5 Dec 17:41:39 to 17:42:09): explorer.exe extracts BPViewer.exe from the downloaded zip; BPViewer.exe started by explorer.exe; SensitiveFileRead on Local State, Login Data and Network\\Cookies; ConnectionSuccess to 198.51.100.57:443. Proxy (e25): POST https://198.51.100.57/upload, 1,284,906 bytes sent, one second later. Defender XDR raised 'Possible theft of passwords and other sensitive web browser information' on IB-NB-0217 at 17:43 that Saturday; it is still New and unassigned.",
    },
    {
      spots: ["e24", "e23", "e26", "e28"], type: "user_clicked", weight: "bonus",
      explain: "Where the stealer came from: on Saturday afternoon she looked for a plan viewer and downloaded Bauplan-Viewer-2.4.zip from bauplanviewer-pro.com, a domain registered on 30 November. Fake software download sites are a common way infostealers reach a laptop.",
      proof: "Proxy (e22 to e24): the download page and the zip from dl.bauplanviewer-pro.com; Endpoint (e26) chrome.exe creates the zip; DeviceFileEvents (e28) FileOriginUrl and FileOriginReferrerUrl name the same site; Domain lookup: registered 2026-11-30, privacy-masked.",
    },
    {
      spots: ["s16", "s14", "s5", "s6", "s7", "s1", "e19", "e21"], type: "spoofed_sender_id", weight: "required",
      explain: "An alphanumeric sender ID like 'OrvaneBank' is just a text label the sending service accepts; the phone threads every message with that label together. The 10:02 text describes a card payment that never reached the card: the card portal has no authorisation on card 4417 today, the bank's Messages history has no text at 10:02, and the bank audit log drafts the TRADEWAVE payment only at 10:05:02, three minutes after the text called it 'on hold'. The call that followed showed the bank's real number: caller ID can be forged. In Germany, carriers must suppress a German number on calls that arrive from foreign networks (Bundesnetzagentur, since 1 December 2022; German mobile numbers roaming abroad excepted), so a German landline number on screen points to a domestic route that did not screen it. It still proves nothing about who called.",
      proof: "Card portal (e19): 2026-12-08 00:00 to 10:20, no authorisation requests on card 4417. Bank Messages history (e21): the two 3 December texts and the 10:04:52 app request, no 10:02 text. Bank audit log (e5): payee added 10:04:51, payment drafted 10:05:02.",
    },
    {
      spots: ["e5", "e4"], type: "account_misused", accept: ["odd_timing"], weight: "required", decides: true, followUp: true,
      explain: "Today's sign-in comes from 203.0.113.140, a hosting address in Bulgaria, in Chrome 159 where her own laptop runs Chrome 158. Every office and VPN client leaves through 192.0.2.96, and her laptop's proxy rows show no request to the bank at 09:58. It reused the trusted-browser token issued to her laptop on 3 December, so no sign-in code was sent. That session added the payee TRADEWAVE LTD and sent the approval request the caller wanted her to accept.",
      proof: "Bank audit log (e5) against the network inventory (e6) and the proxy rows (e7, e11); the user administration (e4) shows the pending payee and the expired approval request.",
    },
    {
      // Wave O (R9 newcomer): the card's own record contradicts the payment the text describes.
      spots: ["e19"], type: "claim_contradicted", weight: "bonus",
      explain: "The text says a EUR 2,480.00 payment to TRADEWAVE LTD from the corporate card ending 4417 was put on hold. The card portal is the record that would hold it, and it shows no authorisation request on that card since 3 December, and none on 8 December up to 10:20. There was no such card payment: the text invents one so that the 'fraud team' call that follows sounds expected.",
      proof: "Records: Orvane commercial card portal, card ending 4417: 2026-12-03 RHEINRAIL FRANKFURT EUR 318.40 (her own trip), 2026-12-04 to 2026-12-07 no authorisation requests, 2026-12-08 00:00 to 10:20 no authorisation requests.",
    },
    {
      spots: ["s7", "s5"], type: "unusual_request", weight: "bonus",
      explain: "A card payment cannot be cancelled by a call that the bank announces in a text; the real event behind the story is a payee waiting for approval in the bank's app. The 'fraud team' call is there to walk her into approving it.",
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
    { spot: "s15", explain: "The sender name of the genuine 3 December alert: the same label the bank always uses, on a text the card portal and the bank's message log both confirm." },
    { spot: "s13", explain: "The warning never to share the code is the bank's genuine wording in the genuine 3 December text." },
    { spot: "e22", explain: "Opening a download site is not yet harm; what matters is the zip she took from it and what ran afterwards (e24 to e17)." },
    { spot: "e18", explain: "Chrome starting on her laptop on the morning of 8 December is her normal start of day; the stolen token was already gone on 5 December." },
    { spot: "e7", explain: "Her own ERP work at 09:46 from IB-NB-0217. It is the alibi, not the attack: at 09:58 the bank sign-in came from another address while her laptop sent nothing to the bank." },
  ],
  actions: {
    required: ["call_bank_known_number", "bank_revoke_access", { action: "reset_credentials", targets: ["c.lehner"] }, "rotate_browser_secrets", { action: "isolate_host", targets: ["IB-NB-0217"] }, "escalate_finance", "block_hash", { action: "preserve_evidence", targets: ["IB-NB-0217"] }, "fix_alert_gap", { action: "block_url", targets: ["bauplanviewer-pro.com"], wrongTargets: ["orvanebank.de"] }, { action: "confirm_with_user", optional: true }, { action: "escalate_tier2", optional: true }],
    wrong: ["close_tune_detection", "report_junk_phone", "block_number_mdm", "bank_cancel_card", "approve_bank_check", "confirm_payment_bank", "genuine_go_ahead"],
  },
  // R7 playtest (tier3): what comes first at expert.
  firstStep: {
    actions: ["bank_revoke_access", "call_bank_known_number"],
    explain: "Money is at risk right now: the attacker holds a trusted-browser session at the bank and a payee waits in her profile. Call the bank on its known number to remove the trusted browsers and stop the payee first; the laptop, the browser passwords and the alert gap come next, in that order.",
  },
  scope: { recipients: [], accounts: ["c.lehner"], hosts: ["IB-NB-0217"] },
  keyTerms: ["Sender ID (a name instead of a number)", "Chrome profile files"],
  skills: ["Sender ID and caller ID spoofing", "Reading what a one-time code is really for", "Using the genuine thread as evidence", "Out-of-band verification with a bank", "Tracing an infostealer to its download and its upload", "Closing the gap behind an unhandled alert"],
  reference:
    "Bank impersonation and one-time-code theft through spoofed sender IDs and caller IDs, as described in UK Finance Annual Fraud Reports (impersonation scams) and in the UK SMS SenderID Protection Registry run by the Mobile Ecosystem Forum; FBI IC3 reporting on account-takeover fraud by callers posing as bank fraud departments.",
};
