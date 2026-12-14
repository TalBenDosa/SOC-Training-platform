import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "bank-device-text",
  verdict: "legitimate",
  summary:
    "Genuine bank texts about something the user did herself without noticing. The thread is the bank's own 'OrvaneBank' thread, and the two texts of today follow the bank's usual wording: a registration code at 08:41 and a new-device notice at 08:42. They are frightening ('your previous device can no longer approve payments'), and a sender ID alone proves nothing, because anyone can send under that name. " +
    "The records settle it. IT handed her a replacement iPhone at 08:20 (RITM0027713) and moved her apps and messages to it with Quick Start; Intune enrolled HB-IPH-0091, an iPhone 16e on iOS 27.1, at 08:26 and installed the Orvane Business app at 08:31. " +
    "The bank's own audit log shows the app activated on a new iPhone with iOS 27.1 at 08:41:06 from 192.0.2.63, the company's own egress (the Wi-Fi her new phone checked in from at 08:44), the device registered at 08:42:01, and no change to payees, payments or users. " +
    "When she opened the Orvane Business app on the new phone and signed in with her user ID and PIN, the bank treated it as a new device and texted the registration code to the same phone, where iOS offered to fill it in from Messages; that is why she does not remember registering anything. Ask her whether she opened the app on the new phone at about 08:41, tell her what happened and that the bank texts are genuine; no reset, no block, no call to lock the access (that would only remove the phone she now approves payments with).",
  indicators: [],
  decoys: [
    { spot: "s8", explain: "'Your previous device can no longer approve payments' is the expected consequence of moving the app to a new phone; the old one is with IT, waiting to be wiped." },
    { spot: "s9", explain: "'If this was not you, call us immediately' is conditional. The records show it was her, on her new phone, in the office." },
    { spot: "s1", explain: "A sender ID can be forged, so 'it is the bank's thread' is not proof on its own. Here the bank's own audit log confirms both texts' events at the same minutes." },
    { spot: "s5", explain: "A registration code text looks like the start of a takeover, but this one was requested by her own app activation from the office address, and nobody asked her to read it out." },
  ],
  actions: {
    required: ["notify_user"],
    wrong: ["block_number_mdm", "report_carrier", "reset_credentials", "isolate_host", "report_junk_phone", "text_stop", "block_ip"],
  },
  clears: [
    {
      spots: ["e3", "e2", "e1"], reason: "expected_by_user", accept: ["real_infrastructure"],
      explain: "Phone handed over at 08:20 (RITM0027713), enrolled in Intune at 08:26 with the Orvane Business app at 08:31; the work notes say she set the app up herself at the IT desk at 08:40 with her own user ID and PIN, with j.brandl present; the bank logs the app activation on an iPhone with iOS 27.1 at 08:41:06 and the device registration at 08:42:01 from 192.0.2.63, the company egress (network inventory e4). The texts describe her own set-up minute by minute.",
    },
    {
      spots: ["s10", "s4", "e5"], reason: "brand_owned_domain",
      explain: "+49 69 90009 770 is the bank's business hotline in the Orvane Bank contract and printed on the corporate cards; the genuine card text of 3 December gives the same number.",
    },
    {
      spots: ["s2", "s3"], reason: "known_thread",
      explain: "Today's texts sit after the bank's genuine sign-in code of 30 November (her own sign-in from the office in the audit log) and the card text of 3 December, with the same wording and format. The thread counts here because the audit log agrees with it.",
    },
  ],
  // R7 playtest: the light intermediate scope step (accounts only).
  scope: { recipients: [], accounts: [], hosts: [] },
  skills: [
    "Correlating a frightening alert with ITSM, MDM and bank audit rows",
    "Why a sender ID alone proves nothing either way",
    "Device registration and one-time-code autofill on a new phone",
    "Closing a ticket without breaking the user's payment approvals",
  ],
  reference:
    "Device-binding notices of banking apps (PSD2 strong customer authentication: the approval device is bound to the user, and banks notify when it changes); the same texts are copied by bank-impersonation fraud, so the decision rests on the bank's audit log and the organisation's own device records (UK Finance Annual Fraud Report on impersonation scams; strong customer authentication under Commission Delegated Regulation (EU) 2018/389). Organisation and people are fictional.",
};
