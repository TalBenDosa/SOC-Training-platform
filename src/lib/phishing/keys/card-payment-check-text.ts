import type { PhishKey } from "../types";

export const key: PhishKey = {
  id: "card-payment-check-text",
  verdict: "legitimate",
  summary:
    "A real card security check from Orvane Bank about a real payment. On the surface it is the same story as the classic bank-impersonation attack: a 'held' card payment in the bank's own thread, a reply-Y-or-N prompt, a call from the bank's number minutes later and a deadline. Attackers copy exactly this, so nothing on the phone decides it; the rows do. " +
    "The payment exists: the card portal shows an authorisation on the central travel card ending 2716 at 09:50:38 for AED 14,700.00 (EUR 3,486.40) at TILMARA BAY HOTEL DUBAI AE, held by the bank's own rules (first merchant country AE on this card, above its 90-day maximum), with customer reference BK-26-08817. That reference is a booking in our travel tool: t.brauckmann booked two rooms for the approved Dubai stand build (TR-2026-0412) at 09:50:21 from KM-NB-0148, and his proxy rows show the checkout at that second. The card is lodged in the booking tool, so a colleague's booking alerts the cardholder, who did not make it herself. " +
    "The texts are the bank's: its own Messages history in Business Online records the check text at 09:51:02 and the 10:04:12 follow-up that opens 'Following our call', and the short code 80770 and the number +49 69 90009 770 are the ones in the card agreement. The caller only read out the payment and asked for no code, and no code was sent today. " +
    "Nothing else moved: the bank audit log holds only her own sign-in of 25 November from the office egress with password and SMS code (the code text of that minute, and her proxy rows), no payee, user, trusted browser or device change, and her laptop and iPhone show ordinary activity. " +
    "Tell her it is a real check about t.brauckmann's hotel booking and that she can answer it as genuine: reply Y, or better confirm it in the Orvane Business app, before 18:00, when the hotel rate and the hold expire (calling the number on the back of the card works too). Nothing to block, cancel or reset; blocking the sender ID would silence the bank's next check, and cancelling the card or removing trusted browsers would stop every booking the company makes and fix nothing.",
  indicators: [],
  decoys: [
    { spot: "s7", explain: "'We have held a card payment' is how the bank and an imitation both open. Here the card portal holds an authorisation at 09:50:38, 24 seconds before the text, for exactly this amount and merchant. In a forged text the portal would show nothing at that minute." },
    { spot: "s8", explain: "A large amount at a hotel abroad looks like card fraud, and the bank's own rules thought so too (first payment in AE on this card, above the 90-day maximum). The booking record shows t.brauckmann booking two rooms for the approved Dubai stand build on the central travel card at 09:50:21." },
    { spot: "s10", explain: "A reply-Y-or-N prompt is copied by attackers (FTC Data Spotlight, June 2023). Here the short code 80770 is the one in the card agreement and the bank's Messages history records the check. Even so, the advice to the user is to answer in the bank's app or on the number on the card, which works whether a text is real or not." },
    { spot: "s11", explain: "Caller ID can be forged, so a call showing the bank's number proves nothing by itself, and the bank's customer portal does not list calls. What settles it is the rest: the payment is real (card portal and booking record), the bank's Messages history holds both texts of today including the 10:04 follow-up 'Following our call', and the caller only read out merchant and amount and asked for no code." },
    { spot: "s15", explain: "A deadline is pressure, the classic lever. This one matches the records: the booking tool holds the prepaid rate until 18:00, and a held authorisation that nobody confirms is declined." },
    { spot: "e9", explain: "Someone other than the cardholder set off a payment on her card. That is how a lodged travel card works: travellers book in the travel tool and the central card pays. This POST is t.brauckmann checking out BK-26-08817, 17 seconds before the authorisation." },
    { spot: "e11", explain: "She opened the bank's site 91 seconds after the call ended, which can look like a click on a link in the text. The text carries no link; this is a typed visit (no referer) to the card security page on the bank's own public domain orvanebank.de, the same domain her November sign-in used." },
  ],
  actions: {
    required: [{ action: "approve_bank_check", alt: ["confirm_payment_bank"] }, "notify_user", { action: "call_bank_known_number", optional: true }, { action: "user_guidance", optional: true }],
    wrong: ["block_number_mdm", "report_carrier", "report_junk_phone", "text_stop", "bank_revoke_access", "bank_cancel_card", "reset_credentials", "isolate_host", "escalate_finance", "hold_payment"],
  },
  clears: [
    {
      spots: ["e16", "e17"], reason: "approved_change", accept: ["expected_by_user", "usual_pattern"],
      explain: "The card portal shows the held authorisation at 09:50:38: AED 14,700.00 (EUR 3,486.40), TILMARA BAY HOTEL DUBAI AE, customer reference BK-26-08817. The booking record ties that reference to t.brauckmann's hotel booking of 09:50:21 for trip TR-2026-0412, approved on 2 December by the Head of Projects, paid with the lodged central travel card ending 2716.",
    },
    {
      spots: ["e18", "e21"], reason: "brand_owned_domain", accept: ["sender_portal_confirms", "real_infrastructure", "known_thread"],
      explain: "The bank's own Messages history in Business Online records the 09:51:02 check text and the 10:04:12 follow-up after the call, both to her mobile under sender ID OrvaneBank. The card agreement lists the short code 80770 and +49 69 90009 770 as the bank's card security channels. A forged sender ID leaves no row in the bank's history.",
    },
    {
      spots: ["e19", "e20", "e23", "e22"], reason: "usual_pattern", accept: ["real_infrastructure"],
      explain: "The bank audit log holds only her own sign-in of 25 November with password and SMS code from 192.0.2.86, the office egress (network inventory), and an export of card transactions. No payee, user, trusted browser or device change: payees last changed on 14 October, users on 30 June, her trusted browsers 0. Her iPhone is compliant with no new profile and checked in from the office Wi-Fi.",
    },
    {
      spots: ["s2", "s4", "e3"], reason: "known_thread", accept: ["usual_pattern"],
      explain: "The earlier texts are matched by records: the 25 November code was sent at 11:40:05 and used at 11:40:29 by her own laptop (proxy POST to /login/otp, audit sign-in at 11:40:30), and the 3 December alert matches the card portal's RHEINRAIL ONLINE authorisation of EUR 412.90 at 19:21:52 (booking BK-26-08702). Today's texts sit in a thread whose history checks out.",
    },
  ],
  scope: { recipients: [], accounts: [], hosts: [] },
  keyTerms: ["Card authorisation", "Reply Y / reply STOP"],
  skills: [
    "Matching a bank's card security check to the card authorisation it describes (time, amount, merchant, reference)",
    "Using the bank's own message history to tell a real text from a forged sender ID",
    "Reading a bank audit log for changes nobody expected",
    "Lodged travel cards: why a colleague's booking alerts the cardholder",
    "Why urgency, a reply prompt and a call from the bank's number are not a verdict",
  ],
  reference:
    "Card issuers send real-time card security texts that name the amount, the merchant and the last card digits and ask for a YES or NO reply (bank help pages such as Sunflower Bank's fraud text alerts; AIB asks for 1 or 9), sometimes followed by a call from the card security team, and Nationwide's help page tells customers to confirm in the app or call the number on the card. " +
    "Fraudsters copy exactly this format: the FTC Data Spotlight 'IYKYK: The top text scams of 2022' (8 June 2023) describes texts that ask the recipient to reply yes or no to verify a large purchase, followed by a call from a fake fraud department, and the BBB warns against replying to unsolicited YES/NO texts. Because the surface is identical, the bank's own records decide. Organisation, bank, hotel and people are fictional.",
};
