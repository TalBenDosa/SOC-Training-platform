### Round 6, designer B: card-payment-check-text (2026-12-13)

Expert legitimate SMS twin of corporate-card-alert-text. Same surface (a "held" card payment in the genuine OrvaneBank thread, a call from the bank's card security number minutes later, a deadline), opposite verdict; only the bank's and the company's records decide.

#### Organisation row (CASE-DESIGN section 5)

| Organisation | Sector | Country | Size | Mail platform | Domain | Case |
|---|---|---|---|---|---|---|
| Kornhaupt Messebau | Exhibition stand builder (trade fair stands, events abroad) | Germany | about 210 staff | Exchange Online (Germany region) | kornhaupt-messebau.de | card-payment-check-text |

People (initial plus surname only, used in this case only): s.oberdiek (Travel and Card Coordinator, reporter, laptop KM-NB-0112, iPhone KM-IPH-0057), t.brauckmann (Project Lead, traveller, laptop KM-NB-0148), l.kaya (second traveller), m.hollweg (Head of Projects, approver), r.lindemeyer (Head of Finance, second Business Online user).

#### Network allocation used

| IP | ASN | Role |
|---|---|---|
| 192.0.2.86 | AS64602 Ammerwald Glasfaser GmbH, DE (existing ASN and provider, from bank-device-text) | Kornhaupt Messebau office egress (NAT, Wi-Fi KM-Office, VPN full tunnel) |
| 198.51.100.114 | AS64547 Orvane Bank AG (existing) | orvanebank.de A record, block copied byte for byte from corporate-card-alert-text |

No new ASN was needed (AS64755 to AS64759 stay free). An existing German access provider was reused for the egress rather than inventing a new provider name.

Phone numbers: +49 69 90009 770 only (Frankfurt drama block, the bank's card security number in the other Orvane cases). Her mobile appears only as "mobile ending 8812". The bank's reply short code 80770 is a 5-digit SMS short code, not an E.164 number (the same treatment as Telvio's 4411); an exact-string search found no service using it.

#### Case note (section 6 style)

**card-payment-check-text** (SMS, expert, Kornhaupt Messebau, Germany, legitimate): the OrvaneBank thread holds a genuine sign-in code of Wed 25 Nov 11:40 and a genuine card payment alert of Thu 3 Dec 19:22 (EUR 412.90, RHEINRAIL ONLINE, central travel card ending 2716), then Today 09:51 "We have held a card payment of EUR 3,486.40 at TILMARA BAY HOTEL DUBAI AE ... Was this you? Reply Y or N to 80770. Our card security team may also call you from +49 69 90009 770. We will never ask you for a code, your PIN or your password." and Today 10:04 "Following our call: ... stays on hold until you confirm it ... Unconfirmed payments are declined at 18:00 today." The ticket says she did not make the payment, a man called at 09:55 from the bank's number, read out the payment and asked whether she recognised it, and she hung up; her question is whether to answer Y, N or nothing. The payment is t.brauckmann's prepaid hotel booking (two rooms, 12 to 19 January 2027) for an approved stand build at a Dubai trade fair, made in the company travel booking tool, where the central travel card she holds is lodged. Decoys: the held-payment line, the amount and foreign merchant, the reply-Y/N line, the call line with the bank's number, the 18:00 deadline (artifact); the traveller's checkout POST on her card and her own typed visit to the bank's card security page after the call (tool rows). Clears: card portal plus booking record (approved_change), bank contact history plus card agreement (brand_owned_domain), bank audit log, user administration, MDM and network inventory (usual_pattern), the earlier texts matched to records (known_thread). Actions: notify_user; optional call_bank_known_number and user_guidance; wrong block_number_mdm, report_carrier, report_junk_phone, text_stop, bank_revoke_access, reset_credentials, isolate_host, escalate_finance, hold_payment. Empty scope. Benign twin of corporate-card-alert-text.

#### Deciding evidence (why the ticket and the artifact alone do not decide)

The artifact and the ticket match the malicious twin point for point (held payment, bank thread, bank number calling, user did not make the payment). What differs sits only in rows:
- Card portal (e16): an authorisation at 09:50:38 for AED 14,700.00 (EUR 3,486.40) at TILMARA BAY HOTEL DUBAI AE, MCC 7011, customer reference BK-26-08817, held by the bank's rules R12 (first merchant country AE on the card) and R31 (above the 90-day maximum), 24 seconds before the text. In the malicious twin the portal shows no authorisation that day.
- Booking record (e17) and proxy (e8 to e10): t.brauckmann searched Dubai hotels at 09:46:55 and checked out BK-26-08817 at 09:50:21 from KM-NB-0148, paid with the lodged central travel card ending 2716, for trip TR-2026-0412 approved on 2 December; rate held until 18:00 (the deadline in the 10:04 text).
- Bank contact history (e18): the 09:51:02 check SMS, the outbound call from card security on +49 69 90009 770 at 09:55:41 (answered 09:55:49, ended 09:56:55, agent note "Merchant and amount read out, cardholder will check and call back") and the 10:04:12 follow-up. A forged caller ID leaves no row in the bank's own history. No code was sent today.
- Bank audit log and user administration (e19, e20): only her own sign-in of 25 November (password + SMS code, 192.0.2.86, matching the 11:40 code text and her proxy rows e1 to e5); payees last changed 14 October, users 30 June, her trusted browsers 0. In the malicious twin: a sign-in from a hosting address with a reused trusted-browser token and a new payee.
- EDR (e12 to e15) and Intune (e22): ordinary starts of Chrome, Teams and Excel; the iPhone is compliant with no new profile.

#### Design decisions

- Reply route: an iPhone cannot reply to an alphanumeric sender ID (gate G6), so the bank's check names a reply short code, 80770, which the card agreement record lists beside the app. The user never replied (contact history: 0 replies), so the thread holds no message from her.
- Why the cardholder did not make the payment: a lodged central travel card is charged by every traveller's booking, and the issuer's card security texts the cardholder. This keeps the ticket line "She did not make the payment" true and identical to the twin, without the brief vouching for anything.
- Record wording: the bank's records say "card security check" and "rule hits", not the word fraud (gate G2 fails it in business records). Check reference 26-118274 and agent 0417 are written without a letter prefix so the scope list does not offer them as hosts (collect.ts HOST_RE).
- call_bank_known_number is optional: calling the number on the card is the safe way for her to confirm, and the SOC may do it with her, but notify_user already carries the advice (confirm in the Orvane Business app or on the card number before 18:00). user_guidance is optional (she already acted as trained).
- bank_revoke_access is wrong: it would cancel the card every company booking runs on and fail t.brauckmann's booking. block_number_mdm on OrvaneBank or the card security number would silence the bank's next real check. escalate_finance and hold_payment treat a real booking as a fraud attempt.

#### References

- FTC Data Spotlight, "IYKYK: The top text scams of 2022" (8 June 2023): texts that ask to reply "yes or no" to verify a large transaction, then a call from a (fake) fraud department: https://www.ftc.gov/news-events/data-visualizations/data-spotlight/2023/06/iykyk-top-text-scams-2022
- BBB scam alert on fake bank texts asking for a YES or NO reply (do not reply to unsolicited texts; replying marks the number as active): https://www.bbb.org/article/scams/27713-bbb-scam-alert-die%20beantwortung-dieser-falschen-bank-sms-k%C3%B6nnte-sie-tausende%20kosten
- Nationwide Building Society, "Fraud alert messages" (app alerts with 'Yes, it was me' / 'No, it wasn't me', text alerts, automated calls; "We'll never ask for your account number or PIN in a fraud alert message"): https://nationwide.co.uk/help/fraud-and-security/fraud-alert-messages
- Sunflower Bank, free fraud text alerts (amount, last four card digits and merchant; reply YES or NO): https://www.sunflowerbank.com/about-us/resources/free-fraud-text-alerts/ (page returned 403 to the fetch; content from the search result)
- AIB fraud text alerts (reply 1 if the transaction was yours, 9 if not): https://aib.ie/text-alerts (page returned 403 to the fetch; content from the search result)
- State Employees' Credit Union, irregular card activity alerts ("SECU will not ask for personal information such as online credentials, account numbers, or card numbers"): https://www.ncsecu.org/Home/Irregular-Card-Activity-Alerts.html

#### Domain and name checks (research/phishing/domain-checks-r6b.json, 2026-12-13)

Unregistered (rdap.denic.de 404 with control denic.de 200; NXDOMAIN on Google and Cloudflare DNS over HTTPS): kornhaupt-messebau.de (org), kornhaupt.de (org alternative, not used); brand recheck orvanebank.de. Exact-string web searches: "Kornhaupt" and "Kornhaupt Messebau" (no organisation or person; nearest unrelated surnames Kornhuber, Kornhaeusel and the firm kohlhaas messebau), "Tilmara" hotel (none; nearest Hotel Tilmar in Rimini, unrelated), "Rheinrail" (no operator or company; already used in corporate-card-alert-text), short code "80770" (no service found). Rejected: "Saffra Creek" as the hotel name (too close to a real Dubai Creek hotel name). The travel tool, intranet and ERP are subdomains of the organisation domain; no other domain is new.

#### Open questions for the lead

- The reply short code 80770 is invented and has no fiction range (Germany publishes none for short codes). If you prefer, the 09:51 text can drop the short code and say "Was this you? Answer Y or N in the Orvane Business app", at the cost of a weaker reply-Y/N decoy.
- CASE-DESIGN section 3 could gain a decoy row: "A card security check with a reply prompt and a call from the bank's number, about a real held authorisation (the bank's contact history records the call)", used in card-payment-check-text.
- Section 7: Orvane Bank now also uses the reply short code 80770 for card security checks; if another case shows an Orvane check, it should use the same code and wording.
- Ammerwald Glasfaser GmbH (AS64602) now serves two organisations (Hollerbusch Backstuben and Kornhaupt Messebau) on different addresses; that is realistic for an access provider, but say if you want each organisation on its own provider.
- No safety filter blocked anything in this run.
