# R7 notes, part A: booking-card-page

Intermediate, web, verdict malicious. Before this case, intermediate had no web case. The pattern is a hotel partner-account takeover on a travel booking platform. The criminals log in to the hotel's partner account and use the platform's genuine guest messaging. Guests get a link to a page that shows their real reservation and asks them to "confirm" the card. The platform is Tripsela, the fictional brand. Its genuine look, the tripsela.com DNS / WHOIS block and the help-centre URL are reused from how-it-works.

## Organisation (section 5 row)

| Organisation | Sector | Country | Size | Mail platform | Domain | Case |
|---|---|---|---|---|---|---|
| Wirbonia | Acoustic panel and soundproofing manufacturer | Poland | about 230 staff | Google Workspace | wirbonia.pl | booking-card-page |

- Neither Poland nor the sector appears in section 5 or in the r6 notes.
- Time zone: Poland was already in CET_COUNTRIES in timezone.ts at HEAD (commit 2860d5be), so no timezone edit was needed. Every tool is labelled "CET (UTC+1)".
- Users:
  - m.kurowiecka@wirbonia.pl (Marta Kurowiecka, Export Sales Manager, laptop WIR-NB-0142, 10.20.4.142, Edge 159). She is the reporter. Booking TS-6182-3407.
  - b.wilczarski@wirbonia.pl (Bartosz Wilczarski). He has a second booking at the same hotel, TS-6182-5519. He appears only in mail search rows and the travel record.
- Third party (data only, not in brands.ts): Hotel Lindtorp, Stockholm. It has no domain. Its phone number appears only in the travel record, from the PTS fiction series: +46 8 465 004 37.
- No org domain entry in tools.domains, as in network-message-page. No office egress IP is shown, because proxy rows carry the internal client address.

## Network allocation used

| IP / ASN | Role |
|---|---|
| 203.0.113.100, AS64770 (Selvane Hosting LLC, US) | tripsela.reserve-guestdesk.com (the page host) |
| 203.0.113.101, AS64770 | holdcheck-api.top (the card form target) |
| 192.0.2.118, AS64723 (Tripsela Travel AB, existing ASN from how-it-works) | mta-out-02.mail.tripsela.com, Tripsela's notification MTA. It is listed in the mail.tripsela.com SPF together with 192.0.2.119 |

Unused from my range: 192.0.2.111-117, 192.0.2.119 (in SPF only), 198.51.100.60-63, 203.0.113.102-103, AS64771-AS64773.

New subdomain entry: **mail.tripsela.com**.
- It has SPF ip4:192.0.2.118 ip4:192.0.2.119 -all and a DKIM key at selector ts2026 (RSA-2048 SPKI generated for this case).
- DMARC falls back to tripsela.com p=reject.
- The tripsela.com block itself is byte for byte the how-it-works block. It has no DKIM, which is why DKIM signs as d=mail.tripsela.com, relaxed-aligned with From tripsela.com.
- Any later case with Tripsela mail should reuse this entry and key, as partner-files-page did for mail.boxlane.net.

## Case note

**The story:**
- 24 November: both colleagues book Hotel Lindtorp for a Stockholm trip (14 to 17 December) through the company's Tripsela for Business account. Mail search rows e9 and e10 are the confirmations from bookings@tripsela.com.
- Tuesday 8 December, 07:52:41 CET: Tripsela's genuine notice "New message from Hotel Lindtorp about your booking TS-6182-3407" reaches her (e7, openable as m1). Six seconds later the same notice for TS-6182-5519 reaches b.wilczarski (e8).
- 08:57:49: she opens the message on www.tripsela.com (e1).
- 08:58:26: she follows the link to tripsela.reserve-guestdesk.com and loads the page plus css, logo and favicon (e2 to e5).
- 09:03:12: she opens her trip on www.tripsela.com (e6).
- 09:09: she sends the page to the service desk. The sandbox replays it at 09:21.

**Outcome (my choice): she stopped before typing anything.**
- No POST and no request to holdcheck-api.top appear in the proxy rows.
- The ticket stays neutral. It says only that she asked whether the page is in order.
- Why I chose this: the card step (bank_revoke_access) is not in the intermediate action list. A submitted card would need it, and gate G24 would fail.

**The page, as the analyst sees it:**
- The Tripsela wordmark, a teal hero band "Confirm your card to keep your reservation" and her real reservation in a table (guest, dates, room, price).
- The story line "the property could not verify the card".
- "Confirm within 24 hours, or the property may cancel".
- A card form: name prefilled, then card number, expiry and CVC. The orange Tripsela button reads "Confirm card".
- "No amount is charged now", "Card details are encrypted in transit", the genuine footer links (help.tripsela.com, www.tripsela.com legal pages) and the Tripsela company line.

**Spots:**
- Indicator spots on the artifact: s1, s9, s10, s11, s12, s13, s14, s15, s16.
- Benign spots: s2 to s8 and s17 to s22.
- Tool rows: e1 to e11 and w1 to w3.

**Visible tells (3):**
1. The address bar host. 'tripsela' is a label on reserve-guestdesk.com.
2. The 24-hour cancellation pressure.
3. The card request.

Only the first is required. It is the one loud cue L5 allows at intermediate. Urgency, threat and card request are bonus findings.

## Deciding evidence and why the artifact alone does not decide

Required indicators (4):

1. **subdomain_trick** (s1, e2; accepts lookalike_domain). Required, and the one loud cue. It is not marked as deciding: a careful reader sees it, but on its own it does not say who owns the domain.
2. **new_domain** (decides). Spots: w1, w2, s1, s12, e2 to e5.
   - WHOIS: reserve-guestdesk.com was created 2026-12-04 at NameSilo, owner redacted, ns1 to ns3.dnsowl.com.
   - Certificate: Let's Encrypt YR1, notBefore 2026-12-04 19:41Z; CT first seen 2026-12-04; intel first seen 2026-12-05.
   - holdcheck-api.top was created 2026-12-03 at Gname, with a Let's Encrypt YR2 certificate the same evening.
   - Against this, tripsela.com is from 2011: CSC, Tripsela Travel AB, its own name servers and a Sectigo OV certificate.
   - Reputation: one engine says suspicious (Vigilo, "Newly registered") on the page domain. The rest are unrated. The form domain is unrated everywhere.
3. **form_offsite** (decides, s12). The page source and the URLs tool form action show the form posting to https://holdcheck-api.top/v2/card/hold. A GET on that URL answers 405 Allow: POST.
4. **compromised_sender** (e7, e8). The mail search notice is real Tripsela mail:
   - DKIM d=mail.tripsela.com s=ts2026 passes, SPF passes for 192.0.2.118 and DMARC passes for tripsela.com.
   - It quotes the hotel's message with the link.
   - The second guest got a notice from the same hotel at the same minute.
   - The channel is genuine; the hotel's partner account is the abused part.

Why the artifact alone does not decide:
- The page is brand-correct, in Tripsela's teal and orange look.
- It shows correct reservation details, which the travel record e11 confirms.
- It is served over HTTPS with a valid certificate, and its footer links go to the real Tripsela.
- The host carries the brand name, and brands do use separate hosts for payment steps.
- Only the WHOIS and certificate prove who owns the host. Only the source or the URLs tool shows where the card data goes. Only mail search shows that the link came through the platform from the hotel's own account.
- levelRule: L1 to L5 pass. Both deciding indicators are TOOL_PROVEN types with a proof naming the tool, and the ticket names no blocked domain.

## Key summary

- Verdict: malicious.
- Required indicators: subdomain_trick, new_domain (decides), form_offsite (decides), compromised_sender.
- Bonus indicators: credential_request (accepts payment_request), urgency, threat_consequence (accepts unusual_request), prefilled_victim, user_clicked.
- Decoys:
  - s2, the wordmark;
  - s4, the named greeting;
  - s6, the correct dates;
  - s8, the correct price;
  - s18, the "encrypted" line;
  - s19, the Help Centre link (real help.tripsela.com);
  - e1, the real Tripsela message page.
- Clears:
  - e9 and e10, the genuine booking confirmations (real_infrastructure);
  - w3, the tripsela.com ownership (brand_owned_domain).
- Actions:
  - Required: block_url, check_clicks, notify_user, notify_partner (call the hotel on the number in the booking confirmation so it can secure its account), report_brand (report the page and the abused hotel account to Tripsela and the host).
  - Optional: verify_out_of_band, block_ip, purge_mailboxes, confirm_with_user, escalate_tier2.
  - Wrong: block_sender (Tripsela's notice sender or tripsela.com carries every real booking mail, and the link lives in Tripsela's chat, not in a sender we can block) and isolate_host (no file was downloaded and nothing ran).
- No scope block and no targets (intermediate).

## References

- Secureworks Counter Threat Unit, "Vidar Infostealer Steals Booking.com Credentials in Fraud Scam" (November 2023), now on the Sophos site: https://www.sophos.com/en-us/blog/vidar-infostealer-steals-booking-com-credentials-in-fraud-scam
- Akamai Security Intelligence Group, "Sophisticated Phishing Campaign Targeting Hospitality" (September 2023): https://www.akamai.com/blog/security-research/2023/sep/sophisticated-phishing-campaign-targeting-hospitality
- Perception Point research on compromised Booking.com hotel accounts (September 2023), as reported by BleepingComputer: https://www.bleepingcomputer.com/news/security/hotel-hackers-redirect-guests-to-fake-bookingcom-to-steal-cards/
- Swiss National Cyber Security Centre, weekly review 10/2024, "Fraudulent emails sent using booking.com platform": https://www.ncsc.admin.ch/ncsc/en/home/aktuell/im-fokus/2024/wochenrueckblick_10.html
- Microsoft Threat Intelligence, "Phishing campaign impersonates Booking.com, delivers a suite of credential-stealing malware" (13 March 2025; Storm-1865, and its 2023 activity against hotel guests): https://www.microsoft.com/en-us/security/blog/2025/03/13/phishing-campaign-impersonates-booking-com-delivers-a-suite-of-credential-stealing-malware/

Real brand names appear only in the key's `reference`. The artifact and every tool show Tripsela and Hotel Lindtorp only.

## Domain and name checks (2026-12-13, recorded in domain-checks-r7a.json)

| Domain | Role | Result | Method |
|---|---|---|---|
| wirbonia.pl | org | unregistered | RDAP rdap.dns.pl 404 (control google.pl 200); whois.dns.pl "No information available"; DoH NXDOMAIN at dns.google and Cloudflare; wirbonia.com RDAP 404 and NXDOMAIN; web search "Wirbonia": nothing |
| reserve-guestdesk.com | attacker | unregistered | rdap.verisign.com 404 (control google.com 200); Verisign WHOIS "No match"; DoH NXDOMAIN on both; web search: nothing |
| holdcheck-api.top | attacker | unregistered | rdap.zdnsgtld.com 404 (control google.top 200); whois.nic.top "does not exist"; DoH NXDOMAIN on both; web search: nothing |
| tripsela.com | brand recheck | unregistered | rdap.verisign.com 404; DoH NXDOMAIN |

rdap.org answered 403 from this host this round, so each registry's RDAP server was queried directly from the IANA bootstrap.

Names searched as exact strings, with no match:
- "Marta Kurowiecka", "Bartosz Wilczarski" (only similar names: Wilczyński, Wilczak);
- "Hotel Lindtorp" (only the unrelated Stockholm Hotel Lindhagen);
- "Selvane Hosting" / "Selvane Networks".

No rDNS name is given for the Selvane IPs, so no selvane domain is shown.

## Open questions

1. **Card step at intermediate.** If a later variant has the guest submit the card, the right step is bank_revoke_access (cancel the exposed card). It is not in INTERMEDIATE_ACTIONS, and call_bank_known_number is not offered on web. Please consider adding bank_revoke_access to the intermediate list. That would let an intermediate web case carry the card-submitted outcome.
2. **notify_partner wording.** The label says "their mailbox or site is compromised". Here it is the hotel's account on a booking platform. The label fits closely enough, but "account" could be added: "their mailbox, site or account".
3. **Section 7 entry.** CASE-DESIGN section 7 could record the Tripsela web look this case sets: page #EAF4F6, teal hero #0E7490, orange pill #FB923C, footer Help Centre / Privacy / Terms. It could also record the notification mail infrastructure: mail.tripsela.com, selector ts2026, mta-out-02 at 192.0.2.118, Message-IDs tsm.* / tsb.*@mail.tripsela.com.
4. **Playpack usage.** `npx tsx scripts/phish-playpack.ts <id>` takes its first argument as the output folder, not a case id. It wrote a full pack to ./booking-card-page in the repo root. I read my case from it and deleted the folder. The usage line in the brief may need updating.
