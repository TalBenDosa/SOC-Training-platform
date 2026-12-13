# Round 8, designer A: line-transfer-text (2026-12-13)

Case: `line-transfer-text` (SMS, intermediate, malicious). Fills the gap left after contest-vote-text moved to beginner and delivery-update-thread to advanced: intermediate had no malicious SMS case.

Files: `src/lib/phishing/cases/line-transfer-text.ts`, `src/lib/phishing/keys/line-transfer-text.ts`, one import and one array entry in each `index.ts`, `research/phishing/domain-checks-r8a.json`. types.ts, brands.ts and timezone.ts unchanged by me (Luxembourg is already in CET_COUNTRIES; the timezone.ts change in the tree is another designer's).

## Organisation row (CASE-DESIGN section 5)

| Organisation | Sector | Country | Size | Mail platform | Domain | Case |
|---|---|---|---|---|---|---|
| Kelsbour Fund Services | Fund administration (fund accounting and transfer agency) | Luxembourg | about 210 staff | Exchange Online (EU region) (no mail in this case) | kelsbour.lu | line-transfer-text |

People (first-initial.surname, used in this case only): a.feltgen (Anouk Feltgen, Treasury Officer, reporter, phone KFS-MOB-0147, line ending 47), y.brosius (Yann Brosius, second line holder, phone KFS-MOB-0112, line ending 12), l.olinger (Lis Olinger, fleet administrator in Telvio Business, laptop KFS-NB-0031). Repo grep: none of the names, the domain or the host names is used elsewhere.

Work lines: Telvio Business contract. Telvio keeps its look from mobile-plan-text exactly: texts from short code 4411 that start "Telvio:", links to telvio.eu only, telvio.eu WHOIS and certificate copied field for field. New Telvio facts introduced here (consistent with the earlier case): the business fleet portal "Telvio Business" on business.telvio.eu, customer service short number 1244, the line account PIN, the port-out and SIM change lock per line.

Phone numbers: one "+" number only, the sender +33 6 39 98 41 27, in the French ARCEP block reserved for audiovisual works (06 39 98 xx xx; the gate's FICTION list carries the French blocks). Luxembourg has no published fiction range, so the Luxembourg lines appear only as "ending 47" and "ending 12". A French mobile number texting a Luxembourg worker is ordinary (cross-border commuters), and smishing from foreign mobile numbers is the common case. 4411 and 1244 are short numbers, not E.164.

## Network allocation used

| Item | Value | Role |
|---|---|---|
| 203.0.113.34 | AS64790 Tormaline Cloud Inc., US | A record of telvio-esim.com (cloud hosting, as Unit 42 found for the Smishing Triad pages) |

Unused from the block: 192.0.2.10 to 192.0.2.20, 203.0.113.30 to .33 and .35 to .39, AS64791 and AS64792. No office IP appears (the proxy rows carry no client IP). Telvio's own data (198.51.100.41, AS64525 Telvio Nederland B.V.) is the existing brand data. Name servers ns1/ns2.alidns.com are a real DNS service shown as data (Unit 42: AliDNS is the most common name server provider of the campaign); "Tormaline Cloud" searched, no company of that name.

User agents: both phones Android Chrome 159 with the reduced string ("Android 10; K"), date-correct for 2 and 8 December (Chrome 159 stable from 1 December by the gate's cadence); l.olinger Edge 159 on Windows. No attacker browser appears in any row (G53 not touched).

## Case note (section 6 style)

**line-transfer-text** (SMS, intermediate, Kelsbour Fund Services, Luxembourg, malicious): at 07:52 a text from an ordinary French mobile number, written with Telvio's own "Telvio:" prefix and the right last digits of the treasury officer's work line, says her number is being moved to a new eSIM (request TR-58214) and gives until 10:00 to cancel at telvio-esim.com/b/7Q2KDX. Because the sender is not 4411 it opens its own thread. The page asks for the mobile number (filled in), the Telvio account number and the 6-digit account PIN, the secrets a new operator or a shop uses to confirm a number transfer or a SIM change; after the post it shows "keep your phone switched on and do not restart it for the next 2 hours". Her phone opened it at 07:58 and posted 164 bytes at 07:59; she reported at 08:24 without saying so. A second line holder opened his own copy (number ending 12) at 08:11 and posted nothing. The fleet administrator's export of the line record shows nothing pending, the lock off, and an IT note that the line receives the bank's SMS codes for treasury payment approvals. Pattern: SIM swap and port-out preparation by smishing.

## Deciding evidence (why the ticket and the artifact alone do not decide)

The ticket repeats the user's question and states the contract; it names no domain, pastes no URL and does not say she typed anything. The artifact carries the carrier's real prefix, the right digits and the real customer service number, and the domain reads like a plausible carrier microsite for eSIM. On the artifact a careful reader sees two tells (a mobile number instead of 4411, a hyphenated name that is not telvio.eu); a hurried one sees a carrier notice. What decides it:
- Domain lookup w1: telvio-esim.com registered 2026-12-07 at Dominet (HK) Limited, owner redacted, AliDNS name servers; Let's Encrypt YR2 certificate notBefore 2026-12-07 06:41 UTC, CT first seen 2026-12-07; four engines unrated, one "Newly registered". Against w2: telvio.eu since 2006, Telvio Nederland B.V., own name servers, Sectigo OV certificate.
- Records e14: Telvio Business line ending 47: no number transfer request in 90 days, no SIM or eSIM change since 2024-05-13, no open order; e13: Telvio help, a real transfer request is texted from 4411 at once.
- Supporting: e15 (every genuine Telvio text to the line came from 4411 and linked to telvio.eu), the URLs tool (the form asks for the account number and PIN), proxy e5 (the 164-byte POST).

## Key summary

- Verdict: malicious.
- Required (4): sender_number (s1, s2, e13); lookalike_domain (s7 and the proxy rows of the domain, the one loud artifact cue allowed at intermediate); new_domain (w1, s7, proxy rows; decides; WHOIS, certificate, CT); unusual_request (e14 only; decides; the carrier's line record).
- Bonus: unusual_request on s4 (cancel by link is not the process), urgency s5, threat_consequence s6, credential_request s7 (URLs tool), credentials_submitted e5, user_clicked e3 and e7.
- Decoys (3): s3 (the last digits are right), s8 (1244 is Telvio's real service number), e11 (the fleet administrator signing in to export the records for this ticket).
- Clears (bonus): w2 (telvio.eu belongs to the carrier, keep it unblocked); e15, e1, e2 (the genuine 4411 texts and her visit to telvio.eu on 2 December).
- Actions required: block_url, check_clicks, warn_recipients, contact_actor_user, reset_credentials (here: the line's Telvio account PIN, changed by the fleet administrator, with the port-out and SIM change lock turned on), report_brand (Telvio's fraud team: the page and the sender number). Optional: notify_user, verify_out_of_band (Telvio on 1244), report_carrier, block_number_mdm, report_junk_phone, block_ip, user_guidance, confirm_with_user, escalate_tier2. Wrong: isolate_host and reimage_device (nothing ran on the phone; the target is the number at the carrier), text_stop (a reply confirms the number is live), bank_cancel_card (no card data was asked or typed).
- Scope (light, accounts only, G46): a.feltgen@kelsbour.lu. y.brosius opened and posted nothing; l.olinger is the administrator. Candidates offered: all three.

## References (checked 2026-12-13)

- FBI IC3 PSA I-020822-PSA, "Criminals Increasing SIM Swap Schemes to Steal Millions of Dollars from US Public", 8 February 2022: https://www.ic3.gov/PSA/2022/PSA220208 (1,611 complaints and over USD 68 million adjusted losses in 2021; social engineering, insider threat and phishing; then password resets through SMS).
- FCC 23-95, Report and Order and Further Notice, "Protecting Consumers from SIM-Swap and Port-Out Fraud", WC Docket No. 21-341, adopted 15 November 2023, released 16 November 2023, 88 FR 85794 (8 December 2023): https://docs.fcc.gov/public/attachments/FCC-23-95A1.pdf and https://www.govinfo.gov/content/pkg/FR-2023-12-08/html/2023-26338.htm (immediate notice of SIM change and port-out requests; a free option to lock the account against SIM changes, paragraph 26, and port-outs, paragraph 46).
- ENISA, "Countering SIM-Swapping", 6 December 2021: https://www.enisa.europa.eu/publications/countering-sim-swapping ; PDF https://www.enisa.europa.eu/sites/default/files/publications/ENISA_REPORT-Countering_SIM_Swapping.pdf (the swap hands the attacker SMS one-time passwords, for example for online banking; app-based 2FA does not carry that risk).
- Palo Alto Networks Unit 42, "The Smishing Deluge: China-Based Campaign Flooding Global Text Messages", 23 October 2025: https://unit42.paloaltonetworks.com/global-smishing-campaign/ (194,345 FQDNs on 136,933 root domains since January 2024; 68.06% of root domains at Dominet (HK) Limited; AliDNS and Cloudflare name servers; hosting mostly on US cloud services; 29.19% of domains active two days or less; hyphenated brand-plus-word names). The report does not name carrier lures; it is cited for the kit infrastructure only. Secondary coverage: https://thehackernews.com/2025/10/smishing-triad-linked-to-194000.html

The key names no real carrier or brand. Unit 42, FBI, FCC and ENISA appear in the reference line only.

## Domain and name checks (research/phishing/domain-checks-r8a.json, 2026-12-13)

- kelsbour.lu (org): .lu has no RDAP service in the IANA bootstrap, so the registry WHOIS whois.dns.lu was used: "% No such domain" (control google.lu answered ACTIVE); NXDOMAIN on dns.google and cloudflare-dns.com (control google.com Status 0); exact-string search "Kelsbour": nothing (only unrelated place names).
- telvio-esim.com (attacker): RDAP rdap.verisign.com HTTP 404 (control google.com 200); NXDOMAIN on both resolvers; exact-string search: nothing (only unrelated eSIM providers).
- telvio.eu is in domain-checks.json already (brand). Also checked and not used: telvio-linecheck.com, telvio-portcancel.com, telvio-esimcancel.com (all RDAP 404); lanvecta.com (registered, so "Lanvecta" was dropped as the provider name).
- Names: "Tormaline Cloud" and the three people searched, no match.

## Gate output

`npx tsx scripts/validate-phishing.ts` and `PHISH_GATE_STRICT=1 npx tsx scripts/validate-phishing.ts`: PASS, 44 cases, 44 keys, no line for line-transfer-text. `npx tsc --noEmit` clean. `npx vitest run src/lib/phishing src/app/api/phishing`: 233 of 233 passed. During the first runs the strict gate failed only on meeting-app-download (another designer's G12 checks, since recorded); the gate also caught in my case a narrating "never changed" (G16), proxy rows of the attacker domain missing from the domain indicators (G14) and escalate_finance, which is not offered at intermediate (G24); the spot density test asked for more neutral message spots (now 12 spots, 6 indicator spots). All fixed.

## Open questions for the lead

1. Action gap: no action says "have the carrier lock the line" (port-out and SIM change lock, reject a pending transfer, change the account PIN). The key uses reset_credentials (its label is "password and sessions") and explains the PIN and lock in the debrief. A new action such as `carrier_lock_line` ("Have the fleet administrator or carrier change the line PIN and lock port-out and SIM changes") would fit this case and any future SIM swap case. Not added: types.ts is shared.
2. Telvio in Luxembourg: the brand so far is Telvio Nederland B.V. on telvio.eu. This case treats Telvio as a Benelux carrier with the same short code 4411 and the same domain; no Luxembourg legal entity is named. If you prefer, the organisation can move to a Dutch city, but the Netherlands is already used twice.
3. The fleet portal lists the service texts Telvio sent to the line (e15). Carrier portals that show notification history exist, but it is a choice; the alternative is a second screenshot of the 4411 thread attached to the ticket.
4. Proxy categories: the attacker host is "Uncategorized" in the proxy while the domain tool says "Newly registered domain" (different vendors classify on different schedules). Change if the set prefers one vocabulary.
5. Nothing happened at Telvio by 08:37 (no request after her post). That keeps the line record clean as the deciding proof and makes the response preventive (lock now). A follow-up variant at advanced could show the port-out request arriving after the post.
6. No safety filter blocked anything; nothing was dropped.
