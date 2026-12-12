# Round 4, designer C notes

Country: Belgium (not Portugal, so no clash with designer B; B's notes say B was stopped).
Case: `pump-parts-quote` (NEW; email, expert, legitimate). Pattern (b) with the alert opening of pattern (a): a web proxy DLP alert fires for real (a card number posted to a newly registered domain); the message behind it is genuine and the business records explain it.
Files: `src/lib/phishing/cases/pump-parts-quote.ts`, `src/lib/phishing/keys/pump-parts-quote.ts`, one import line and one array line in each index file, `research/phishing/domain-checks-r4c.json`, this file. Nothing else touched; types.ts not changed.
Acceptance on 2026-12-12: `PHISH_GATE_STRICT=1 npx tsx scripts/validate-phishing.ts` PASS (33 cases, 33 keys, no line for this case); `npx tsx scripts/phish-gate-r3.ts` exit 0; `npx tsc --noEmit` clean; `npx vitest run src/lib/phishing` 61 passed; `npx eslint src/lib/phishing` clean.

## Organisation row (CASE-DESIGN section 5)

| Organisation | Sector | Country | Size | Mail platform | Domain | Case |
|---|---|---|---|---|---|---|
| Kortbeke Frozen Foods | Frozen vegetable processor (four processing lines) | Belgium | about 340 staff | Exchange Online (EU region) | kortbeke.be | pump-parts-quote |

Banner (one per organisation): "External email | This message comes from outside Kortbeke Frozen Foods. Check the sender before you click links or open attachments."
People (invented, Flemish, used nowhere else in the repo): s.dewaele (Maintenance Planner, cardholder), j.vanacker (Maintenance Manager, PO approver, in Cc), a.bekaert (Accounts Payable), f.claeys (Finance Controller), m.desmet (a colleague with one benign proxy row); supplier contact Ruud Kamphorst (r.kamphorst@pumvara.eu).
Third party (one-off fictional, no registry brand, no logo; a plain Outlook reply): Pumvara B.V., Venlo, the Netherlands, an industrial pump and seal supplier, until 30 November named Dornveld Technics B.V. (dornveld-technics.nl, 2010). Its Microsoft 365 tenant keeps the original name dornveldtechnics.onmicrosoft.com. Registrar, DNS and web host: Lekstroom Hosting B.V. (fictional, AS64710).

## Network allocation used (block C)

| IP | ASN | Country | Role |
|---|---|---|---|
| 198.51.100.243 | AS64710 (Lekstroom Hosting B.V., NL) | Netherlands | www of pumvara.eu and of dornveld-technics.nl (the old site answers 301 to the new one) |
| 198.51.100.244 | AS64710 | Netherlands | shop.pumvara.eu |
| 40.107.105.92 | AS8075 (Microsoft Corporation) | Netherlands | Exchange Online outbound relay of the supplier's tenant; real PTR mail-am7eur03on2092.outbound.protection.outlook.com, looked up live through 8.8.8.8 on 2026-12-12 (HELO EUR03-AM7-obe.outbound.protection.outlook.com) |

Internal (10.84.0.0/16, used in no other case): 10.84.12.57 KFF-NB-0142 (s.dewaele's notebook), 10.84.20.31 KFF-WS-0218 (m.desmet).
Only AS64710 of AS64710 to AS64714 is used. Note for the lead: my block 198.51.100.238 to .254 overlaps the round 3 block of designer E (.237 to .254); I checked that .243 and .244 appear in no case before using them. 198.51.100.240 is a platform office address and was avoided.

## Authentication row

| Case | Sending IP | Envelope | From | DKIM d= | SPF | DKIM | Aligned | DMARC policy | DMARC |
|---|---|---|---|---|---|---|---|---|---|
| pump-parts-quote | 40.107.105.92 (Exchange Online outbound) | pumvara.eu | pumvara.eu | pumvara.eu (selector1, CNAME into dornveldtechnics.onmicrosoft.com) | pass | pass | both yes | none | pass |

Stamp: Exchange Online (no authserv-id), above the AM2PEPF0001C711.mail.protection.outlook.com hop. The sending tenant's Microsoft ARC set i=1 stays in the raw source. Verify signatures is derived (DKIM pass, ARC i=1 pass). The earlier message m1 (23 November, from dornveld-technics.nl, p=quarantine, aligned pass) carries our stamp in its raw headers (D6). DKIM keys generated with node crypto; b=/bh= random; Thread-Index generated in Outlook form and checked with the gate's decoder (start 3 Dec 13:22:38 UTC, last reply 8 Dec 08:47:27 UTC).

## Case note (section 6 style)

**pump-parts-quote** (email, expert, Kortbeke Frozen Foods, Belgium, legitimate): the web proxy's DLP rule PCI-PAN-WEB (card number in a request body to a host in Newly Registered Domains, alert mode) fires at 10:14:36 for the maintenance planner. Nobody reported anything; the analyst found the message by a mail search for the host. It is the supplier's reply to her own quote request of 3 December: quote Q-26-04812, EUR 1,564.90, "pay as before with your purchasing card in our web shop", link to shop.pumvara.eu. The supplier renamed itself from Dornveld Technics to Pumvara on 1 December and registered pumvara.eu on 17 November. Everything that looks alarming is true: a three-week-old .eu domain with the registrant hidden, a 20-day-old Let's Encrypt certificate, one engine "Newly registered", the proxy category, a card number sent to it, a deadline and a payment link. What settles it is in the rows.

## What fired and what really happened

- Fired: DLP alert ALR-0412871 (record e16) on the POST of the card form (proxy row e13, 1,203-byte body, 302 to the 3-D Secure step). The rule keys on the destination's age, so the identical purchase on the old shop on 13 October (proxy row e8, same checkout path on shop.dornveld-technics.nl) raised nothing.
- Happened: an approved purchase. She asked for the quote (sent row e3), checked the supplier's old address herself at 09:52 and was sent on by a 301 (e10, e11), raised PO-2026-1187 at 09:58, her manager approved it at 10:06 (e17), she opened the quote link at 10:13 (e12), paid, approved the 3-D Secure challenge in the issuer app (e19, 10:14:52), and the shop confirmed the order (e15, mail row e7).

## Deciding evidence (why the ticket and the artifact alone do not decide)

- The ticket is the alert record only: rule, time, user, device, host, category. It says nothing about the purpose of the payment.
- The artifact is an ordinary-looking reply from a domain the reader has never seen, with a payment link; a look-alike of a renamed supplier would read exactly the same, and authentication passes for any domain owner. The verdict needs these joins:
  1. Money, on time, amount, card and merchant: DLP alert 10:14:36 (card ending 4417) = proxy POST e13; PO-2026-1187 for EUR 1,564.90 with card 4417, approved 10:06 (e17); issuer authorisation 10:14:55 for EUR 1,564.90 (e19) to acquirer merchant ID 490118273354, the same merchant account that took her October payment under the descriptor DORNVELD TECHNICS BV (e20). A collection page would not charge the card at the supplier's own merchant account.
  2. Domain ownership without a WHOIS registrant: pumvara.eu and dornveld-technics.nl share the registrar, the name servers and the web server; both DKIM selectors are CNAMEs into dornveldtechnics.onmicrosoft.com (DNS tool, w1 and w3); the old site 301s to the new (URLs tool, row e10).
  3. Process: the supplier announced the new name and domains on 23 November from its 2010 domain (m1, aligned DKIM, p=quarantine; rows e4, e5), and accounts payable verified the change by call-back to the number on file and approved it with a second approver on 24 November (vendor master e18). Bank account unchanged.

## Key

- Indicators: none (0 required, 0 bonus).
- Decoys (6): e13 (the POST with the card number), e16 (the DLP alert record), w1 (pumvara.eu WHOIS: 2026-11-17, registrant not disclosed), e12 (Newly Registered Domains category on the quote link), s1 (sender on a domain unseen before December), s8 (paid today, valid until Friday).
- Clears (3): aligned_auth on h1 (our stamp), h2 (DKIM d=pumvara.eu), h3 (the EOP hop), accept real_infrastructure; brand_owned_domain on w1, w3, s15 (old-site link), e10 (her 301 row), accept real_infrastructure; expected_by_user on e17, e19, e20, e18, e3, e4, e8, accept approved_change, known_thread, usual_pattern.
- Scope: recipients [], accounts [], hosts []; optional recipients s.dewaele@kortbeke.be and j.vanacker@kortbeke.be (the two delivered copies).
- Actions: required notify_user; verify_out_of_band optional (calling the supplier on the number on file is harmless and earns nothing; the vendor master already holds that call-back). Wrong: block_url, block_sender, purge_mailboxes, call_bank_known_number (cancels a card used for an approved order), hold_payment, escalate_finance, reset_credentials, notify_partner, report_brand, isolate_host, block_ip.
- Authentication: not decisive (authDecisive unset).
- Grade check with the grader: a full answer scores 100; "malicious" with new_domain and credentials_submitted flags plus block_url and call_bank_known_number scores 35.

## Difference from the three named sister cases

Not staff-sign-in-address (the organisation's own new identity domain, CNAME to its own IdP, password POST followed by its own Okta row), not bank-device-text (a bank SMS caused by a new phone, ITSM and MDM rows), not wallet-sign-in-notice (a brand sign-in alert matched to a device record). Here: a system alert opens it, the new domain belongs to a renamed supplier, the WHOIS hides the owner, and the proof is the sending tenant, the redirect from the old domain, the vendor master call-back and the acquirer merchant ID. It is the legitimate counterpart of the supplier-domain-change pretext in vendor email compromise (supplier-remittance-update and the stopped designer B case).

## Domains checked (domain-checks-r4c.json)

kortbeke.be (org), dornveld-technics.nl, pumvara.eu, lekstroom-dns.nl (third party): all unregistered and undelegated on 2026-12-12. Method: registry WHOIS on port 43 (whois.dns.be, whois.eu, whois.domain-registry.nl) with registered controls, RDAP rdap.sidn.nl for .nl (rdap.org has no bootstrap for .be and .eu, controls also 404), NS through 8.8.8.8 and through 1.1.1.1 (Cloudflare DNS over HTTPS, because port 53 to 1.1.1.1 timed out from this network), exact-string web searches. The Microsoft tenant names dornveldtechnics.onmicrosoft.com and kortbeke.onmicrosoft.com do not exist (AADSTS90002). Rejected before use: polderhost.nl, flowtrek.com, vortelo.com, fluxenda.com, valtrena.com (registered).

## References

- FBI IC3 PSA I-091124-PSA, "Business Email Compromise: The $55 Billion Scam" (11 September 2024): supplier changes are the common BEC pretext, which is why the proof sits in what an attacker cannot copy (vendor master call-back, sending tenant, acquirer merchant account).
- PCI DSS v4.0.1 requirement 12.5.2 (know every flow of account data), and newly registered domain categories in secure web gateways: true DLP alerts on legitimate purchases whenever a known merchant moves to a new domain.
- Microsoft 365 DKIM: selector1/selector2 CNAMEs to selector1-<domain>._domainkey.<tenant>.onmicrosoft.com (Microsoft Learn, "Use DKIM to validate outbound email sent from your custom domain").

## Open for the lead

1. `notify_user` is labelled "Tell the reporting user the result". In an alert-opened case there is no reporter; the key uses it for "tell the cardholder the alert is closed". A label such as "Tell the user the result" (or an action "Close the alert as expected business activity") would fit pattern (a) and (b) cases better. Not changed (types.ts is not mine).
2. Scope candidate hosts come from record text: an alert id of the form ALR-2026-120814 was picked up as a host ("ALR-2026") by HOST_RE in collect.ts. I renamed the alert ALR-0412871. NOT_A_HOST could also list ALR- and DLP- prefixes.
3. The IP block overlap noted above (198.51.100.238 to .254 against round 3 designer E).
