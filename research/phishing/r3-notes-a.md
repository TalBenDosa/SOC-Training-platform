# Round 3, designer A: notes for the lead (2026-12-11)

Cases: emergency-contacts-check (NEW, beginner, email, legitimate), social-page-notice (rework, beginner, email, malicious), ergonomic-chair-sale (rework, intermediate, email, spam).
Acceptance on 2026-12-11: `PHISH_GATE_STRICT=1 npx tsx scripts/validate-phishing.ts` has no line for any of the three (the remaining FAILs belong to other designers' cases), `npx tsc --noEmit` clean, `npx vitest run src/lib/phishing` 41 passed, `npx eslint src/lib/phishing` clean.

## Organisation row (CASE-DESIGN section 5)

| Organisation | Sector | Country | Size | Mail platform | Domain | Case |
|---|---|---|---|---|---|---|
| Ardveigh Housing Association | Social housing provider | United Kingdom | about 380 staff | Google Workspace | ardveigh-housing.org.uk | emergency-contacts-check |

No external banner (the case's mail is internal; Gmail adds none). Vescarta Hotels and Kessring Ingenieure are kept for the two reworks.

## Network allocations used (block A)

| IP | ASN | Country | Role |
|---|---|---|---|
| 192.0.2.200 | AS64653 (Pagerelle Inc., US) | United States | A record of pagerellesites.com (free site builder, fictional) |
| 192.0.2.201 | AS64650 (Calderbank Cloud Ltd, GB) | United Kingdom | people.ardveigh-housing.org.uk (the association's HR portal) |
| 192.0.2.202 | AS64650 (Calderbank Cloud Ltd, GB) | United Kingdom | www of ardveigh-housing.org.uk |
| 203.0.113.161 | AS64651 (Ribalta Hosting Lda, PT) | Portugal | cp7.ribaltahost.pt, the supplier's shared cPanel host (web, mail, DKIM signer) |
| 203.0.113.162 | AS64652 (Graywater VPS LLC, US) | United States | the VPS that logged in to the supplier's mailbox (esmtpsa) |
| 209.85.220.41 | AS15169 (Google LLC, US) | United States | real Google outbound (mail-sor-f41.google.com, reverse DNS checked live); data only |

Freed by the rework: 203.0.113.88 and AS64533 (Thanh Viet Cloud JSC, VN) and the domain cirlo-security.net are no longer used anywhere.

## Authentication rows (CASE-DESIGN section 6 table)

| Case | Sending IP | Envelope | From | DKIM d= | SPF | DKIM | DMARC | Stamp |
|---|---|---|---|---|---|---|---|---|
| emergency-contacts-check | 209.85.220.41 | ardveigh-housing.org.uk | ardveigh-housing.org.uk | ardveigh-housing.org.uk (s=google) | pass, aligned (_spf.google.com holds 209.85.128.0/17) | pass, aligned | pass (p=quarantine) | mx.google.com ARC i=1 + Received-SPF + Authentication-Results |
| social-page-notice | 203.0.113.161 | brindora-hotelsupply.com | brindora-hotelsupply.com | brindora-hotelsupply.com (s=default, cPanel Exim) | pass, aligned (+a, A record = sending IP) | pass, aligned | pass (p=none) | rspamd on edge1.vescartahotels.it |
| ergonomic-chair-sale | unchanged | | | | | | | |

`_spf.google.com` is now a `tools.domains` entry with its live record of 2026-12-11, so the gate resolves SPF for the Workspace case instead of warning. `google.com` is recorded as real-service in domain-checks-r3a.json.

## Case notes

### emergency-contacts-check (NEW; email, beginner, legitimate)
- Story: the People Team's yearly emergency-contact check. Each member of staff gets a personal Gmail mail-merge copy from people@ardveigh-housing.org.uk with an amber "Action required by Friday 11 December" banner, a Friday 5 pm deadline, a big button and "your line manager will be asked to remind you". r.ashdown (Housing Officer) reported it; reporting moved it out of her inbox (Gmail moves a reported message to Spam), so it sits in Reported.
- Deciding evidence (all reachable by a beginner): (1) the sender is our own mailbox, sent from Google's server for our own users (mail-sor-f41.google.com, 209.85.220.41) and the shown stamp says spf, dkim and dmarc pass for ardveigh-housing.org.uk; no outside banner; (2) button and text link go to people.ardveigh-housing.org.uk (our domain since 2009; the URLs tool lands on our portal's sign-in page that only offers "Sign in with your Ardveigh account", no password box); (3) Mail search: the People Team's 1 December announcement (openable m1, with our stamp) told staff this personal email would come on Tuesday 8 December from people@, and the 4 December staff bulletin repeated it.
- Key: no indicators; 4 decoys (s5 banner, s7 deadline, s8 button, s10 manager reminder); 3 clears: aligned_auth (s1, h1, h2, h3; accept real_infrastructure), real_infrastructure (s9, s8; accept brand_owned_domain), expected_by_user (e4, e5; accept known_thread). Required actions release_message and notify_user (both in BEGINNER_ACTIONS); wrong purge_mailboxes, block_sender, block_url, reset_credentials, mark_spam.
- Why Google Workspace: Exchange Online intra-organisation mail carries no MX hop and stamps `dkim=none ... dmarc=none`, so "internal sender with aligned authentication" would not be true there. Gmail routes even internal mail through mx.google.com with full SPF, DKIM and DMARC results, as the lead-approved staff-sign-in-address m1 already shows.
- Simplification to know: the 1 December announcement to all-staff@ is modelled as a direct delivery (Return-Path people@, no Google Groups headers), the same as staff-sign-in-address m1. Real Google Groups delivery rewrites the Return-Path to a +bnc address and adds List-ID, Precedence: list and its own ARC instance. The reported message itself is a mail-merge copy (one message per person, To: the person), which is exactly what Gmail sends.
- Reference: over-reporting of genuine internal notices in reported-message queues (APWG and awareness vendors' 2024 and 2025 reports); routine HR self-service emergency-contact checks.

### social-page-notice (rework; email, beginner, malicious)
- What changed: the attacker's new look-alike domain (cirlo-security.net, 3 days old) is gone. The mail now comes from the hijacked order mailbox of a small Portuguese hotel supplier, encomendas@brindora-hotelsupply.com (domain registered 2012, real-looking history, clean everywhere except one engine that lists the uploaded file's URL on 2026-12-08). The attacker logged in from 203.0.113.162 (US VPS) to the supplier's cPanel Exim (esmtpsa, X-Authenticated-Sender, X-AntiAbuse lines) and sent with PHPMailer 6.9.3, so SPF, DKIM and DMARC pass for the supplier's own domain. The link runs a redirector planted in the supplier's WordPress plugins folder (302) and lands on pagesupport-appeals.pagerellesites.com, a page on Pagerelle (fictional free site builder, domain since 2014, wildcard certificate, clean); its form posts to the builder's own form handler. No attacker-registered domain exists anywhere, and `new_domain` is gone from the key.
- Visible cues kept for the beginner: display name 'cirlo Page Support' on a supplier's address (display_name_spoof, also on mail rows e1 to e3), the 'cirlo' spelling in the wordmark, name and signature, a footer that is not circlo's fixed footer (no Unsubscribe, 'circlo Platforms Ltd., Dublin' instead of 'circlo Inc., 500 Tidewater Lane, Austin, TX 78701'), link text circlo.network/help/appeals that hovers to brindora-hotelsupply.com, '24 hours', 'verify your login details and the security code'.
- Required indicators: display_name_spoof (s1, e1, e2, e3), brand_inconsistency (s5, s1, s14, s17; accept language_errors), link_text_mismatch (s13, s12), urgency (s10, s2), credential_request (s11). Bonus: trusted_host_abuse (s13, s12; accept open_redirect; proven in the URLs tool), threat_consequence, generic_greeting, language_errors (s9, "Community Standard's"), sending_software (h4 X-Mailer), odd_timing (h5, the esmtpsa login from the US VPS).
- G14: every spot that shows brindora-hotelsupply.com is keyed (s1, s12, s13, e1 to e3 as indicators; h1, h2 as decoys; h3 shows the host name only, also a decoy). pagerellesites.com appears only in the URLs tool. There is no domain-level indicator and beginner actions take no targets, so the gate's G14 has nothing to enforce; the coverage is by hand.
- Decoys: e4, e5 (her own visits to the real circlo), s15 (real Help Centre link), s8, h1, h2, h3, s4. Clears (malicious bonus): e4 and e5 usual_pattern (accept real_infrastructure), s15 real_infrastructure (accept brand_owned_domain).
- Actions: purge_mailboxes, block_sender, block_url, report_brand (new: report the page to the site builder and the hacked site to its host), notify_user; wrong release_message, mark_spam. All in BEGINNER_ACTIONS. Notifying the supplier would be notify_partner, which the beginner list does not offer; the summary mentions telling the host instead.
- Two benign header spots added (h6 X-Spamd-Bar, h7 To) so benign spots outnumber indicator spots (gate SPOTS).
- Reference: business-page takeover notices (Trustwave SpiderLabs, Guardio Labs, 2023 to 2025), hijacked small-business mailboxes and compromised WordPress sites and free site builders as hosts (APWG Phishing Activity Trends reports 2024 and 2025).

### ergonomic-chair-sale (rework; email, intermediate, spam)
- What changed: the footer line "your business address is listed in a public company directory" is gone (s15 now reads "You can stop Kadeo offers at any time."). The Vigilo reputation note no longer says "unsolicited". Consent is now decided by two records: e11 CRM search (0 companies, 0 contacts, 0 newsletter or event sign-ups for kadeo-supply.com, 0 activities) and e12 Purchasing search (0 suppliers, 0 orders or quotes, 0 catalogue subscriptions; office furniture is bought under a framework agreement with supplier no. 70412). Together with the bulk headers (BCL 6, Precedence: bulk, List-Unsubscribe) and the role-mailbox pattern in Mail search (info@, karriere@, einkauf@), the verdict is spam, not a wanted newsletter.
- Mail search rows that had no spot now carry explicit ones (einkauf@ e9, t.wagenknecht e10) so the record spots e11 and e12 are stable. D2 untouched: t.wagenknecht's delivery 09:11:37 UTC, his click 10:14:52 CET (09:14:52 UTC) with his own token u=3vr6wd; f.brenner's token u=8f2kq7.
- Key: bulk_marketing (h2, h3, h4) unchanged; a second bonus bulk_marketing on the records (e11, e12; accept mass_recipients, unusual_request), so a learner who cites the record cites the spam verdict (W2-3); mass_recipients now on e2, e3, e9 (s15 removed). Clears unchanged in spots, their explanations now say why the evidence means "not an attack". Plain action ids (mark_spam, notify_user), no targets, no scope.

## Open for the lead
1. Missing label: there is no indicator type for "the user never agreed to this sender" (no consent, unsolicited). Workaround in ergonomic-chair-sale: the CRM and Purchasing rows carry a bonus bulk_marketing indicator with accepts. Proposal: an `unsolicited` type (family Context, label "No sign-up, order or relationship explains this bulk mail", help "A record shows nobody here asked for it"), which W2-3 could also count as citing a spam verdict.
2. ergonomic-chair-sale (pre-existing, not changed): the trace says `clicked: 4` while the proxy shows two users clicking once each. Either two clicks happened off the proxy (phones) or the count should be 2.
3. ergonomic-chair-sale (pre-existing): the footer names a managing director "Lena Kadow". I did not check that name against real people; consider a role line instead.
4. social-page-notice now requires report_brand. If beginner playtests show it is missed for the wrong reason, make it neutral.
5. CASE-DESIGN section 6 case-23 summary line and the coverage matrix still describe the old social-page-notice (look-alike domain, new domain); replace with the note above. Add Pagerelle (pagerellesites.com) and Brindora Hotel Supply to the "one-off fictional organisations" line in section 7.
6. No case was stopped by the safety filter.
